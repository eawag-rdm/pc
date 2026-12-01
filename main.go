package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	htmlformatter "github.com/eawag-rdm/pc/output/html"
	jsonformatter "github.com/eawag-rdm/pc/output/json"
	plainformatter "github.com/eawag-rdm/pc/output/plain"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/output/tui"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/sources"
)

func main() {

	// Before anything else, including flag parsing: the PDF pool extracts in
	// worker processes that are this binary re-executed with an argv sentinel,
	// and such a process runs the worker loop instead of a scan.
	parsers.HandlePDFWorkerSentinel()

	// Small CLI: collect files via the configured collector, apply the checks,
	// and render the results (TUI by default; -json/-plain to stdout and
	// -html/-json-file/-plain-file to files otherwise, all from one scan).
	// Errors are reported as JSON error envelopes on stdout; any error - startup
	// or rendering - also exits 1, only a completed run exits 0.

	// Define default values for the config and folder arguments
	defaultConfig := config.FindConfigFile()
	// current word directory
	defaultFolder := "."

	// Parse CLI arguments
	cfg := flag.String("config", defaultConfig, "Path to the config file")
	folder_or_url := flag.String("location", defaultFolder, "Path to local folder or CKAN package name. It depends on the set collector.")
	help := flag.Bool("help", false, "Show usage information")
	showVersion := flag.Bool("version", false, "Print the version and exit")
	noTui := flag.Bool("no-tui", false, "Disable interactive TUI viewer")
	jsonOutput := flag.Bool("json", false, "Output JSON format to stdout")
	htmlOutput := flag.String("html", "", "Generate HTML report to specified file (e.g., --html report.html)")
	plainOutput := flag.Bool("plain", false, "Output plain text summary to stdout")
	jsonFile := flag.String("json-file", "", "Write the JSON result to `FILE`")
	plainFile := flag.String("plain-file", "", "Write the plain text summary to `FILE`")
	var depth *int // nil: the config's maxFolderDepth
	flag.Func("depth", "Folder depth of a local scan, overriding the config: 0 top level only, `N` levels down, -1 unlimited", func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < -1 {
			return errors.New("want -1 (unlimited), 0 (top level only) or a number of levels")
		}
		depth = &n
		return nil
	})
	cpuprofile := flag.String("cpuprofile", "", "write cpu profile to file")
	memprofile := flag.String("memprofile", "", "write memory profile to file")
	flag.Parse()

	// Parsing stops at the first positional argument, so it and every flag
	// after it would be dropped silently; refuse it like an unknown flag.
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q: pc takes no positional arguments (the location is set with -location)\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}

	if *showVersion {
		fmt.Println("pc", config.Version())
		return
	}

	// Validate mutually exclusive flags
	if *jsonOutput && *plainOutput {
		fmt.Fprintln(os.Stderr, "Error: --json and --plain cannot be used together. Please choose one output format.")
		os.Exit(1)
	}

	// Enable CPU profiling if requested. The error paths below exit without
	// running these defers, so profiling a run that dies on a bad config, an
	// unreachable location or an unwritable report leaves a truncated profile
	// (error path only).
	if *cpuprofile != "" {
		f, err := os.Create(*cpuprofile)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		if err := pprof.StartCPUProfile(f); err != nil {
			log.Fatal(err)
		}
		defer pprof.StopCPUProfile()
	}

	if *help {
		flag.Usage()
		return
	}

	// Helper function to output error in JSON format
	outputError := func(errorType, message string) {
		errorResult := map[string]interface{}{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"error": map[string]string{
				"type":    errorType,
				"message": message,
			},
		}
		if jsonBytes, marshalErr := json.MarshalIndent(errorResult, "", "  "); marshalErr == nil {
			fmt.Println(string(jsonBytes))
		} else {
			fmt.Printf("{\"error\": \"%s\"}\n", message)
		}
	}

	generalConfig, err := config.LoadConfig(*cfg)
	if err != nil {
		outputError("config_error", fmt.Sprintf("Error loading config: %v", err))
		os.Exit(1)
	}

	// Pin the CPU budget before anything is sized off it. Nothing is printed:
	// every CLI stream is spoken for - stdout carries the JSON envelope (error
	// envelopes too, whatever the output flags say) and the tests read the
	// streams merged - so a startup notice here would break that contract. The
	// server, which has a logging channel of its own, reports its budget at boot.
	config.ApplyMaxCores(generalConfig.General.EffectiveMaxCores())
	config.ApplyMemoryLimit(generalConfig.General.Limits().MaxMemory)

	// The one boot gate for the rules (like the server's at boot): bind every
	// check's parameters and compile every include/exclude pattern once, here,
	// so a bad pattern, a wrong-typed parameter or an unknown section is an
	// operator error before anything scans - not a silently unfiltered (or
	// fully filtered) run.
	plan, err := checks.Compile(generalConfig, checks.NewRegistry())
	if err != nil {
		outputError("config_error", fmt.Sprintf("Invalid config: %v", err))
		os.Exit(1)
	}

	var (
		files          []model.File
		filesErr       error
		metadataResult *checks.CKANMetadata
		// scanLog holds the run's diagnostics, from the collectors on;
		// checks.Run drains it into the result.
		scanLog = &model.Logger{}
	)

	// A missing [operation.main] section leaves a nil *OperationConfig in the
	// map; dereferencing .Collector would panic. Fail cleanly instead.
	op, ok := generalConfig.Operation["main"]
	if !ok || op == nil {
		outputError("collector_error", "No [operation.main] collector configured in the config file.")
		os.Exit(1)
	}

	// Decide which collector to use
	if op.Collector == "LocalCollector" {
		if depth != nil {
			generalConfig.Local.MaxFolderDepth = *depth
		}
		files, filesErr = sources.LocalCollector(*folder_or_url, generalConfig.Local, scanLog)
		if filesErr != nil {
			outputError("collector_error", filesErr.Error())
			os.Exit(1)
		}

	} else if op.Collector == "CkanCollector" {
		if depth != nil {
			outputError("collector_error", "-depth applies to a local folder only, not to a CKAN package")
			os.Exit(1)
		}
		if *folder_or_url == "." {
			outputError("collector_error", "Please provide a CKAN package name (use the location flag '-location')")
			os.Exit(1)
		}
		client, err := sources.NewCKANClient(generalConfig.CKAN)
		if err != nil {
			outputError("collector_error", err.Error())
			os.Exit(1)
		}
		// Single package_show call; files and metadata both derive from it. It
		// is bounded by [server] ckanRequestTimeoutSeconds, as in the server
		// (the parser fills in the default), and authenticates with the
		// config's token.
		timeout := generalConfig.Server.CKANRequestTimeoutSeconds
		if timeout <= 0 {
			outputError("collector_error", fmt.Sprintf("[server] ckanRequestTimeoutSeconds must be > 0, got %d", timeout))
			os.Exit(1)
		}
		ckanCtx, ckanCancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
		pkg, err := client.PackageShow(ckanCtx, *folder_or_url, generalConfig.CKAN.Token)
		ckanCancel()
		if err != nil {
			outputError("collector_error", err.Error())
			os.Exit(1)
		}
		files, err = sources.CollectCKAN(pkg, generalConfig.CKAN)
		if err != nil {
			outputError("collector_error", err.Error())
			os.Exit(1)
		}
		metadataResult = checks.NewCKANMetadata(pkg)

	} else {
		outputError("collector_error", "Unknown collector")
		os.Exit(1)
	}

	// Zero files is NOT an error: the analysis proceeds and the result carries a
	// clear "no files to analyse" notice (added by applyAllChecks), surfaced the
	// same way a skipped file is. This matches the server, which returns a normal
	// result for a package with no analyzable resources.

	// Determine output modes. -json and -json-file print the same rendered
	// document.
	outputs := fileOutputs(*htmlOutput, *jsonFile, *plainFile, *folder_or_url)
	renderJSON := *jsonOutput || *jsonFile != ""
	showTui := !*noTui && !*jsonOutput && !*plainOutput

	// The scan runs under a context SIGINT/SIGTERM cancels, so the run ends
	// through its own cleanup - the secrets scan's temp copies with it. Set
	// up only now: a signal during collection still ends the process at once.
	ctx, stop := scanContext(os.Exit)

	if showTui {
		// TUI mode (default behavior)
		app := tui.NewScanningApp()
		app.SetLocation(*folder_or_url)
		app.SetSummaryIntroText(generalConfig.General.SummaryIntroText)
		app.SetSummaryMaxIssuesBeforeTruncation(generalConfig.General.SummaryMaxIssuesBeforeTruncation)
		app.SetSummaryMinGroupSizeForTruncation(generalConfig.General.SummaryMinGroupSizeForTruncation)

		// A signal closes the viewer; the exit below then abandons the scan.
		go func() {
			<-ctx.Done()
			app.Stop()
		}()

		// Channel for scan completion
		scanComplete := make(chan *report.Report)
		scanErrors := make(chan error)

		// How the scan ended, for the exit status once the viewer closes.
		outcome := make(chan error, 1)

		// Set up startup callback to begin scanning
		app.SetStartupCallback(func() {
			// Start scanning in a goroutine
			go func() {
				defer func() {
					if r := recover(); r != nil {
						scanErrors <- fmt.Errorf("scan panic: %v", r)
					}
				}()

				// Run scanning with progress updates
				res := checks.Run(ctx, scanLog, plan, files, metadataResult, app.UpdateScanProgress)
				if ctx.Err() != nil {
					// Partial: never shown or written as a result.
					scanErrors <- errScanInterrupted
					return
				}

				// The TUI and the file outputs read the report model.
				rep := report.Build(res.Messages, res.Diagnostics, files, res.PDFFiles, plan.RuleInfo(), time.Now())

				// Write the requested files (during TUI scan).
				var doc []byte
				if renderJSON {
					var err error
					if doc, err = jsonformatter.Render(rep); err != nil {
						scanErrors <- fmt.Errorf("JSON generation error: %v", err)
						return
					}
				}
				if o, err := writeOutputs(rep, doc, outputs); err != nil {
					scanErrors <- fmt.Errorf("%s generation error: %v", o.name, err)
					return
				}

				scanComplete <- rep
			}()

			// Handle scan completion; the outcome is recorded before the UI
			// call, which may block once the viewer has closed.
			go func() {
				select {
				case result := <-scanComplete:
					outcome <- nil
					app.UpdateData(result)
				case err := <-scanErrors:
					outcome <- err
					app.ScanFailed(err)
				}
			}()
		})

		// Run TUI (this blocks until user exits)
		if err := app.Run(); err != nil {
			outputError("tui_error", fmt.Sprintf("Error running TUI: %v", err))
			os.Exit(1)
		}

		// After TUI exits: a failed or unfinished scan exits 1; a completed
		// one has written the requested files.
		if err := scanOutcome(outcome); err != nil {
			abandonScan(stop)
			outputError("scan_error", err.Error())
			os.Exit(1)
		}
		for _, o := range outputs {
			fmt.Fprintf(os.Stderr, "%s report generated: %s\n", o.name, o.path)
		}
	} else {
		// Non-TUI mode: run regular scan
		res := checks.Run(ctx, scanLog, plan, files, metadataResult, nil)
		interrupted := ctx.Err() != nil
		// The scan is over: a signal from here on gets the default handling
		// instead of cancelling a context nothing reads.
		stop()
		if interrupted {
			// Partial: never printed or written as a result.
			outputError("scan_error", errScanInterrupted.Error())
			os.Exit(1)
		}

		// Every output reads the report model.
		rep := report.Build(res.Messages, res.Diagnostics, files, res.PDFFiles, plan.RuleInfo(), time.Now())

		var doc []byte
		if renderJSON {
			if doc, err = jsonformatter.Render(rep); err != nil {
				outputError("formatting_error", fmt.Sprintf("Error formatting output: %v", err))
				os.Exit(1)
			}
		}

		// Write the requested files, then stdout.
		if o, err := writeOutputs(rep, doc, outputs); err != nil {
			outputError(o.errType, fmt.Sprintf("Error generating %s report: %v", o.name, err))
			os.Exit(1)
		}
		for _, o := range outputs {
			fmt.Fprintf(os.Stderr, "%s report generated: %s\n", o.name, o.path)
		}

		// Output to stdout based on flags
		if *jsonOutput {
			fmt.Println(string(doc))
		} else if *plainOutput {
			plainFormatter := plainformatter.New()
			plainResult := plainFormatter.FormatResults(*folder_or_url, rep)
			fmt.Print(plainResult)
		}
		// If only --no-tui (with or without file outputs), no stdout output
	}

	// Enable memory profiling if requested
	if *memprofile != "" {
		f, err := os.Create(*memprofile)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		if err := pprof.WriteHeapProfile(f); err != nil {
			log.Fatal(err)
		}
	}
}

var (
	errScanUnfinished  = errors.New("scan did not finish before the viewer was closed")
	errScanInterrupted = errors.New("scan interrupted by a signal")
)

// scanContext returns the context the scan runs under and its stop. The
// first SIGINT or SIGTERM cancels ctx, and the scan ends through its own
// cleanup; a second one abandons the scan and calls exit(1) at once. stop
// cancels ctx and gives both signals back their default handling. exit is
// os.Exit outside the tests.
func scanContext(exit func(int)) (ctx context.Context, stop context.CancelFunc) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// Subscribed up front, beside NotifyContext's own channel: no second
	// signal can land unread.
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	stopped := make(chan struct{})
	go func() {
		// Two signals; NotifyContext cancels ctx on the first.
		for range 2 {
			select {
			case <-signals:
			case <-stopped:
				return
			}
		}
		abandonScan(cancel)
		exit(1)
	}()
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			signal.Stop(signals)
			close(stopped)
		})
		cancel()
	}
}

// abandonScan stops a scan the process will not wait for and removes its temp
// copies: os.Exit runs no deferred cleanup, so the run's own removal would
// never happen.
func abandonScan(cancel context.CancelFunc) {
	cancel()
	checks.RemoveScanTempDirs()
}

// scanOutcome reports, without waiting, how the TUI scan ended: nil when it
// completed, its error when it failed, errScanUnfinished when nothing arrived.
func scanOutcome(outcome <-chan error) error {
	select {
	case err := <-outcome:
		return err
	default:
		return errScanUnfinished
	}
}

// fileOutput is one result written to a file: -html, -json-file or
// -plain-file.
type fileOutput struct {
	path    string
	name    string // "HTML": in the notice and the error messages
	errType string // the error envelope's type in a run without the terminal view
	// write writes rep, or doc (rep's JSON document), to path.
	write func(rep *report.Report, doc []byte, path string) error
}

// fileOutputs returns the file outputs whose path is set, in the order they
// are written; location heads the plain summary.
func fileOutputs(htmlPath, jsonPath, plainPath, location string) []fileOutput {
	var outputs []fileOutput
	for _, o := range []fileOutput{
		{htmlPath, "HTML", "html_error", func(rep *report.Report, _ []byte, path string) error {
			return htmlformatter.New().GenerateReport(rep, path)
		}},
		{jsonPath, "JSON", "json_error", func(_ *report.Report, doc []byte, path string) error {
			return writeFile(path, append(doc, '\n'))
		}},
		{plainPath, "plain text", "plain_error", func(rep *report.Report, _ []byte, path string) error {
			return writeFile(path, []byte(plainformatter.New().FormatResults(location, rep)))
		}},
	} {
		if o.path != "" {
			outputs = append(outputs, o)
		}
	}
	return outputs
}

// writeOutputs writes rep to each of outputs in order, for the terminal view
// and the run without it alike; doc is rep's JSON document, needed only by
// -json-file. It stops at the first output that fails and returns it with the
// error.
func writeOutputs(rep *report.Report, doc []byte, outputs []fileOutput) (fileOutput, error) {
	for _, o := range outputs {
		if err := o.write(rep, doc, o.path); err != nil {
			return o, err
		}
	}
	return fileOutput{}, nil
}

// writeFile writes data to path, creating its folder as -html does.
func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}
