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
	"runtime/pprof"
	"sync"
	"syscall"
	"time"

	"github.com/eawag-rdm/pc/internal/analysis"
	"github.com/eawag-rdm/pc/internal/cpucap"
	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/collectors"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/output"
	htmlformatter "github.com/eawag-rdm/pc/pkg/output/html"
	jsonformatter "github.com/eawag-rdm/pc/pkg/output/json"
	plainformatter "github.com/eawag-rdm/pc/pkg/output/plain"
	"github.com/eawag-rdm/pc/pkg/output/report"
	"github.com/eawag-rdm/pc/pkg/output/tui"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

func main() {

	// Before anything else, including flag parsing: the PDF pool extracts in
	// worker processes that are this binary re-executed with an argv sentinel,
	// and such a process runs the worker loop instead of a scan.
	readers.HandlePDFWorkerSentinel()

	// Small CLI: collect files via the configured collector, apply the checks,
	// and render the results (TUI by default; -json/-plain/-html otherwise).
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
	noTui := flag.Bool("no-tui", false, "Disable interactive TUI viewer")
	jsonOutput := flag.Bool("json", false, "Output JSON format to stdout")
	htmlOutput := flag.String("html", "", "Generate HTML report to specified file (e.g., --html report.html)")
	plainOutput := flag.Bool("plain", false, "Output plain text summary to stdout")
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

	// Validate mutually exclusive flags
	if *jsonOutput && *plainOutput {
		fmt.Fprintln(os.Stderr, "Error: --json and --plain cannot be used together. Please choose one output format.")
		os.Exit(1)
	}

	// Configure logger for JSON mode by default
	output.GlobalLogger.SetJSONMode(true)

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
	cpucap.Apply(generalConfig.General.EffectiveMaxCores())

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
		files          []structs.File
		filesErr       error
		metadataResult *metadata.Metadata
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
		files, filesErr = collectors.LocalCollector(*folder_or_url, *generalConfig)
		if filesErr != nil {
			outputError("collector_error", filesErr.Error())
			os.Exit(1)
		}

	} else if op.Collector == "CkanCollector" {
		if *folder_or_url == "." {
			outputError("collector_error", "Please provide a CKAN package name (use the location flag '-location')")
			os.Exit(1)
		}
		// Single package_show call; files and metadata both derive from it. The
		// CLI has no deadline of its own, so the call runs under Background.
		result, err := collectors.CkanPackageShow(context.Background(), *folder_or_url, *generalConfig)
		if err != nil {
			outputError("collector_error", err.Error())
			os.Exit(1)
		}
		files, filesErr = collectors.CkanFilesFromResult(result, *generalConfig)
		if filesErr != nil {
			outputError("collector_error", filesErr.Error())
			os.Exit(1)
		}
		metadataResult = metadata.CkanMetadataFromJSON(result)

	} else {
		outputError("collector_error", "Unknown collector")
		os.Exit(1)
	}

	// Zero files is NOT an error: the analysis proceeds and the result carries a
	// clear "no files to analyse" notice (added by ApplyAllChecks), surfaced the
	// same way a skipped file is. This matches the server, which returns a normal
	// result for a package with no analyzable resources.

	// Determine output modes
	generateHtml := *htmlOutput != ""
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
		scanComplete := make(chan *tui.ScanResult)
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

				// Update progress to show scanning started
				app.UpdateProgress(0, 1, "Starting scan...")

				// Run scanning with progress updates
				res := analysis.Run(ctx, *generalConfig, plan, files, metadataResult, app.UpdateScanProgress)
				if ctx.Err() != nil {
					// Partial: never shown or written as a result.
					scanErrors <- errScanInterrupted
					return
				}

				// Create JSON formatter and generate output
				formatter := jsonformatter.NewJSONFormatter()

				// Get collector name from config
				collectorName := generalConfig.Operation["main"].Collector

				jsonResult, err := formatter.FormatResults(*folder_or_url, collectorName, res.Messages, len(files), jsonformatter.PDFNames(res.PDFFiles), res.Diagnostics)
				if err != nil {
					scanErrors <- fmt.Errorf("formatting error: %v", err)
					return
				}

				// Generate HTML if requested (during TUI scan)
				if generateHtml {
					htmlFormatter := htmlformatter.NewHTMLFormatter()
					if err := htmlFormatter.GenerateReport(jsonResult, *htmlOutput); err != nil {
						scanErrors <- fmt.Errorf("HTML generation error: %v", err)
						return
					}
				}

				// Parse JSON for TUI
				var scanResult tui.ScanResult
				if err := json.Unmarshal([]byte(jsonResult), &scanResult); err != nil {
					scanErrors <- fmt.Errorf("JSON parsing error: %v", err)
					return
				}

				// Send results
				scanComplete <- &scanResult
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
					app.UpdateProgress(0, 1, fmt.Sprintf("Scan failed: %v", err))
				}
			}()
		})

		// Run TUI (this blocks until user exits)
		if err := app.Run(); err != nil {
			outputError("tui_error", fmt.Sprintf("Error running TUI: %v", err))
			os.Exit(1)
		}

		// After TUI exits: a failed or unfinished scan exits 1; a completed
		// one has written the HTML report, if requested.
		if err := scanOutcome(outcome); err != nil {
			abandonScan(stop)
			outputError("scan_error", err.Error())
			os.Exit(1)
		}
		if generateHtml {
			fmt.Fprintf(os.Stderr, "HTML report generated: %s\n", *htmlOutput)
		}
	} else {
		// Non-TUI mode: run regular scan
		res := analysis.Run(ctx, *generalConfig, plan, files, metadataResult, nil)
		interrupted := ctx.Err() != nil
		// The scan is over: a signal from here on gets the default handling
		// instead of cancelling a context nothing reads.
		stop()
		if interrupted {
			// Partial: never printed or written as a result.
			outputError("scan_error", errScanInterrupted.Error())
			os.Exit(1)
		}

		// Get collector name from config
		collectorName := generalConfig.Operation["main"].Collector

		// Generate HTML if requested; it embeds the legacy JSON shape.
		if generateHtml {
			formatter := jsonformatter.NewJSONFormatter()
			jsonResult, err := formatter.FormatResults(*folder_or_url, collectorName, res.Messages, len(files), jsonformatter.PDFNames(res.PDFFiles), res.Diagnostics)
			if err != nil {
				outputError("formatting_error", fmt.Sprintf("Error formatting output: %v", err))
				os.Exit(1)
			}
			htmlFormatter := htmlformatter.NewHTMLFormatter()
			if err := htmlFormatter.GenerateReport(jsonResult, *htmlOutput); err != nil {
				outputError("html_error", fmt.Sprintf("Error generating HTML report: %v", err))
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "HTML report generated: %s\n", *htmlOutput)
		}

		// Output to stdout based on flags
		if *jsonOutput {
			rep := report.Build(res.Messages, res.Diagnostics, files, res.PDFFiles, time.Now())
			out, err := jsonformatter.Render(rep)
			if err != nil {
				outputError("formatting_error", fmt.Sprintf("Error formatting output: %v", err))
				os.Exit(1)
			}
			fmt.Println(string(out))
		} else if *plainOutput {
			rep := report.Build(res.Messages, res.Diagnostics, files, res.PDFFiles, time.Now())
			plainFormatter := plainformatter.NewPlainFormatter()
			plainResult := plainFormatter.FormatResults(*folder_or_url, rep)
			fmt.Print(plainResult)
		}
		// If only --no-tui (with or without --html), no stdout output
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
