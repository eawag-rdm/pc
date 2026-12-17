package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	htmlformatter "github.com/eawag-rdm/pc/output/html"
	jsonformatter "github.com/eawag-rdm/pc/output/json"
	plainformatter "github.com/eawag-rdm/pc/output/plain"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/output/tui"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/sources"
)

type options struct {
	config, location          string
	help, version, noTUI      bool
	json, plain               bool
	html, jsonFile, plainFile string
	depth                     *int // nil: the config's maxFolderDepth
	cpuProfile, memProfile    string
}

func main() {
	// A PDF worker (this binary re-run with an argv sentinel) runs its loop here, before flag parsing.
	pdf.RunWorker()

	opts := parseFlags()
	if opts.version {
		fmt.Println("pc", config.Version())
		return
	}
	if opts.json && opts.plain {
		fmt.Fprintln(os.Stderr, "Error: --json and --plain cannot be used together. Please choose one output format.")
		os.Exit(1)
	}
	if opts.cpuProfile != "" {
		stopProfile = startCPUProfile(opts.cpuProfile)
		defer stopProfile()
	}

	cfg, plan := loadConfig(opts.config)
	files, notes, md := collect(opts, cfg, plan)
	scanLog := &model.Logger{}

	// SIGINT/SIGTERM cancel the scan, which then removes its temp copies. Set up
	// only now: a signal during collection still ends the process at once.
	ctx, stop := scanContext(exit)
	if !opts.noTUI && !opts.json && !opts.plain {
		runTUI(ctx, stop, opts, cfg.General, plan, files, notes, md, scanLog)
	} else {
		runPlain(ctx, stop, opts, plan, files, notes, md, scanLog)
	}

	if opts.memProfile != "" {
		writeMemProfile(opts.memProfile)
	}
}

func parseFlags() options {
	var o options
	flag.StringVar(&o.config, "config", config.FindConfigFile(), "Path to the config file")
	flag.StringVar(&o.location, "location", ".", "Path to local folder or CKAN package name. It depends on the set collector.")
	flag.BoolVar(&o.help, "help", false, "Show usage information")
	flag.BoolVar(&o.version, "version", false, "Print the version and exit")
	flag.BoolVar(&o.noTUI, "no-tui", false, "Disable interactive TUI viewer")
	flag.BoolVar(&o.json, "json", false, "Output JSON format to stdout")
	flag.StringVar(&o.html, "html", "", "Generate HTML report to specified file (e.g., --html report.html)")
	flag.BoolVar(&o.plain, "plain", false, "Output plain text summary to stdout")
	flag.StringVar(&o.jsonFile, "json-file", "", "Write the JSON result to `FILE`")
	flag.StringVar(&o.plainFile, "plain-file", "", "Write the plain text summary to `FILE`")
	flag.Func("depth", "Folder depth of a local scan, overriding the config: 0 top level only, `N` levels down, -1 unlimited", func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < -1 {
			return errors.New("want -1 (unlimited), 0 (top level only) or a number of levels")
		}
		o.depth = &n
		return nil
	})
	flag.StringVar(&o.cpuProfile, "cpuprofile", "", "write cpu profile to file")
	flag.StringVar(&o.memProfile, "memprofile", "", "write memory profile to file")
	flag.Parse()

	if o.help {
		flag.Usage()
		os.Exit(0)
	}
	// Parsing stops at the first positional argument, so it and every flag
	// after it would be dropped silently; refuse it like an unknown flag.
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q: pc takes no positional arguments (the location is set with -location)\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}
	return o
}

// startCPUProfile starts the CPU profile; the returned func stops and closes it.
func startCPUProfile(path string) func() {
	f, err := os.Create(path)
	if err != nil {
		log.Fatal(err)
	}
	if err := pprof.StartCPUProfile(f); err != nil {
		log.Fatal(err)
	}
	return func() {
		pprof.StopCPUProfile()
		f.Close()
	}
}

// stopProfile stops and closes the CPU profile, if one was started.
var stopProfile = func() {}

// exit is os.Exit for every exit after the CPU profile may have started: it
// stops the profile first, which os.Exit's skipped defers would not.
func exit(code int) {
	stopProfile()
	os.Exit(code)
}

func writeMemProfile(path string) {
	f, err := os.Create(path)
	if err != nil {
		log.Print(err)
		exit(1)
	}
	defer f.Close()
	if err := pprof.WriteHeapProfile(f); err != nil {
		log.Print(err)
		exit(1)
	}
}

// fatal prints the JSON error envelope to stdout and exits 1.
func fatal(errorType, message string) {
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
	exit(1)
}

func loadConfig(path string) (*config.Config, *checks.Plan) {
	cfg, err := config.LoadConfig(path)
	if err != nil {
		fatal("config_error", fmt.Sprintf("Error loading config: %v", err))
	}
	// Pin the CPU budget before anything is sized off it.
	config.ApplyMaxCores(cfg.General.EffectiveMaxCores())
	config.ApplyMemoryLimit(cfg.General.Limits().MaxMemory)
	// The one boot gate for the rules (like the server's at boot).
	plan, err := checks.Compile(cfg, checks.NewRegistry())
	if err != nil {
		fatal("config_error", fmt.Sprintf("Invalid config: %v", err))
	}
	return cfg, plan
}

// collect gathers the files of the configured collector and its notes. Zero
// files is no error: the engine adds a warning "no files found in the package".
func collect(opts options, cfg *config.Config, plan *checks.Plan) ([]model.File, []model.Message, *metadata.Package) {
	op, ok := cfg.Operation["main"]
	if !ok || op == nil {
		fatal("collector_error", "No [operation.main] collector configured in the config file.")
	}

	switch op.Collector {
	case "LocalCollector":
		if opts.depth != nil {
			cfg.Local.MaxFolderDepth = *opts.depth
		}
		files, notes, err := sources.CollectLocal(opts.location, cfg.Local, plan.JunkFolder)
		if err != nil {
			fatal("collector_error", err.Error())
		}
		return files, notes, nil

	case "CkanCollector":
		if opts.depth != nil {
			fatal("collector_error", "-depth applies to a local folder only, not to a CKAN package")
		}
		if opts.location == "." {
			fatal("collector_error", "Please provide a CKAN package name (use the location flag '-location')")
		}
		client, err := sources.NewCKANClient(cfg.CKAN)
		if err != nil {
			fatal("collector_error", err.Error())
		}
		ckanCtx, ckanCancel := context.WithTimeout(context.Background(), time.Duration(cfg.Server.CKANRequestTimeoutSeconds)*time.Second)
		pkg, err := client.PackageShow(ckanCtx, opts.location, cfg.CKAN.Token)
		ckanCancel()
		if err != nil {
			fatal("collector_error", err.Error())
		}
		files, notes, err := sources.CollectCKAN(pkg, cfg.CKAN)
		if err != nil {
			fatal("collector_error", err.Error())
		}
		return files, notes, metadata.FromCKAN(pkg)
	}
	fatal("collector_error", "Unknown collector")
	return nil, nil, nil
}

func runTUI(ctx context.Context, stop context.CancelFunc, opts options, g *config.GeneralConfig, plan *checks.Plan, files []model.File, notes []model.Message, md *metadata.Package, scanLog *model.Logger) {
	outputs := fileOutputs(opts.html, opts.jsonFile, opts.plainFile, opts.location)
	renderJSON := opts.json || opts.jsonFile != ""
	app := tui.NewScanningApp()
	app.SetLocation(opts.location)
	app.SetSummary(g.SummaryIntroText, g.SummaryMaxIssuesBeforeTruncation, g.SummaryMinGroupSizeForTruncation)

	// A signal closes the viewer; the exit below then abandons the scan.
	go func() {
		<-ctx.Done()
		app.Stop()
	}()

	var res checks.Result
	scanComplete := make(chan *report.Report)
	scanErrors := make(chan error)
	outcome := make(chan error, 1)

	app.SetStartupCallback(func() {
		go func() {
			defer func() {
				if r := recover(); r != nil {
					scanErrors <- fmt.Errorf("scan panic: %v", r)
				}
			}()

			res = checks.Run(ctx, scanLog, plan, files, notes, md, app.UpdateScanProgress)
			if ctx.Err() != nil {
				// Partial: never shown or written as a result.
				scanErrors <- errScanInterrupted
				return
			}

			rep := report.Build(res.Messages, files, res.PDFFiles, plan.RuleInfo(), time.Now())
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

		// Outcome first: the UI call may block once the viewer has closed.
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

	if err := app.Run(); err != nil {
		fatal("tui_error", fmt.Sprintf("Error running TUI: %v", err))
	}
	if err := scanOutcome(outcome); err != nil {
		abandonScan(stop)
		fatal("scan_error", err.Error())
	}
	writeOperatorLines(os.Stderr, res.Diagnostics, res.Messages, files)
	for _, o := range outputs {
		fmt.Fprintf(os.Stderr, "%s report generated: %s\n", o.name, o.path)
	}
}

func runPlain(ctx context.Context, stop context.CancelFunc, opts options, plan *checks.Plan, files []model.File, notes []model.Message, md *metadata.Package, scanLog *model.Logger) {
	outputs := fileOutputs(opts.html, opts.jsonFile, opts.plainFile, opts.location)
	res := checks.Run(ctx, scanLog, plan, files, notes, md, nil)
	interrupted := ctx.Err() != nil
	// The scan is over: a signal from here on gets the default handling
	// instead of cancelling a context nothing reads.
	stop()
	if interrupted {
		// Partial: never printed or written as a result.
		fatal("scan_error", errScanInterrupted.Error())
	}
	writeOperatorLines(os.Stderr, res.Diagnostics, res.Messages, files)

	rep := report.Build(res.Messages, files, res.PDFFiles, plan.RuleInfo(), time.Now())
	var doc []byte
	if opts.json || opts.jsonFile != "" {
		var err error
		if doc, err = jsonformatter.Render(rep); err != nil {
			fatal("formatting_error", fmt.Sprintf("Error formatting output: %v", err))
		}
	}
	if o, err := writeOutputs(rep, doc, outputs); err != nil {
		fatal(o.errType, fmt.Sprintf("Error generating %s report: %v", o.name, err))
	}
	for _, o := range outputs {
		fmt.Fprintf(os.Stderr, "%s report generated: %s\n", o.name, o.path)
	}

	if opts.json {
		fmt.Println(string(doc))
	} else if opts.plain {
		fmt.Print(plainformatter.Render(opts.location, rep))
	}
}

// writeOperatorLines writes to w what only the operator reads: the run-wide
// lines and the system error behind each note, each file labelled as in the result.
func writeOperatorLines(w io.Writer, diags []string, msgs []model.Message, files []model.File) {
	archives := report.ArchivePaths(files)
	for _, d := range diags {
		prefix := "Warning: "
		for line := range strings.Lines(d) {
			fmt.Fprintf(w, "%s%s\n", prefix, report.TermSafe(strings.ReplaceAll(strings.TrimSuffix(line, "\n"), "\t", "    ")))
			prefix = ""
		}
	}
	for _, m := range msgs {
		if m.Detail == "" {
			continue
		}
		label := "Repository"
		if f, ok := m.Source.(model.File); ok {
			label = f.RelPath
			if f.ArchiveName != "" {
				label = report.Label(archives[f.Path], f.RelPath)
			}
		}
		fmt.Fprintf(w, "%s: %s (%s)\n", report.TermSafe(label), report.TermSafe(m.Content), report.TermSafe(m.Detail))
	}
}

var (
	errScanUnfinished  = errors.New("scan did not finish before the viewer was closed")
	errScanInterrupted = errors.New("scan interrupted by a signal")
)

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
	checks.RemoveTempDirs()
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
			return htmlformatter.Write(rep, path)
		}},
		{jsonPath, "JSON", "json_error", func(_ *report.Report, doc []byte, path string) error {
			return writeFile(path, append(doc, '\n'))
		}},
		{plainPath, "plain text", "plain_error", func(rep *report.Report, _ []byte, path string) error {
			return writeFile(path, []byte(plainformatter.Render(location, rep)))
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
// -json-file.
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
