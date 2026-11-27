package analysis

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/internal/testkit"
	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/output/report"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// TestMain hands over to the PDF worker loop when this binary was re-executed
// as one: the check pipeline extracts in a subprocess started from the running
// executable, which under `go test` is this test binary. Precautionary - no
// fixture here is a PDF today, but without the handover the pool refuses to
// start workers at all, so the first PDF fixture added would be acked as an
// unavailable engine while the suite stayed green: a silent scanning gap.
func TestMain(m *testing.M) {
	readers.HandlePDFWorkerSentinel()
	os.Exit(m.Run())
}

// buildFiles writes a tiny PDF-free file set that makes the file pipeline emit
// messages: a whitespace + keyword hit and a non-ASCII name. PDF-free on
// purpose - the wasm reader's cold compile would dominate the runtime.
func buildFiles(t *testing.T) []structs.File {
	t.Helper()
	dir := t.TempDir()

	write := func(name, content string) structs.File {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte(content))
		return structs.ToFile(path, "", -1, "")
	}

	return []structs.File{
		write("notes b.txt", "password in here"), // whitespace + keyword hit
		write("naïve_data.csv", "a,b\n1,2\n"),    // non-ASCII name
	}
}

// buildMetadata returns metadata whose checks all fail, so RunChecks yields a
// known, non-empty message set.
func buildMetadata() *metadata.Metadata {
	md := &metadata.Metadata{}
	md.Entity("package", "pkg-one").Field("author", nil, metadata.Required())
	md.Entity("resource", "res-one").Field("description", nil, metadata.Required())
	return md
}

// testConfig loads the shared test config; the engine reads its per-check
// settings from it.
func testConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.ParseConfig("../../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	return *cfg
}

// planFor compiles the rules the way each frontend does at startup.
func planFor(t *testing.T, cfg config.Config) *checks.Plan {
	t.Helper()
	plan, err := checks.Compile(&cfg, checks.NewRegistry())
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	return plan
}

func isMetadataMessage(m structs.Message) bool {
	_, ok := m.Source.(*metadata.Entity)
	return ok
}

func countFileMessages(messages []structs.Message) int {
	n := 0
	for _, m := range messages {
		if _, ok := m.Source.(structs.File); ok {
			n++
		}
	}
	return n
}

// TestRun_NilMetadata pins that md == nil is tolerated (the local collector
// never produces metadata) and that the file messages still come back.
func TestRun_NilMetadata(t *testing.T) {
	cfg := testConfig(t)
	files := buildFiles(t)

	messages := Run(context.Background(), &output.Logger{}, cfg, planFor(t, cfg), files, nil, nil).Messages

	if countFileMessages(messages) == 0 {
		t.Fatal("no File-sourced messages - the file pipeline did not run")
	}
	for _, m := range messages {
		if isMetadataMessage(m) {
			t.Fatalf("metadata message from a nil metadata: %q", m.Content)
		}
	}
}

// TestRun_MetadataMessagesFirst pins the documented order: every metadata
// message precedes every file message.
func TestRun_MetadataMessagesFirst(t *testing.T) {
	cfg := testConfig(t)
	files := buildFiles(t)
	md := buildMetadata()

	want := metadata.RunChecks(md)
	if len(want) == 0 {
		t.Fatal("fixture metadata produced no messages - it no longer pins the order")
	}

	messages := Run(context.Background(), &output.Logger{}, cfg, planFor(t, cfg), files, md, nil).Messages

	if len(messages) <= len(want) {
		t.Fatalf("got %d messages, want more than the %d metadata ones", len(messages), len(want))
	}
	for i, m := range want {
		if messages[i].Content != m.Content || messages[i].TestName != m.TestName {
			t.Fatalf("message %d: got %q/%q, want the metadata message %q/%q",
				i, messages[i].TestName, messages[i].Content, m.TestName, m.Content)
		}
	}
	for i, m := range messages[len(want):] {
		if isMetadataMessage(m) {
			t.Fatalf("metadata message %d after the file messages: %q", i+len(want), m.Content)
		}
	}
	if countFileMessages(messages) == 0 {
		t.Fatal("no File-sourced messages - the file pipeline did not run")
	}
}

// TestRun_ProgressReachesEngine pins the routing: a non-nil progress must reach
// utils.ApplyAllChecks. Only the engine reports progress, so an invocation is
// proof of the route; the final current == total pins that the
// whole engine ran, not just its opening callback.
func TestRun_ProgressReachesEngine(t *testing.T) {
	cfg := testConfig(t)
	files := buildFiles(t)

	// The callback only runs on the calling goroutine, so an unguarded slice is
	// safe here.
	var calls []structs.Progress

	messages := Run(context.Background(), &output.Logger{}, cfg, planFor(t, cfg), files, nil, func(p structs.Progress) {
		calls = append(calls, p)
	}).Messages

	if len(calls) == 0 {
		t.Fatal("progress callback never fired - Run did not hand it to ApplyAllChecks")
	}
	last := calls[len(calls)-1]
	if last.Total == 0 || last.Current != last.Total {
		t.Fatalf("progress did not finish: final current %d, total %d", last.Current, last.Total)
	}
	if last.Phase != structs.PhaseFinalizing {
		t.Fatalf("the last report came from the %s phase, want the finalizing one", last.Phase)
	}
	if countFileMessages(messages) == 0 {
		t.Fatal("no File-sourced messages - the file pipeline did not run")
	}
}

// runWithDiagnostics runs the pipeline over buildFiles plus an archive named
// name whose bytes are not a zip, with logger holding a collector's warning
// about collected - what a collector emits before Run. It returns the indexes
// in the result's diagnostics of the collector's warning, of the archive walk's
// (pkg/readers, through the run's Session) and of the engine's own about the
// archive's file list, -1 for one that is missing.
func runWithDiagnostics(t *testing.T, logger *output.Logger, collected, name string) (res Result, fromCollector, fromWalk, fromEngine int) {
	cfg := testConfig(t)
	files := buildFiles(t)
	logger.FileWarningOf(structs.File{Path: "/collected/" + collected, Name: collected}, "planted by a collector")
	broken := filepath.Join(t.TempDir(), name)
	testkit.WriteFile(t, broken, []byte("not a zip at all"))
	files = append(files, structs.ToFile(broken, "", -1, ""))

	res = Run(context.Background(), logger, cfg, planFor(t, cfg), files, nil, nil)

	fromCollector, fromWalk, fromEngine = -1, -1, -1
	for i, d := range res.Diagnostics {
		switch {
		case d.Message == "planted by a collector" && d.Subject == collected:
			fromCollector = i
		case strings.Contains(d.Message, "archive content checks") && d.Subject == name:
			fromWalk = i
		case strings.Contains(d.Message, "archive filelist checks") && d.Subject == name:
			fromEngine = i
		}
	}
	return res, fromCollector, fromWalk, fromEngine
}

// TestRun_MergesDiagnostics pins Run as the run's single merge point: what the
// collectors wrote to the run's logger, what checks and readers reported
// during the scan and what the engine returns by value all come back in one
// Result.Diagnostics, in that order, and the logger is left empty.
func TestRun_MergesDiagnostics(t *testing.T) {
	var logger output.Logger
	res, fromCollector, fromWalk, fromEngine := runWithDiagnostics(t, &logger, "data.csv", "broken.zip")
	if fromCollector < 0 || fromWalk < 0 || fromEngine < 0 {
		t.Fatalf("collector %d, walk %d, engine %d: one is missing from %v", fromCollector, fromWalk, fromEngine, res.Diagnostics)
	}
	if fromCollector > fromWalk || fromWalk > fromEngine {
		t.Errorf("collector %d, walk %d, engine %d: want them in that order", fromCollector, fromWalk, fromEngine)
	}
	if buffered := logger.Drain(); len(buffered) != 0 {
		t.Errorf("Run must drain the logger, it still holds %v", buffered)
	}
}

// TestRun_ConcurrentRunsKeepTheirDiagnostics pins that runs with loggers of
// their own share no diagnostics: two runs at once each get exactly their own.
func TestRun_ConcurrentRunsKeepTheirDiagnostics(t *testing.T) {
	type outcome struct {
		res                             Result
		fromCollector, fromWalk, engine int
	}
	names := [2][2]string{{"one.csv", "one.zip"}, {"two.csv", "two.zip"}}
	var got [2]outcome
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o outcome
			o.res, o.fromCollector, o.fromWalk, o.engine = runWithDiagnostics(t, &output.Logger{}, n[0], n[1])
			got[i] = o
		}()
	}
	wg.Wait()
	for i, o := range got {
		if o.fromCollector < 0 || o.fromWalk < 0 || o.engine < 0 {
			t.Errorf("run %d lost its own diagnostics: %v", i, o.res.Diagnostics)
		}
		other := names[1-i]
		for _, d := range o.res.Diagnostics {
			if d.Subject == other[0] || d.Subject == other[1] {
				t.Errorf("run %d got the other run's diagnostic %+v", i, d)
			}
		}
	}
}

// TestRun_PDFFilesPerRun pins that the PDF list is the run's own: two runs in a
// row each report only their own PDFs, with no reset in between. The plan runs
// no check, so no PDF is ever opened - the list is taken by name.
func TestRun_PDFFilesPerRun(t *testing.T) {
	plan := checks.NewPlan(nil)
	for _, name := range []string{"first.pdf", "second.pdf"} {
		files := []structs.File{
			{Name: name, Path: "/nowhere/" + name, Suffix: ".pdf"},
			{Name: "notes.txt", Path: "/nowhere/notes.txt", Suffix: ".txt"},
		}
		res := Run(context.Background(), &output.Logger{}, config.Config{}, plan, files, nil, nil)
		if len(res.PDFFiles) != 1 || res.PDFFiles[0].Name != name {
			t.Errorf("run over %s: PDFFiles = %+v, want [%q]", name, res.PDFFiles, name)
		}
	}
}

// TestRun_Transient pins Result.Transient: true exactly when a message of the
// run is Transient - the flag the server's cache gate reads.
func TestRun_Transient(t *testing.T) {
	for _, transient := range []bool{false, true} {
		def := checks.CheckDef{
			Name:   "skipRepo",
			Scopes: checks.ScopesOf(checks.ScopeRepository),
			RunRepository: func(_ context.Context, repo structs.Repository, _ *checks.Batch, _ []*checks.BoundRule) []structs.Message {
				return []structs.Message{{Content: "skipped", Source: repo, Skipped: true, Transient: transient}}
			},
		}
		plan := checks.NewPlan(map[checks.Scope][]checks.PlanEntry{checks.ScopeRepository: {{
			Def:   &def,
			Batch: &checks.Batch{},
			Rules: []*checks.BoundRule{{Rule: "skipRepo"}},
		}}})
		files := []structs.File{{Name: "a.txt", Path: "/nowhere/a.txt"}}
		res := Run(context.Background(), &output.Logger{}, config.Config{}, plan, files, buildMetadata(), nil)
		if res.Transient != transient {
			t.Errorf("a run whose skip has Transient=%v: Result.Transient = %v", transient, res.Transient)
		}
	}
}

// TestRuleInfo: each rule's message reaches Build's rules argument by rule
// name; a rule without one is absent, and a plan with none gives nil.
func TestRuleInfo(t *testing.T) {
	cfg := testConfig(t)
	if got := RuleInfo(planFor(t, cfg)); got != nil {
		t.Fatalf("no messages: got %+v, want nil", got)
	}
	for i := range cfg.Rules {
		if cfg.Rules[i].Name == "ascii-names" {
			cfg.Rules[i].Message = "Use ASCII names."
		}
	}
	got := RuleInfo(planFor(t, cfg))
	if want := map[string]report.RuleInfo{"ascii-names": {Message: "Use ASCII names."}}; !maps.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
