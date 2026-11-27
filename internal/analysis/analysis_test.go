package analysis

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bodgit/sevenzip"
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
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write fixture %q: %v", name, err)
		}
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

// resetGlobalScanState clears the process-global state the checks accumulate
// into, so each Run starts from the same point.
func resetGlobalScanState() {
	output.GlobalLogger.ClearMessages()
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

	resetGlobalScanState()
	messages := Run(context.Background(), cfg, planFor(t, cfg), files, nil, nil).Messages
	resetGlobalScanState()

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

	resetGlobalScanState()
	messages := Run(context.Background(), cfg, planFor(t, cfg), files, md, nil).Messages
	resetGlobalScanState()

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

	resetGlobalScanState()
	messages := Run(context.Background(), cfg, planFor(t, cfg), files, nil, func(p structs.Progress) {
		calls = append(calls, p)
	}).Messages
	resetGlobalScanState()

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

// TestRun_MergesGlobalAndEngineDiagnostics pins Run as the run's single merge
// point: what other packages still write to output.GlobalLogger and what the
// engine returns by value both come back in one Result.Diagnostics, and the
// buffer is left empty so a second run cannot inherit the first one's notes.
func TestRun_MergesGlobalAndEngineDiagnostics(t *testing.T) {
	cfg := testConfig(t)
	files := buildFiles(t)

	resetGlobalScanState()
	output.GlobalLogger.SetJSONMode(true)
	t.Cleanup(resetGlobalScanState)

	// Stands in for the packages that still emit through the global (readers,
	// collectors, checks): emitted before Run, exactly as a collector's would be.
	output.GlobalLogger.FileWarningOf(structs.File{Path: "/collected/data.csv", Name: "data.csv"}, "planted by a collector")

	// And a file the ENGINE itself will report on: bytes that are not the
	// archive the name claims, so the archive-file-list phase emits into the
	// sink and that diagnostic comes back by value. Both halves of the merge
	// must be present - asserting only the global half leaves "Run drops
	// everything the engine returned" green.
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.zip")
	if err := os.WriteFile(broken, []byte("not a zip at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	files = append(files, structs.ToFile(broken, "", -1, ""))

	res := Run(context.Background(), cfg, planFor(t, cfg), files, nil, nil)

	var fromGlobal, fromEngine bool
	for _, d := range res.Diagnostics {
		if d.Message == "planted by a collector" && d.Subject == "data.csv" {
			fromGlobal = true
		}
		if strings.Contains(d.Message, "archive filelist checks") && d.Subject == "broken.zip" {
			fromEngine = true
		}
	}
	if !fromGlobal {
		t.Errorf("Run did not merge the buffered global diagnostics, got %v", res.Diagnostics)
	}
	if !fromEngine {
		t.Errorf("Run did not merge the diagnostics the engine returned, got %v", res.Diagnostics)
	}
	if buffered := output.GlobalLogger.GetMessages(); len(buffered) != 0 {
		t.Errorf("Run must drain the buffer, it still holds %v", buffered)
	}
}

// TestRun_SetsSevenZipDictionaryLimit pins that Run caps 7z dictionaries at the
// configured total archive memory limit.
func TestRun_SetsSevenZipDictionaryLimit(t *testing.T) {
	prev := sevenzip.MaxDictionarySize()
	t.Cleanup(func() { sevenzip.SetMaxDictionarySize(prev) })
	cfg := testConfig(t)
	cfg.General.MaxTotalArchiveMemory = 12345

	resetGlobalScanState()
	Run(context.Background(), cfg, planFor(t, cfg), nil, nil, nil)
	resetGlobalScanState()

	if got := sevenzip.MaxDictionarySize(); got != 12345 {
		t.Fatalf("dictionary limit = %d, want 12345", got)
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
		res := Run(context.Background(), config.Config{}, plan, files, nil, nil)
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
		res := Run(context.Background(), config.Config{}, plan, files, buildMetadata(), nil)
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
