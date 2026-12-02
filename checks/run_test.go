package checks

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"runtime/metrics"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// TestRunAll_NoFilesNotice pins the single "no files to analyse" notice for an
// empty file set: the repository scope may report its own findings there, but nothing
// else may turn up beside the notice.
func TestRunAll_NoFilesNotice(t *testing.T) {
	plan := compilePlan(t, config.Config{})
	repositoryChecks := map[string]bool{}
	for _, entry := range plan.scope(ScopeRepository) {
		repositoryChecks[entry.Def.Name] = true
	}
	cases := map[string]ProgressFunc{
		"nil progress":     nil,
		"non-nil progress": func(model.Progress) {},
	}
	for name, progress := range cases {
		t.Run(name, func(t *testing.T) {
			messages, _, _ := runAll(context.Background(), &model.Logger{}, plan, nil, progress)
			var notices []model.Message
			for _, m := range messages {
				if m.Subtype == model.AllChecks {
					notices = append(notices, m)
					continue
				}
				if !repositoryChecks[m.Check] {
					t.Errorf("empty set produced %q from check %q - only the notice and the repository checks may report here", m.Content, m.Check)
				}
			}
			if len(notices) != 1 {
				t.Fatalf("expected exactly one no-files notice for an empty set, got %d: %v", len(notices), notices)
			}
			notice := notices[0]
			if notice.Kind == model.Finding {
				t.Error("no-files notice must be Skipped (a non-issue acknowledgement)")
			}
			if notice.Content == "" {
				t.Error("no-files notice must carry a reason and content")
			}
			if _, ok := notice.Source.(model.Repository); !ok {
				t.Errorf("no-files notice should be repository-scoped, got %T", notice.Source)
			}
		})
	}
}

func mockCheckPass(file model.File) []model.Message {
	return []model.Message{{Content: "Check passed"}}
}

func mockCheckFail(file model.File) []model.Message {
	return []model.Message{{Content: "Check failed"}}
}

func TestRunFileChecks(t *testing.T) {
	// A real file-scope check, on a name it would otherwise flag: an empty
	// result proves the filter, not a silent check.
	asciiEntries := func(t *testing.T, rule config.RuleSpec) []PlanEntry {
		t.Helper()
		cfg := config.Config{Rules: []config.RuleSpec{rule}}
		plan := compilePlan(t, cfg)
		for _, entry := range plan.scope(ScopeFile) {
			if entry.Def.Name == "HasOnlyASCII" {
				return []PlanEntry{entry}
			}
		}
		t.Fatal("HasOnlyASCII has no file-scope rule")
		return nil
	}

	tests := []struct {
		name     string
		entries  []PlanEntry
		files    []model.File
		expected []model.Message
	}{
		{
			name:     "Single file, single check pass",
			entries:  []PlanEntry{mockEntry("mockCheckPass", mockCheckPass)},
			files:    []model.File{{Name: "test.txt"}},
			expected: []model.Message{{Content: "Check passed", Check: "mockCheckPass"}},
		},
		{
			name:     "Single file, single check fail",
			entries:  []PlanEntry{mockEntry("mockCheckFail", mockCheckFail)},
			files:    []model.File{{Name: "test.txt"}},
			expected: []model.Message{{Content: "Check failed", Check: "mockCheckFail"}},
		},
		{
			name: "Multiple files, multiple checks",
			entries: []PlanEntry{
				mockEntry("mockCheckPass", mockCheckPass),
				mockEntry("mockCheckFail", mockCheckFail),
			},
			files: []model.File{{Name: "test1.txt"}, {Name: "test2.txt"}},
			expected: []model.Message{
				{Content: "Check passed", Check: "mockCheckPass"},
				{Content: "Check failed", Check: "mockCheckFail"},
				{Content: "Check passed", Check: "mockCheckPass"},
				{Content: "Check failed", Check: "mockCheckFail"},
			},
		},
		{
			name: "Check skipped due to include",
			entries: asciiEntries(t, config.RuleSpec{
				Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
				Include: []string{"other.txt"},
			}),
			files:    []model.File{{Name: "naïve.txt"}},
			expected: nil, // no check ran: no messages
		},
		{
			name: "Check skipped due to exclude",
			entries: asciiEntries(t, config.RuleSpec{
				Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
				Exclude: []string{"naïve.txt"},
			}),
			files:    []model.File{{Name: "naïve.txt"}},
			expected: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := runFileChecks(context.Background(), &Session{}, test.entries, test.files, nil)
			if !reflect.DeepEqual(result, test.expected) {
				t.Errorf("%v: runFileChecks() = %v; want %v", test.name, result, test.expected)
			}
		})
	}
}

// TestArchiveFileListChecks_WalkCapSkipsArchive: an archive past the member
// limit yields exactly one skip acknowledgement and NO checks over its partial
// member list; the same archive under the limit is checked normally.
func TestArchiveFileListChecks_WalkCapSkipsArchive(t *testing.T) {
	path := buildNamedZip(t, []string{"a file.txt", "b file.txt", "c file.txt"})
	archive := model.File{Path: path, Name: "members.zip", DisplayName: "members.zip", IsArchive: true}
	plan := compilePlan(t, config.Config{})
	var nameChecks []PlanEntry
	for _, entry := range plan.scope(ScopeArchiveFileList) {
		if entry.Def.Name == "HasNoWhiteSpace" {
			nameChecks = append(nameChecks, entry)
		}
	}

	const memberLimit = 2
	capped := config.Config{General: &config.GeneralConfig{MaxArchiveMemberCount: memberLimit}}
	msgs := runListChecks(context.Background(), &Session{}, limitsOf(capped), nameChecks, []model.File{archive})
	if len(msgs) != 1 {
		t.Fatalf("expected exactly the archive skip acknowledgement, got %d: %v", len(msgs), msgs)
	}
	if msgs[0].Kind == model.Finding || msgs[0].Content == "" {
		t.Errorf("walk-cap message must be a skip acknowledgement with a reason: %+v", msgs[0])
	}
	// The full sentence: a zip walk has no byte budget to bust, so its
	// acknowledgement names the member cap and nothing else - and cannot be
	// satisfied by the content pass's own member-count message.
	if want := fmt.Sprintf("Member-name checks skipped: more members than maxArchiveMemberCount (%d).", memberLimit); msgs[0].Content != want {
		t.Errorf("skip reason is\n %q\nwant %q", msgs[0].Content, want)
	}
	if src, ok := msgs[0].Source.(model.File); !ok || src.Name != archive.Name {
		t.Errorf("walk-cap message must be attributed to the archive, got %+v", msgs[0].Source)
	}

	// Same archive, limit above the member count: the member names are checked.
	uncapped := config.Config{General: &config.GeneralConfig{MaxArchiveMemberCount: 10}}
	msgs = runListChecks(context.Background(), &Session{}, limitsOf(uncapped), nameChecks, []model.File{archive})
	if len(msgs) != 3 {
		t.Fatalf("expected one whitespace issue per member, got %d: %v", len(msgs), msgs)
	}

	// A zip whose end record puts its file list over the fixed cap: a sparse
	// file, the end record after config.ZipDirectoryMax bytes.
	end := make([]byte, 22)
	binary.LittleEndian.PutUint32(end, 0x06054b50)
	binary.LittleEndian.PutUint16(end[10:], 1)
	binary.LittleEndian.PutUint32(end[12:], 46)
	big := testkit.WriteFile(t, filepath.Join(t.TempDir(), "big.zip"), nil)
	f, err := os.OpenFile(big, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt(end, config.ZipDirectoryMax+1)
	if cerr := f.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	msgs = runListChecks(context.Background(), &Session{}, limitsOf(uncapped), nameChecks, []model.File{{Path: big, Name: "big.zip", DisplayName: "big.zip", IsArchive: true}})
	if want := "Member-name checks skipped: the zip's file list is larger than 64 MiB (fixed)."; len(msgs) != 1 || msgs[0].Content != want {
		t.Errorf("want only %q, got %v", want, msgs)
	}
}

// TestArchiveFileListChecks_BudgetSkipsTarGz: a tar.gz listing that runs out
// of unpacked data is acknowledged for the unpack limit alone, never "member
// count ... or limit" in one sentence.
func TestArchiveFileListChecks_UnpackLimitSkipsTarGz(t *testing.T) {
	path := filepath.Join(t.TempDir(), "members.tar.gz")
	body := strings.Repeat("A", 4096)
	testkit.WriteTarGz(t, path, testkit.Member{"a file.txt", body}, testkit.Member{"b file.txt", body}, testkit.Member{"c file.txt", body})
	archive := model.File{Path: path, Name: "members.tar.gz", DisplayName: "members.tar.gz", IsArchive: true}
	var nameChecks []PlanEntry
	for _, entry := range compilePlan(t, config.Config{}).scope(ScopeArchiveFileList) {
		if entry.Def.Name == "HasNoWhiteSpace" {
			nameChecks = append(nameChecks, entry)
		}
	}

	lim := limitsOf(config.Config{General: &config.GeneralConfig{MaxUnpackedSize: 8192}}) // the third member passes it
	msgs := archiveFileListChecks(context.Background(), &Session{}, lim, nameChecks, archive)
	want := "Member-name checks skipped: unpacked data larger than maxUnpackedSize (8 KiB)."
	if len(msgs) != 1 || msgs[0].Content != want {
		t.Fatalf("want the one unpack-limit note\n %q\ngot %v", want, msgs)
	}
}

// TestArchiveFileListSelectionReadsSubjects drives the real archive-file-list walk over
// members in directories: a "name" subject gates the base name, a "path" subject the
// full path. Nothing else in dispatch extracts them, so a wrong subject selects nothing.
func TestArchiveFileListSelectionReadsSubjects(t *testing.T) {
	archivePath := buildNamedZip(t, []string{"data/report file.csv", "docs/notes file.csv"})
	archive := model.File{Path: archivePath, Name: "members.zip", DisplayName: "members.zip", IsArchive: true}
	const selected = "data/report file.csv"

	cases := []struct {
		name    string
		subject string
		include string
	}{
		{`a "name" subject reads the member's base name`, "name", `^report`},
		{`a "path" subject reads the whole member path`, "path", `^data/`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := planConfig([]config.RuleSpec{{
				Name: "spaces-in-reports", Check: "HasNoWhiteSpace", Enabled: true,
				Scope: []string{"archive-file-list"}, Subject: tc.subject, Include: []string{tc.include},
			}})
			// Only the gated check runs, so every message below is its rule's.
			var nameChecks []PlanEntry
			for _, entry := range compilePlan(t, cfg).scope(ScopeArchiveFileList) {
				if entry.Def.Name == "HasNoWhiteSpace" {
					nameChecks = append(nameChecks, entry)
				}
			}

			msgs := runListChecks(context.Background(), &Session{}, limitsOf(cfg), nameChecks, []model.File{archive})
			if len(msgs) != 1 {
				t.Fatalf("expected the one member the gate admits to be checked, got %d: %v", len(msgs), msgs)
			}
			if src, ok := msgs[0].Source.(model.File); !ok || src.Name != selected {
				t.Errorf("the finding is sourced at %+v, want member %q", msgs[0].Source, selected)
			}
		})
	}
}

// TestArchiveFileListNamelessMemberIsNotTheArchive: a nameless member of an archive
// whose own name has a space is not checked under the archive's name.
func TestArchiveFileListNamelessMemberIsNotTheArchive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "field data.zip")
	if err := os.Rename(buildNamedZip(t, []string{"ok.txt", ""}), path); err != nil {
		t.Fatal(err)
	}
	archive := model.File{Path: path, Name: "field data.zip", DisplayName: "field data.zip", IsArchive: true}
	var nameChecks []PlanEntry
	for _, entry := range compilePlan(t, config.Config{}).scope(ScopeArchiveFileList) {
		if entry.Def.Name == "HasNoWhiteSpace" {
			nameChecks = append(nameChecks, entry)
		}
	}
	if len(nameChecks) == 0 {
		t.Fatal("no HasNoWhiteSpace entry at archive-file-list scope - the test checks nothing")
	}
	msgs := runListChecks(context.Background(), &Session{}, limitsOf(config.Config{}), nameChecks, []model.File{archive})
	if len(msgs) != 0 {
		t.Errorf("the nameless member must not be checked as %q, got %v", archive.Name, msgs)
	}
}

// buildFiles writes a tiny PDF-free file set that makes the file pipeline emit
// messages: a whitespace + keyword hit and a non-ASCII name. PDF-free on
// purpose - the wasm reader's cold compile would dominate the runtime.
func buildFiles(t *testing.T) []model.File {
	t.Helper()
	dir := t.TempDir()

	write := func(name, content string) model.File {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte(content))
		return model.NewFile(path, "", -1, "")
	}

	return []model.File{
		write("notes b.txt", "password in here"), // whitespace + keyword hit
		write("naïve_data.csv", "a,b\n1,2\n"),    // non-ASCII name
	}
}

// buildMetadata returns metadata whose checks all fail, so RunChecks yields a
// known, non-empty message set.
func buildMetadata() *metadata.Package {
	md := &metadata.Package{}
	md.Entity("package", "pkg-one").Field("author", nil, metadata.Required())
	md.Entity("resource", "res-one").Field("description", nil, metadata.Required())
	return md
}

// testConfig loads the shared test config; the engine reads its per-check
// settings from it.
func testConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	return *cfg
}

// planFor compiles the rules the way each frontend does at startup.
func planFor(t *testing.T, cfg config.Config) *Plan {
	t.Helper()
	plan, err := Compile(&cfg, NewRegistry())
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	return plan
}

func isMetadataMessage(m model.Message) bool {
	_, ok := m.Source.(*model.Entity)
	return ok
}

func countFileMessages(messages []model.Message) int {
	n := 0
	for _, m := range messages {
		if _, ok := m.Source.(model.File); ok {
			n++
		}
	}
	return n
}

// TestRun_MetadataMessagesFirst pins the documented order: every metadata
// message precedes every file message.
func TestRun_MetadataMessagesFirst(t *testing.T) {
	cfg := testConfig(t)
	files := buildFiles(t)
	md := buildMetadata()

	want := metadata.Check(md)
	if len(want) == 0 {
		t.Fatal("fixture metadata produced no messages - it no longer pins the order")
	}

	messages := Run(context.Background(), &model.Logger{}, planFor(t, cfg), files, md, nil).Messages

	if len(messages) <= len(want) {
		t.Fatalf("got %d messages, want more than the %d metadata ones", len(messages), len(want))
	}
	for i, m := range want {
		if messages[i].Content != m.Content || messages[i].Check != m.Check {
			t.Fatalf("message %d: got %q/%q, want the metadata message %q/%q",
				i, messages[i].Check, messages[i].Content, m.Check, m.Content)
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

// TestRun_ProgressReachesEngine pins the routing: a non-nil progress must
// reach runAll.
func TestRun_ProgressReachesEngine(t *testing.T) {
	cfg := testConfig(t)
	files := buildFiles(t)

	// The callback only runs on the calling goroutine, so an unguarded slice is
	// safe here.
	var calls []model.Progress

	messages := Run(context.Background(), &model.Logger{}, planFor(t, cfg), files, nil, func(p model.Progress) {
		calls = append(calls, p)
	}).Messages

	if len(calls) == 0 {
		t.Fatal("progress callback never fired - Run did not hand it to runAll")
	}
	last := calls[len(calls)-1]
	if last.Total == 0 || last.Current != last.Total {
		t.Fatalf("progress did not finish: final current %d, total %d", last.Current, last.Total)
	}
	if last.Phase != model.PhaseFinalizing {
		t.Fatalf("the last report came from the %s phase, want the finalizing one", last.Phase)
	}
	if countFileMessages(messages) == 0 {
		t.Fatal("no File-sourced messages - the file pipeline did not run")
	}
}

// runWithDiagnostics runs the pipeline over buildFiles plus an archive named
// name whose bytes are not a zip, with logger holding a collector's warning
// about collected - what a collector emits before Run.
func runWithDiagnostics(t *testing.T, logger *model.Logger, collected, name string) (res Result, fromCollector, fromWalk, fromEngine int) {
	cfg := testConfig(t)
	files := buildFiles(t)
	logger.WarnFile(model.File{Path: "/collected/" + collected, Name: collected}, "planted by a collector")
	broken := filepath.Join(t.TempDir(), name)
	testkit.WriteFile(t, broken, []byte("not a zip at all"))
	files = append(files, model.NewFile(broken, "", -1, ""))

	res = Run(context.Background(), logger, planFor(t, cfg), files, nil, nil)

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

// TestRun_MergesDiagnostics pins that the collectors', the engine's and the parsers'
// diagnostics all come back in one Result.Diagnostics, in emission order, and the logger is left empty.
func TestRun_MergesDiagnostics(t *testing.T) {
	var logger model.Logger
	res, fromCollector, fromWalk, fromEngine := runWithDiagnostics(t, &logger, "data.csv", "broken.zip")
	if fromCollector < 0 || fromWalk < 0 || fromEngine < 0 {
		t.Fatalf("collector %d, walk %d, engine %d: one is missing from %v", fromCollector, fromWalk, fromEngine, res.Diagnostics)
	}
	if fromCollector > fromEngine || fromEngine > fromWalk {
		t.Errorf("collector %d, engine %d, walk %d: want them in that order", fromCollector, fromEngine, fromWalk)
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
			o.res, o.fromCollector, o.fromWalk, o.engine = runWithDiagnostics(t, &model.Logger{}, n[0], n[1])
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
	plan := NewPlan(nil)
	for _, name := range []string{"first.pdf", "second.pdf"} {
		files := []model.File{
			{Name: name, Path: "/nowhere/" + name, Suffix: ".pdf"},
			{Name: "notes.txt", Path: "/nowhere/notes.txt", Suffix: ".txt"},
		}
		res := Run(context.Background(), &model.Logger{}, plan, files, nil, nil)
		if len(res.PDFFiles) != 1 || res.PDFFiles[0].Name != name {
			t.Errorf("run over %s: PDFFiles = %+v, want [%q]", name, res.PDFFiles, name)
		}
	}
}

// TestRun_Transient pins Result.Transient: true exactly when a message of the
// run is Transient - the flag the server's cache gate reads.
func TestRun_Transient(t *testing.T) {
	for _, transient := range []bool{false, true} {
		ct := CheckType{
			Name:   "skipRepo",
			Scopes: ScopesOf(ScopeRepository),
			RunRepository: func(_ context.Context, repo model.Repository, _ *Batch, _ []*BoundRule) []model.Message {
				return []model.Message{{Content: "skipped", Source: repo, Kind: model.Skip, Transient: transient}}
			},
		}
		plan := NewPlan(map[Scope][]PlanEntry{ScopeRepository: {{
			Def:   &ct,
			Batch: &Batch{},
			Rules: []*BoundRule{{Rule: "skipRepo"}},
		}}})
		files := []model.File{{Name: "a.txt", Path: "/nowhere/a.txt"}}
		res := Run(context.Background(), &model.Logger{}, plan, files, buildMetadata(), nil)
		if res.Transient != transient {
			t.Errorf("a run whose skip has Transient=%v: Result.Transient = %v", transient, res.Transient)
		}
	}
}

// writeTempFiles creates n small real files so the file checks have something
// to stat/read, and returns them as model.File values.
func writeTempFiles(t *testing.T, n int) []model.File {
	t.Helper()
	dir := t.TempDir()
	files := make([]model.File, 0, n)
	for i := 0; i < n; i++ {
		path := filepath.Join(dir, "file"+string(rune('a'+i))+".txt")
		testkit.WriteFile(t, path, []byte("hello"))
		files = append(files, model.File{Name: filepath.Base(path), Path: path})
	}
	return files
}

// TestRunAll_CancelledContext_ReturnsPromptly asserts the analysis hard
// timeout is real for the checks phase: with an already-expired context the
// engine stops between files instead of scanning the whole set.
func TestRunAll_CancelledContext_ReturnsPromptly(t *testing.T) {
	files := writeTempFiles(t, 4)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // expired before the checks start

	done := make(chan []model.Message, 1)
	go func() {
		messages, _, _ := runAll(ctx, &model.Logger{}, compilePlan(t, config.Config{}), files, nil)
		done <- messages
	}()

	select {
	case <-done:
		// Returned promptly - content does not matter (a file in progress may
		// finish); the contract is coarse-grained early exit, not zero output.
	case <-time.After(5 * time.Second):
		t.Fatal("runAll did not return promptly on a cancelled context")
	}
}

// TestRunFileChecks_CancelledMidScan_ReturnsPromptly pins that a context cancelled
// while the pool is busy ends the collect loop once the workers exit: a hang here
// would stall the one-analysis server slot.
func TestRunFileChecks_CancelledMidScan_ReturnsPromptly(t *testing.T) {
	// No files are created on disk: the mock check below never opens them, and
	// dispatch selects on the name alone.
	files := make([]model.File, 0, 200)
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("file%03d.txt", i)
		files = append(files, model.File{Name: name, Path: filepath.Join("testdata-none", name)})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // the mock cancels mid-scan; this covers the paths where it does not
	var run atomic.Int32
	slow := mockEntry("slow", func(model.File) []model.Message {
		if run.Add(1) == 4 { // cancel once the pool is under way
			cancel()
		}
		time.Sleep(2 * time.Millisecond)
		return nil
	})

	done := make(chan struct{})
	go func() {
		runFileChecks(ctx, &Session{}, []PlanEntry{slow}, files, nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runFileChecks did not return after mid-scan cancellation")
	}
	// Returning is not enough: it must have returned because the scan was cut
	// short. Only the items already running when the cancel landed can finish,
	// which is a small fraction of the file set.
	if ran := run.Load(); ran >= int32(len(files)) {
		t.Fatalf("cancellation did not cut the scan short: %d of %d files were checked", ran, len(files))
	}
}

// buildParityFixture writes a PDF-free file set covering the check groups
// the engine dispatches: plain-file name/content checks, an archive's
// member-name walk, its content scan, and the repository-wide checks.
func buildParityFixture(t *testing.T) []model.File {
	t.Helper()
	dir := t.TempDir()

	write := func(name, content string) model.File {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte(content))
		return model.NewFile(path, "", -1, "")
	}

	zipPath := writeZipFixture(t, dir)

	return []model.File{
		write("notes b.txt", "password in here"),   // whitespace + keyword hit
		write("naïve_data.csv", "a,b\n1,2\n"),      // non-ASCII name
		write(strings.Repeat("x", 70)+".txt", "x"), // over-long name
		write(".Rhistory", "history"),              // disallowed name
		model.NewFile(zipPath, "", -1, ""),         // archive: name walk + content scan
	}
}

// writeZipFixture writes dir/bundle.zip: one member with whitespace in its name and
// one with a keyword in its content, so both archive walks have something to find.
func writeZipFixture(tb testing.TB, dir string) string {
	tb.Helper()
	return testkit.WriteZip(tb, filepath.Join(dir, "bundle.zip"),
		testkit.Member{"member one.txt", "harmless"},
		testkit.Member{"b_member.txt", "password"},
	)
}

// messageKey canonicalises a Message for multiset comparison. Message itself
// is not a map key: Source is an interface that may hold a Repository, whose
// Files slice makes it non-comparable.
func messageKey(m model.Message) string {
	var source string
	switch s := m.Source.(type) {
	case model.File:
		source = strings.Join([]string{s.Path, s.Name, s.DisplayName, s.ArchiveName}, "\x1f")
	case model.Repository:
		source = fmt.Sprintf("repository(%d files)", len(s.Files))
	default:
		source = fmt.Sprintf("%T", m.Source)
	}
	return strings.Join([]string{m.Check, m.Content, fmt.Sprint(m.Kind != model.Finding), source}, "\x1e")
}

func messageMultiset(messages []model.Message) map[string]int {
	counts := make(map[string]int, len(messages))
	for _, m := range messages {
		counts[messageKey(m)]++
	}
	return counts
}

// progressCall records one ProgressFunc invocation.
type progressCall struct {
	current int
	total   int
}

// assertEngineParity runs the engine over files without and with a progress
// callback and asserts the two runs agree. Message order is not part of the contract - the parallel path finishes files
// out of order - so the comparison is over multisets.
func assertEngineParity(t *testing.T, cfg config.Config, files []model.File) {
	t.Helper()

	plan := compilePlan(t, cfg)

	plain, _, _ := runAll(context.Background(), &model.Logger{}, plan, files, nil)

	// Ticks are emitted from the pool's collect loop, which is this goroutine,
	// so an unguarded slice is safe here. Ticking from a worker breaks it.
	var calls []progressCall
	withProgress, _, _ := runAll(context.Background(), &model.Logger{}, plan, files, func(p model.Progress) {
		calls = append(calls, progressCall{current: p.Current, total: p.Total})
	})

	// Anti-vacuity: the repository checks alone (HasReadme fires on any fixture)
	// must not keep this test green - the file pipeline has to produce messages.
	fileMessages := 0
	for _, m := range plain {
		if _, ok := m.Source.(model.File); ok {
			fileMessages++
		}
	}
	if fileMessages == 0 {
		t.Fatal("fixture produced no File-sourced messages - it no longer exercises the file pipeline")
	}

	assertProgressAccounting(t, calls)

	want, got := messageMultiset(plain), messageMultiset(withProgress)
	var diffs []string
	for key, n := range want {
		if got[key] != n {
			diffs = append(diffs, fmt.Sprintf("progress=nil:%d progress=func:%d: %s", n, got[key], key))
		}
	}
	for key, n := range got {
		if _, seen := want[key]; !seen {
			diffs = append(diffs, fmt.Sprintf("progress=nil:0 progress=func:%d: %s", n, key))
		}
	}
	if len(diffs) > 0 {
		sort.Strings(diffs)
		t.Fatalf("progress reporting changed the messages:\n%s", strings.Join(diffs, "\n"))
	}
}

// assertProgressAccounting pins the progress contract the TUI renders: the
// counter never goes backwards, never exceeds the announced total, and ends
// exactly on it (a stuck-below-total bar is a drift symptom).
func assertProgressAccounting(t *testing.T, calls []progressCall) {
	t.Helper()
	if len(calls) == 0 {
		t.Fatal("progress callback never fired")
	}
	previous := 0
	for i, c := range calls {
		if c.current < previous {
			t.Fatalf("progress went backwards at call %d: %d after %d", i, c.current, previous)
		}
		if c.current > c.total {
			t.Fatalf("progress overran at call %d: current %d > total %d", i, c.current, c.total)
		}
		previous = c.current
	}
	last := calls[len(calls)-1]
	if last.total == 0 || last.current != last.total {
		t.Fatalf("progress did not finish: final current %d, total %d", last.current, last.total)
	}
}

// TestRunAll_ProgressParity pins that progress reporting does not change
// results: a nil and a non-nil callback must produce the same messages.
func TestRunAll_ProgressParity(t *testing.T) {
	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	files := buildParityFixture(t)

	// Multi-file: runFileChecks takes its parallel branch.
	assertEngineParity(t, *cfg, files)

	// Single file: the same branch goes sequential (threshold is 2 files), which
	// the run above never reaches.
	assertEngineParity(t, *cfg, files[:1])

	// A .tar.gz over the content-scan cap: dispatch takes it away from both archive
	// passes, so only the skip acknowledgement is produced - pinned on the progress path.
	capped := *cfg
	general := *cfg.General
	general.MaxFileSize = 1
	capped.General = &general
	assertEngineParity(t, capped, append(files, tarGzFixture(t)))

	// The same .tar.gz under the cap, with a member-scope keyword rule admitting it:
	// dispatch fuses the content scan and the name walk into one decompression, pinned
	// here on the progress path.
	fused := planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
	assertEngineParity(t, fused, []model.File{tarGzFixture(t)})
}

// TestRunAll_ProgressTotalCountsDispatchedItems pins the announced total to
// the dispatched work items: a file filtered out by every file-scope check is not
// counted, or the bar sticks below 100%.
func TestRunAll_ProgressTotalCountsDispatchedItems(t *testing.T) {
	const excluded = "naïve_data.csv"
	exclude := []string{"^" + regexp.QuoteMeta(excluded) + "$"}
	cfg := withRequiredAnchors(planConfig([]config.RuleSpec{
		{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Exclude: exclude},
		{Name: "HasNoWhiteSpace", Check: "HasNoWhiteSpace", Enabled: true, Exclude: exclude},
		{Name: "IsValidName", Check: "IsValidName", Enabled: true, Exclude: exclude},
		{Name: "HasFileNameSpecialChars", Check: "HasFileNameSpecialChars", Enabled: true, Exclude: exclude},
		{Name: "IsFileNameTooLong", Check: "IsFileNameTooLong", Enabled: true, Exclude: exclude},
		{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Exclude: exclude,
			Params: []map[string]interface{}{
				{"keywords": []string{"password"}, "info": "Possible credentials in file"},
			}},
	}))
	plan := compilePlan(t, cfg)

	// Anti-vacuity: EVERY file-scope rule must refuse the file - a check
	// entering as an unfiltered default rule, or one more rule beside a
	// filtering one, would dispatch it again.
	naive := model.File{Name: excluded, RelPath: excluded}
	var subjects gateSubjects
	subjects.set(naive)
	for _, entry := range plan.scope(ScopeFile) {
		for _, rule := range entry.Rules {
			if rule.match(&subjects) {
				t.Fatalf("rule %q of check %q admits %q - it would still be dispatched", rule.Rule, entry.Def.Name, excluded)
			}
		}
	}

	files := buildParityFixture(t)
	found := false
	for _, file := range files {
		if file.Name == excluded {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("fixture no longer holds %q - no file is filtered out and the case is vacuous", excluded)
	}

	// Ticks come from the collect loop, this goroutine - see assertEngineParity.
	var calls []progressCall
	runAll(context.Background(), &model.Logger{}, plan, files, func(p model.Progress) {
		calls = append(calls, progressCall{current: p.Current, total: p.Total})
	})

	assertProgressAccounting(t, calls)
}

// progressFiles builds n files in memory. Nothing is written to disk: the mock
// check never opens them and dispatch selects on the name alone.
func progressFiles(n int) []model.File {
	files := make([]model.File, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("file%04d.txt", i)
		files = append(files, model.File{Name: name, Path: filepath.Join("testdata-none", name)})
	}
	return files
}

// TestRunAll_ReportsPhasesAndFileCounts pins what the engine reports: the
// phase of each report, the Start flag, and the file phase's counts, which open at
// nothing done and end on the size of the dispatched work list.
func TestRunAll_ReportsPhasesAndFileCounts(t *testing.T) {
	files := progressFiles(6)
	plan := NewPlan(map[Scope][]PlanEntry{
		ScopeFile: {mockEntry("counted", func(model.File) []model.Message { return nil })},
	})

	// Reports arrive on the collect loop's goroutine, which is this one, so an
	// unguarded slice is safe here.
	var reports []model.Progress
	runAll(context.Background(), &model.Logger{}, plan, files, func(p model.Progress) {
		reports = append(reports, p)
	})

	opened := 0
	var ticks []int
	var tail []model.ProgressPhase
	for _, p := range reports {
		if p.Phase != model.PhaseFileChecks {
			tail = append(tail, p.Phase)
			continue
		}
		if p.Total != len(files) {
			t.Fatalf("a file phase report announced a total of %d, want the %d dispatched items", p.Total, len(files))
		}
		if p.Start {
			opened++
			if p.Current != 0 {
				t.Fatalf("the file phase opened with %d items already done", p.Current)
			}
			continue
		}
		ticks = append(ticks, p.Current)
	}

	if opened != 1 {
		t.Fatalf("the file phase must announce itself exactly once, got %d reports with nothing done", opened)
	}
	if len(ticks) == 0 {
		t.Fatal("the file phase never reported a count - a frontend cannot reconstruct one")
	}
	previous := 0
	for i, tick := range ticks {
		if tick <= previous {
			t.Fatalf("count %d did not advance: %d after %d", i, tick, previous)
		}
		previous = tick
	}
	if last := ticks[len(ticks)-1]; last != len(files) {
		t.Fatalf("the file phase ended at %d of %d dispatched items", last, len(files))
	}

	// The phases behind the file phase report once each, in dispatch order.
	want := []model.ProgressPhase{model.PhaseArchiveFileList, model.PhaseArchiveContent, model.PhaseRepository, model.PhaseFinalizing}
	if !slices.Equal(tail, want) {
		t.Fatalf("phases reported after the file phase: got %v, want %v", tail, want)
	}
}

// TestDiagnosticsSurviveCancellation covers the one behaviour the run's
// logger actually risks: a diagnostic emitted by a worker during a run that
// is being cancelled must still come back.
func TestDiagnosticsSurviveCancellation(t *testing.T) {
	files := writeTempFiles(t, 8)
	ctx, cancel := context.WithCancel(context.Background())

	var once sync.Once
	panicking := mockEntry("panicking", func(model.File) []model.Message {
		// Cancel from inside the first check, so the cancellation lands while
		// the pool is running, then panic to emit a diagnostic.
		once.Do(cancel)
		panic("boom: simulated check bug")
	})

	plan := NewPlan(map[Scope][]PlanEntry{ScopeFile: {panicking}})
	_, diags, _ := runAll(ctx, &model.Logger{}, plan, files, nil)

	if len(diags) == 0 {
		t.Fatal("a cancelled run dropped the diagnostics its workers had already produced")
	}
	for _, d := range diags {
		if !strings.Contains(d.Message, "internal error") {
			t.Errorf("unexpected diagnostic: %+v", d)
		}
	}
}

// assertPanicDiagnostic fails unless the panic notice is among diags.
func assertPanicDiagnostic(t *testing.T, diags []model.Diagnostic) {
	t.Helper()
	for _, d := range diags {
		if d.Level == model.DiagError && strings.Contains(d.Message, "internal error") {
			return
		}
	}
	t.Fatalf("no panic diagnostic came back from this phase, got %v", diags)
}

// TestArchiveGuardPanicSkipsEveryCheckOfThePass drives each whole-archive guard
// into its recover path. Every check of the pass is acknowledged once on the
// archive, including one listed in both entry lists of the fused walk.
func TestArchiveGuardPanicSkipsEveryCheckOfThePass(t *testing.T) {
	// A nil rule panics in (*BoundRule).Match, called by matchRules while
	// memberNameChecks selects the checks for a member - before
	// safeRunCheck runs, so only the whole-archive guard can recover it.
	broken := mockEntry("broken", nil)
	broken.Rules = []*BoundRule{nil}
	healthy := mockEntry("healthy", func(model.File) []model.Message { return nil })
	memberOnly := mockEntry("memberOnly", func(model.File) []model.Message { return nil })

	tests := []struct {
		name    string
		archive model.File
		run     func(sess *Session, archive model.File) []model.Message
		want    []string
	}{
		{
			name:    "file-list pass",
			archive: model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", IsArchive: true},
			run: func(sess *Session, archive model.File) []model.Message {
				return runListChecks(context.Background(), sess, limitsOf(config.Config{}),
					[]PlanEntry{broken, healthy}, []model.File{archive})
			},
			want: []string{"broken", "healthy"},
		},
		{
			name:    "stream-list pass",
			archive: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", IsArchive: true},
			run: func(sess *Session, archive model.File) []model.Message {
				return runMemberChecks(context.Background(), sess, limitsOf(config.Config{}),
					[]PlanEntry{broken, healthy}, []PlanEntry{healthy, memberOnly}, []model.File{archive})
			},
			want: []string{"broken", "healthy", "memberOnly"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess := &Session{logger: &model.Logger{}}
			messages := tt.run(sess, tt.archive)
			assertPanicDiagnostic(t, sess.logger.Drain())

			if len(messages) != len(tt.want) {
				t.Fatalf("expected one skip per distinct check %v, got %v", tt.want, messages)
			}
			for _, check := range tt.want {
				if !slices.ContainsFunc(messages, func(m model.Message) bool { return m.Check == check }) {
					t.Errorf("expected a skip of %s, got %v", check, messages)
				}
			}
			for _, m := range messages {
				assertPanicSkip(t, m, m.Check, tt.archive, m.Check+" skipped for the archive members: internal error in the check.")
			}
		})
	}
}

// withSecretsRule adds an enabled secrets rule to cfg, its scanner a stand-in
// script that reports no finding. With it on, Session.Begin serves the phases
// copies of the plan's entries, and the report must still recognise them.
func withSecretsRule(t *testing.T, cfg config.Config) config.Config {
	t.Helper()
	cfg.Rules = append(slices.Clone(cfg.Rules), testkit.SilentSecretsRule(t))
	return cfg
}

// TestRepositoryRuleNarrowsFileSet pins that a repository rule's selector narrows the
// file set seen by HasReadme and by ReadMeContainsTOC, which share that rule.
func TestRepositoryRuleNarrowsFileSet(t *testing.T) {
	dir := t.TempDir()
	readme := filepath.Join(dir, "readme.md")
	testkit.WriteFile(t, readme, []byte("lists nothing\n"))
	files := []model.File{
		{Path: readme, Name: "readme.md", RelPath: "readme.md"},
		{Path: filepath.Join(dir, "data.csv"), Name: "data.csv", RelPath: "raw/data.csv"},
	}

	// Unnarrowed: the readme is seen, and the excluded file is missing from it.
	wide := compilePlan(t, planConfig([]config.RuleSpec{
		{Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Params: []map[string]interface{}{{"readme_names": []string{"readme.md"}}}},
	}))
	report := func(plan *Plan) map[string]string {
		out := map[string]string{}
		for _, m := range runRepositoryChecks(context.Background(), &Session{}, plan.scope(ScopeRepository), files) {
			out[m.Check] = m.Content
		}
		return out
	}
	if got := report(wide); got["HasReadme"] != "" || !strings.Contains(got["ReadMeContainsTOC"], "data.csv") {
		t.Fatalf("without a selector both checks must see every file: %v", got)
	}

	// Narrowed to raw/: the readme is no longer in the set, so HasReadme reports
	// it missing and the TOC check has nothing to check.
	narrow := compilePlan(t, planConfig([]config.RuleSpec{
		{
			Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Include: []string{"^raw/"},
			Params:  []map[string]interface{}{{"readme_names": []string{"readme.md"}}},
		},
	}))
	got := report(narrow)
	if got["HasReadme"] == "" {
		t.Error("a selector that excludes the readme must make HasReadme report it missing")
	}
	if _, reported := got["ReadMeContainsTOC"]; reported {
		t.Error("ReadMeContainsTOC shares HasReadme's rule, so it must see the same narrowed set")
	}
}

// TestOversizedFileAcknowledgedOnce: the file pass acknowledges an over-cap plain
// file, the package totals an archive, none twice. A zip, tar or 7z over its total
// is still listed: being no valid container, it draws the corrupt-archive ack.
func TestOversizedFileAcknowledgedOnce(t *testing.T) {
	dir := t.TempDir()
	var files []model.File
	for _, name := range []string{"data.zip", "data.tar", "data.7z", "data.tar.gz", "data.gz", "data.txt"} {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte("password"))
		files = append(files, model.NewFile(path, name, -1, ""))
	}

	cfg := planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
	// One-byte caps put every fixture over its gate.
	g := cfg.General
	g.MaxFileSize, g.MaxSizeZip, g.MaxSize7z, g.MaxSizeTar, g.MaxSizeTarGz = 1, 1, 1, 1, 1
	plan := compilePlan(t, cfg)

	messages, _, _ := runAll(context.Background(), &model.Logger{}, plan, files, nil)

	// The unreadable archives draw unrelated findings and diagnostics; only the
	// skip acknowledgements are this test's business.
	const corruptListAck = "Member-name checks skipped: the archive is corrupt or not a valid archive."
	acknowledged := map[string][]string{}
	for _, m := range messages {
		if m.Kind != model.Skip {
			continue
		}
		src, ok := m.Source.(model.File)
		if !ok {
			t.Fatalf("skip acknowledgement without a file source: %+v", m)
		}
		if m.Content == corruptListAck && (m.Check != "" || m.Transient) {
			t.Errorf("%s: a corrupt archive's name-list ack is a cached skip without a check: %+v", src.Name, m)
		}
		acknowledged[src.Name] = append(acknowledged[src.Name], m.Content)
	}
	want := map[string][]string{
		"data.zip": {"Content scan skipped: the zip archives", corruptListAck},
		"data.tar": {"Content scan skipped: the tar archives", corruptListAck},
		"data.7z":  {"Content scan skipped: the 7z archives", corruptListAck},
		// Listing a tar.gz costs a decompression: it loses its name checks too.
		"data.tar.gz": {"Content scan and member-name checks skipped: the tar.gz"},
		// A bare .gz is no format the archive passes take: file scope owns it.
		"data.gz":  {"Content scan skipped:"},
		"data.txt": {"Content scan skipped:"},
	}
	for name, prefixes := range want {
		got := acknowledged[name]
		if len(got) != len(prefixes) {
			t.Errorf("%s: %d skip acknowledgements, want exactly %d: %v", name, len(got), len(prefixes), got)
			continue
		}
		for _, prefix := range prefixes {
			n := 0
			for _, content := range got {
				if strings.HasPrefix(content, prefix) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: acknowledged as %q, want exactly one %q", name, got, prefix)
			}
		}
	}
}

// tarGzMember is the fixture archive's only member: the whitespace in its NAME
// is a file-list finding and the keyword in its BODY a member-pass one, so a
// pass that opens the archive against the refusal leaves a visible trace.
const tarGzMember = "notes file.txt"

// tarGzFixture writes a VALID one-member .tar.gz. Valid on purpose: an archive
// refused on its SIZE has to be one both archive passes could otherwise walk -
// corrupt bytes would stop each of them for the wrong reason and prove nothing.
func tarGzFixture(t *testing.T) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data.tar.gz")
	testkit.WriteTarGz(t, path, testkit.Member{tarGzMember, "a password inside"})
	return model.NewFile(path, "data.tar.gz", -1, "")
}

// TestOverCapTarGzRefusedByBothArchivePasses: a .tar.gz over maxSizeTarGz is
// opened by NEITHER archive pass (listing it costs a decompression): no member
// finding, no diagnostic, one note.
func TestOverCapTarGzRefusedByBothArchivePasses(t *testing.T) {
	archive := tarGzFixture(t)
	cfg := planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
	cfg.General.MaxSizeTarGz = 1
	plan := compilePlan(t, cfg)

	messages, diags, _ := runAll(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)
	var got, opened []model.Message
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok || src.Path != archive.Path {
			continue
		}
		// A member carries the ARCHIVE's path under its own name, so
		// anything filed under the member name is a walk that happened.
		if src.Name == tarGzMember {
			opened = append(opened, m)
			continue
		}
		got = append(got, m)
	}
	if len(opened) > 0 {
		t.Errorf("neither archive pass may open it, yet its member drew findings: %v", opened)
	}
	for _, d := range diags {
		if strings.Contains(d.Message, archive.Name) {
			t.Errorf("neither archive pass may read it, yet a diagnostic reports on it: %s", d.Message)
		}
	}
	want := []string{": Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (1 byte) in total."}
	var notes []string
	for _, m := range got {
		if m.Kind == model.Finding {
			t.Errorf("the refusal must be a skip acknowledgement carrying its reason: %+v", m)
		}
		notes = append(notes, m.Check+": "+m.Content)
	}
	if !slices.Equal(notes, want) {
		t.Errorf("acknowledgements are\n %q\nwant %q", notes, want)
	}
}

// TestArchiveTotals pins the package totals: per type, first fit in RelPath
// order, a stat error counting 0; only archives with content work count, a
// tar.gz also with name checks alone.
func TestArchiveTotals(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, size int) model.File {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, bytes.Repeat([]byte("x"), size))
		return model.NewFile(path, name, -1, "")
	}
	// c.zip is listed first but sorts after a and b; d.zip still fits after it.
	files := []model.File{file("c.zip", 6), file("a.zip", 6), file("b.zip", 3), file("d.zip", 1), file("e.7z", 6),
		file("f.tar.gz", 11), file("g.tar", 4), file("big.txt", 20), model.NewFile(filepath.Join(dir, "gone.zip"), "gone.zip", 0, "")}
	lim := config.Limits{MaxSizeZip: 10, MaxSize7z: 5, MaxSizeTar: 3, MaxSizeTarGz: 10}
	plan := compilePlan(t, fusedWalkConfig())
	list, members := plan.scope(ScopeArchiveFileList), plan.scope(ScopeArchiveMember)
	refusedNotes := func(notes []model.Message, refused map[string]bool) []string {
		var got []string
		for _, n := range notes {
			src := n.Source.(model.File)
			if !refused[src.Path] || n.Check != "" {
				t.Errorf("note %+v does not match the verdicts %v", n, refused)
			}
			got = append(got, src.Name+": "+n.Content)
		}
		if len(refused) != len(got) {
			t.Errorf("%d verdicts, %d notes", len(refused), len(got))
		}
		return got
	}

	want := []string{"c.zip: Content scan skipped: the zip archives of this package are larger than maxSizeZip (10 bytes) in total.",
		"e.7z: Content scan skipped: the 7z archives of this package are larger than maxSize7z (5 bytes) in total.",
		"f.tar.gz: Content scan and member-name checks skipped: the tar.gz archives of this package are larger than maxSizeTarGz (10 bytes) in total.",
		"g.tar: Content scan skipped: the tar archives of this package are larger than maxSizeTar (3 bytes) in total."}
	if got := refusedNotes(archiveTotals(lim, nil, list, members, files)); !slices.Equal(got, want) {
		t.Errorf("refused %q, want %q", got, want)
	}
	noNames := []string{want[0], want[1], "f.tar.gz: Content scan skipped: the tar.gz archives of this package are larger than maxSizeTarGz (10 bytes) in total.", want[3]}
	if got := refusedNotes(archiveTotals(lim, nil, nil, members, files)); !slices.Equal(got, noNames) {
		t.Errorf("no name checks: refused %q, want %q", got, noNames)
	}
	if got := refusedNotes(archiveTotals(lim, nil, list, nil, files)); !slices.Equal(got, want[2:3]) {
		t.Errorf("name checks alone: refused %q, want %q", got, want[2:3])
	}
	if got := refusedNotes(archiveTotals(lim, nil, nil, nil, files)); got != nil {
		t.Errorf("nothing scheduled: refused %q, want none", got)
	}
	// Equal RelPaths: the Path decides, whatever the input order.
	dup := func(name string) model.File { f := file(name, 6); f.RelPath = "dup.zip"; return f }
	if _, refused := archiveTotals(lim, nil, nil, members, []model.File{dup("y.zip"), dup("x.zip")}); len(refused) != 1 || !refused[filepath.Join(dir, "y.zip")] {
		t.Errorf("equal RelPaths: refused %v, want only y.zip", refused)
	}
}

// fusedWalkConfig is the one-rule config the fused-walk tests run: a keyword the
// fixture members carry, over the check's own scopes (file and archive-member),
// so a member-scope entry admits the container and the content walk happens.
func fusedWalkConfig() config.Config {
	return planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
}

// runPipeline runs the whole pipeline over files and reports its messages
// together with the number of tar.gz streams it decompressed.
func runPipeline(t *testing.T, cfg config.Config, files []model.File) ([]model.Message, int64) {
	t.Helper()
	plan := compilePlan(t, cfg)

	before := parsers.TarGzStreamOpens()
	messages, _, _ := runAll(context.Background(), &model.Logger{}, plan, files, nil)
	opens := parsers.TarGzStreamOpens() - before
	return messages, opens
}

// TestAtCapTarGzWalkedOnce pins that at the cap, not over it, a .tar.gz is walked once
// for both archive scopes and nothing about it is acknowledged as skipped.
func TestAtCapTarGzWalkedOnce(t *testing.T) {
	archive := tarGzFixture(t)
	info, err := os.Stat(archive.Path)
	if err != nil {
		t.Fatalf("stat fixture: %v", err)
	}

	cfg := fusedWalkConfig()
	// At exactly the package total the archive is still walked; maxFileSize
	// binds its member, not the container.
	cfg.General.MaxSizeTarGz, cfg.General.MaxFileSize = info.Size(), int64(len("a password inside"))

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	found := map[string]int{}
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		if m.Kind != model.Finding {
			t.Errorf("an archive under the cap must not be acknowledged as skipped: %q", m.Content)
			continue
		}
		if src.Name == tarGzMember {
			found[m.Check]++
		}
	}
	// The whitespace in the member name is a file-list finding, the keyword in
	// its body a member-scope one - both off the single walk that produced them.
	if found["HasNoWhiteSpace"] != 1 {
		t.Errorf("expected the member name to be checked once, got %d findings: %v", found["HasNoWhiteSpace"], found)
	}
	if found["IsFreeOfKeywords"] != 1 {
		t.Errorf("expected the member body to be scanned once, got %d findings: %v", found["IsFreeOfKeywords"], found)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want exactly 1", opens)
	}
}

// tarGzTree writes a .tar.gz holding dirs directory entries in front of
// members regular members, each carrying the keyword.
func tarGzTree(t *testing.T, dirs, members int) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create tar.gz: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for i := range dirs {
		header := &tar.Header{Name: fmt.Sprintf("dir %d/", i), Mode: 0o700, Typeflag: tar.TypeDir}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write directory header: %v", err)
		}
	}
	body := []byte("a password inside")
	for i := range members {
		header := &tar.Header{Name: fmt.Sprintf("notes %d.txt", i), Mode: 0o600, Size: int64(len(body))}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write member header: %v", err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("write member: %v", err)
		}
	}
	for _, closer := range []io.Closer{tw, gz, f} {
		if err := closer.Close(); err != nil {
			t.Fatalf("close tar.gz: %v", err)
		}
	}
	return model.NewFile(path, "tree.tar.gz", -1, "")
}

// TestFusedWalkStoppedByUnpackLimitChecksNamesSoFar: a tar.gz walk the
// unpack limit stops part-way has seen the names before that point.
func TestFusedWalkStoppedByUnpackLimitChecksNamesSoFar(t *testing.T) {
	const members = 20
	archive := tarGzTree(t, 0, members)

	cfg := fusedWalkConfig()
	// Each member costs ~1 KiB of tar stream: the 4 KiB limit stops the walk
	// after a few of them.
	cfg.General.MaxUnpackedSize = 4096
	cfg.General.MaxFileSize = 1024

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	names := 0
	var notes []string
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Kind != model.Finding && src.Name == archive.Name:
			notes = append(notes, m.Check+": "+m.Content)
		case m.Check == "HasNoWhiteSpace":
			names++
		}
	}
	if names == 0 || names >= members {
		t.Errorf("the names before the stop must be checked and none after it, got %d of %d", names, members)
	}
	want := []string{
		"IsFreeOfKeywords: Content scan incomplete: unpacked data larger than maxUnpackedSize (4 KiB); the remaining members were not scanned.",
		": Member-name checks incomplete: unpacking stopped before the end of the archive; later names were not checked.",
	}
	if !slices.Equal(notes, want) {
		t.Errorf("notes\n %q\nwant %q", notes, want)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want 1", opens)
	}

	// A transient problem in the walk makes the list note transient too: the
	// server must not cache it.
	reg := NewRegistry()
	i := reg.index["IsFreeOfKeywords"]
	run := reg.defs[i].RunFile
	reg.defs[i].RunFile = func(ctx context.Context, f model.File, s Scope, b *Batch, r []*BoundRule) []model.Message {
		return append(run(ctx, f, s, b, r), model.Message{Kind: model.Skip, Transient: true})
	}
	cfg = withRequiredAnchors(cfg)
	plan, err := Compile(&cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	messages, _, _ = runAll(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)
	stopped := slices.IndexFunc(messages, func(m model.Message) bool { return m.Content == want[1][2:] })
	if stopped < 0 || !messages[stopped].Transient {
		t.Errorf("want %q, Transient, after a transient walk; got %+v", want[1][2:], messages)
	}
}

// TestFusedWalkTruncatedMemberListChecksTheFirstNames: the fused walk's
// member list is bounded like the file-list pass's: past the bound it keeps
// the first names.
func TestFusedWalkTruncatedMemberListChecksTheFirstNames(t *testing.T) {
	const memberCap = 4
	// Five headers over the cap, two unpack candidates under it.
	archive := tarGzTree(t, 3, 2)

	cfg := fusedWalkConfig()
	cfg.General.MaxArchiveMemberCount = memberCap

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	content, names := 0, 0
	var skips []model.Message
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Kind != model.Finding && src.Name == archive.Name:
			skips = append(skips, m)
		case m.Check == "IsFreeOfKeywords" && src.ArchiveName != "":
			content++
		case m.Check == "HasNoWhiteSpace":
			names++
		}
	}
	if content != 2 {
		t.Errorf("the content walk counts unpack candidates, so both members must still be scanned, got %d findings", content)
	}
	// The first four headers: three folders and one member, every name with a
	// space in it.
	if names != memberCap {
		t.Errorf("the first %d names must be checked, got %d findings", memberCap, names)
	}
	if len(skips) != 1 {
		t.Fatalf("a partial member list is acknowledged exactly once, got %d: %v", len(skips), skips)
	}
	want := fmt.Sprintf("Member-name checks incomplete: more members than maxArchiveMemberCount (%d); later names were not checked.", memberCap)
	if skips[0].Content != want {
		t.Errorf("the acknowledgement is\n %q\nwant %q", skips[0].Content, want)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want 1: no second walk to list it", opens)
	}
}

// TestUnreadableArchiveAcknowledgedOncePerPass pins one acknowledgement per pass for an
// unreadable archive, through the zip passes and the fused tar.gz walk alike; a corrupt
// archive is acknowledged the same way, worded as corrupt.
func TestUnreadableArchiveAcknowledgedOncePerPass(t *testing.T) {
	tests := []struct {
		name     string
		corrupt  bool // readable garbage instead of a locked fixture
		wantAcks int
	}{
		{"test.zip", false, 1},
		{"test.tar.gz", false, 1},
		{"test.zip", true, 1},
		{"test.tar.gz", true, 1},
		{"test.7z", true, 1},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s corrupt=%v", tt.name, tt.corrupt), func(t *testing.T) {
			if !tt.corrupt && os.Geteuid() == 0 {
				t.Skip("chmod 0 does not block root")
			}
			path := filepath.Join(t.TempDir(), tt.name)
			data := []byte("not an archive")
			if !tt.corrupt {
				fixture, err := os.ReadFile(filepath.Join("../testdata/archives", tt.name))
				if err != nil {
					t.Fatal(err)
				}
				data = fixture
			}
			testkit.WriteFile(t, path, data)
			if !tt.corrupt {
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}
			archive := model.NewFile(path, tt.name, -1, "")

			cfg := fusedWalkConfig()
			plan := compilePlan(t, cfg)
			messages, _, _ := runAll(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

			reason := "the archive could not be read."
			if tt.corrupt {
				reason = "the archive is corrupt or not a valid archive."
			}
			wantContent := map[string]string{
				"IsFreeOfKeywords": "Content scan skipped: " + reason,
				"":                 "Member-name checks skipped: " + reason,
			}
			acks := map[string]int{}
			for _, m := range messages {
				if m.Kind == model.Finding {
					continue
				}
				if m.Transient == tt.corrupt {
					t.Errorf("Transient = %v, want %v (only a read failure stays uncached): %+v", m.Transient, !tt.corrupt, m)
				}
				if m.Content != wantContent[m.Check] {
					t.Errorf("%s ack = %q, want %q", m.Check, m.Content, wantContent[m.Check])
				}
				acks[m.Check]++
			}
			if acks["IsFreeOfKeywords"] != tt.wantAcks || acks[""] != tt.wantAcks || len(acks) > 2 {
				t.Errorf("want %d content and %d name-list ack, got %v", tt.wantAcks, tt.wantAcks, acks)
			}
		})
	}
}

// TestMissingBareGzipAcknowledgedOnce: a .gz the archive pass does not handle is
// acknowledged by the file-scope content scan alone, not once per pass.
func TestMissingBareGzipAcknowledgedOnce(t *testing.T) {
	archive := model.NewFile(filepath.Join(t.TempDir(), "data.csv.gz"), "data.csv.gz", -1, "")

	messages, _ := runPipeline(t, fusedWalkConfig(), []model.File{archive})

	var acks []model.Message
	for _, m := range messages {
		if m.Kind != model.Finding {
			acks = append(acks, m)
		}
	}
	if len(acks) != 1 || !acks[0].Transient || acks[0].Content != "Content scan skipped: the file could not be read." {
		t.Errorf("want one transient file read skip ack, got %+v", acks)
	}
}

// TestBareGzipIsNoArchiveForTheArchivePasses: a readable .gz that is not a
// tar.gz is no format the archive walk opens, so neither archive pass nor the
// secrets scan walks it and no "Unsupported archive type" warning is raised.
func TestBareGzipIsNoArchiveForTheArchivePasses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.csv.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte("a,b\n1,2\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := withSecretsRule(t, fusedWalkConfig())
	cfg.Rules = append(cfg.Rules, config.RuleSpec{Name: "member-names", Check: "HasOnlyASCII", Scope: []string{"archive-file-list"}, Enabled: true})
	plan := compilePlan(t, cfg)

	_, diags, _ := runAll(context.Background(), &model.Logger{}, plan, []model.File{model.NewFile(path, "data.csv.gz", -1, "")}, nil)

	for _, d := range diags {
		if strings.Contains(d.Message, "archive") {
			t.Errorf("unexpected archive diagnostic for a bare .gz: %+v", d)
		}
	}
}

// TestOverCapTarGzJudgesNoFileListRule pins that a member list never walked marks no
// rule alive or dead. The walked control archive keeps a silent rule name distinct
// from a silent scope. The bookkeeping is per scope, so a refused archive can still leave a rule dead.
func TestOverCapTarGzJudgesNoFileListRule(t *testing.T) {
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{asciiRule("list-dead", []string{"archive-file-list"}, "zzz-no-such-member")}
	cfg.General.MaxSizeTarGz, cfg.General.MaxSizeZip = 1, 1
	plan := compilePlan(t, cfg)

	run := func(file model.File) []model.Diagnostic {
		_, diags, _ := runAll(context.Background(), &model.Logger{}, plan, []model.File{file}, nil)
		return diags
	}

	// The refused archive leaves the scope unexercised: no verdict on its rules.
	assertRuleDiags(t, run(tarGzFixture(t)), model.DiagWarning, 0, "list-dead")
	// A zip over its total is still listed - and the very same rule is then reported dead.
	zip := model.NewFile(buildNamedZip(t, []string{"alpha.txt"}), "data.zip", -1, "")
	assertRuleDiags(t, run(zip), model.DiagWarning, 1, "list-dead")
}

// TestCheapListArchiveFeedsPDFFilesOnlyForFileListEntries: the cheap listing
// of a zip has one observable outside its own findings, the pdf_files report
// - an archive's PDF members reach it from that walk alone.
func TestCheapListArchiveFeedsPDFFilesOnlyForFileListEntries(t *testing.T) {
	// The PDF list classifies by name, so the member only has to be NAMED like a
	// PDF - buildNamedZip's one-byte bodies are what it holds.
	const member = "inner.pdf"
	archive := model.NewFile(buildNamedZip(t, []string{member}), "bundle.zip", -1, "")

	// The checks that read an archive's member NAMES: switching all of them off
	// is what empties the file-list scope, one of them back on is what fills it.
	fileListChecks := []string{"IsValidName", "HasOnlyASCII", "HasNoWhiteSpace", "HasFileNameSpecialChars", "IsFileNameTooLong"}

	// The loop variable is the one name check left on, empty for none.
	for _, enabled := range []string{"", "HasNoWhiteSpace"} {
		name, wantEntries := "no list entries", 0
		if enabled != "" {
			name, wantEntries = "one list entry", 1
		}
		wantTracked := enabled != ""
		t.Run(name, func(t *testing.T) {
			// The keyword check is declared off, so nothing content-scans the
			// archive either and the listing walk is the only way to its members.
			cfg := planConfig([]config.RuleSpec{{Name: "keywords", Check: "IsFreeOfKeywords", Enabled: false}})
			for _, check := range fileListChecks {
				cfg.Rules = append(cfg.Rules, config.RuleSpec{Name: check, Check: check, Enabled: check == enabled})
			}
			plan := compilePlan(t, cfg)
			if got := len(plan.scope(ScopeArchiveFileList)); got != wantEntries {
				t.Fatalf("the fixture must leave %d file-list entries, got %d", wantEntries, got)
			}

			_, _, tracked := runAll(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

			got := slices.ContainsFunc(tracked, func(f model.File) bool {
				return f.ArchiveName == archive.Name && f.Name == member
			})
			if got != wantTracked {
				t.Errorf("pdf_files holds %s > %s: %v, want %v (report: %+v)", archive.Name, member, got, wantTracked, tracked)
			}
		})
	}
}

// TestArchiveParallelProcessing tests that all archives of the same type
// (with different extensions) are processed and their messages are preserved.
// This test ensures the message truncation bug doesn't regress.
func TestArchiveParallelProcessing(t *testing.T) {
	// Create mock archive files with the same base name but different extensions
	files := []model.File{
		{Path: "test1.7z", Name: "test1.7z", IsArchive: true},
		{Path: "test1.tar", Name: "test1.tar", IsArchive: true},
		{Path: "test1.zip", Name: "test1.zip", IsArchive: true},
		{Path: "test2.7z", Name: "test2.7z", IsArchive: true},
		{Path: "test2.tar", Name: "test2.tar", IsArchive: true},
		{Path: "test2.zip", Name: "test2.zip", IsArchive: true},
		{Path: "regular.txt", Name: "regular.txt", IsArchive: false}, // Non-archive file
	}

	// Mock check that always returns a message for archive files
	mockArchiveCheck := mockEntry("mockArchiveCheck", func(file model.File) []model.Message {
		if !file.IsArchive {
			return []model.Message{}
		}
		return []model.Message{
			{
				Content: "Test issue found in archive " + file.Name,
				Source:  file,
			},
		}
	})

	// Test the function that specifically handles archives
	messages := runMemberChecks(context.Background(), &Session{}, limitsOf(config.Config{}), nil, []PlanEntry{mockArchiveCheck}, files)

	// Verify that all archive files were processed
	expectedArchiveCount := 6 // 6 archive files
	if len(messages) != expectedArchiveCount {
		t.Fatalf("Expected %d messages (one per archive), got %d", expectedArchiveCount, len(messages))
	}

	// Verify each archive file generated a message
	archiveNames := make(map[string]bool)
	for _, msg := range messages {
		archiveNames[msg.Source.(model.File).Name] = true
	}

	expectedArchives := []string{"test1.7z", "test1.tar", "test1.zip", "test2.7z", "test2.tar", "test2.zip"}
	for _, expected := range expectedArchives {
		if !archiveNames[expected] {
			t.Errorf("Missing message for archive: %s", expected)
		}
	}

	// Verify no duplicate processing
	if len(archiveNames) != expectedArchiveCount {
		t.Errorf("Expected %d unique archives, found %d", expectedArchiveCount, len(archiveNames))
	}
}

// The peak-memory harness: how much RAM one run takes for 40 text files of 9
// MiB each, as plain files, as one zip and as one tar.gz: the baseline a RAM
// pool (maxMemory 64 MiB and 1 GiB) would be judged against.

// peakFileCount and peakFileSize are the workload: 40 files of 9 MiB, just
// under the default maxFileSize (20 MiB).
const (
	peakFileCount = 40
	peakFileSize  = 9 << 20
)

// heapSampler records the largest heap-object total and live heap seen.
type heapSampler struct {
	done       chan struct{}
	finished   chan struct{}
	heap, live uint64
}

// startHeapSampler samples runtime/metrics every interval until stop. Reading
// runtime/metrics does not stop the world, unlike runtime.ReadMemStats.
func startHeapSampler(interval time.Duration) *heapSampler {
	s := &heapSampler{done: make(chan struct{}), finished: make(chan struct{})}
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/heap/live:bytes"},
	}
	read := func() {
		metrics.Read(samples)
		s.heap = max(s.heap, samples[0].Value.Uint64())
		s.live = max(s.live, samples[1].Value.Uint64())
	}
	read()
	go func() {
		defer close(s.finished)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				read()
				return
			case <-ticker.C:
				read()
			}
		}
	}()
	return s
}

// stop ends the sampling and returns the peaks.
func (s *heapSampler) stop() (heap, live uint64) {
	close(s.done)
	<-s.finished
	return s.heap, s.live
}

// peakBody is one peakFileSize text: log lines whose numbers vary, so it
// compresses about as well as real measurement logs, with one keyword hit in
// the last line - a scan that stops early misses it.
func peakBody() []byte {
	var buf bytes.Buffer
	buf.Grow(peakFileSize)
	const hit = "note: password rotated last week\n"
	for i := 0; buf.Len() < peakFileSize-len(hit); i++ {
		fmt.Fprintf(&buf, "2026-08-11T09:%02d:%02dZ sensor=s%03d depth_m=%d.%d temperature_c=%d.%02d conductivity=%d status=ok\n",
			i/60%60, i%60, i%997, i%40, i%10, 4+i%17, i%100, 200+i%313)
	}
	buf.Truncate(peakFileSize - len(hit))
	buf.WriteString(hit)
	return buf.Bytes()
}

// peakMember is the name of the i-th file of the workload.
func peakMember(i int) string { return fmt.Sprintf("logs/station_%02d.txt", i) }

// writePeakArchive streams the workload into one archive at dir/name through
// add, so the 360 MiB never sit in memory at once.
func writePeakArchive(b testing.TB, dir, name string, add func(w io.Writer, body []byte) error) []model.File {
	b.Helper()
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	bw := bufio.NewWriter(f)
	if err := add(bw, peakBody()); err != nil {
		b.Fatalf("write %s: %v", name, err)
	}
	if err := bw.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	return []model.File{model.NewFile(path, "", -1, "")}
}

// writePeakZipOf writes the workload's files from up to to as one zip.
func writePeakZipOf(b testing.TB, dir, name string, from, to int) []model.File {
	return writePeakArchive(b, dir, name, func(w io.Writer, body []byte) error {
		zw := zip.NewWriter(w)
		zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
			return flate.NewWriter(w, flate.BestSpeed)
		})
		for i := from; i < to; i++ {
			mw, err := zw.Create(peakMember(i))
			if err != nil {
				return err
			}
			if _, err := mw.Write(body); err != nil {
				return err
			}
		}
		return zw.Close()
	})
}

// writePeakTarGzOf writes the workload's files from up to to as one tar.gz.
func writePeakTarGzOf(b testing.TB, dir, name string, from, to int) []model.File {
	return writePeakArchive(b, dir, name, func(w io.Writer, body []byte) error {
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			return err
		}
		tw := tar.NewWriter(gz)
		for i := from; i < to; i++ {
			if err := tw.WriteHeader(&tar.Header{Name: peakMember(i), Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				return err
			}
			if _, err := tw.Write(body); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return gz.Close()
	})
}

// TestPoolReachesEveryWalk: a run's pool reaches the keyword walk and the
// secrets scan's own walk (secrets alone): each words the member's pool note.
func TestPoolReachesEveryWalk(t *testing.T) {
	zip := model.NewFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Zip(t, testkit.Member{"m.txt", strings.Repeat("x", 1000)})), "", -1, "")
	for _, keywords := range []bool{true, false} {
		cfg := batchConfig(keywords, config.RuleSpec{Name: "one"})
		cfg.General.MaxMemory = 4000 // a 3000-byte pool beside the secrets spool; the member needs 4000
		r := runBatched(t, context.Background(), cfg, []model.File{zip}, 0, batchScanners(nil))
		got := fmt.Sprint(r.secrets, r.keywords)
		for _, scan := range map[bool][]string{true: {"Content", "Secrets"}, false: {"Secrets"}}[keywords] {
			if want := scan + " scan skipped: needs more memory than maxMemory allows (2.9 KiB)"; !strings.Contains(got, want) {
				t.Errorf("keywords %v: no %q in\n%s", keywords, want, got)
			}
		}
	}
}

// poolPackage is batchFiles plus PDFs at top level and in a zip: each needs
// more than half of the 96 MiB pool, so they are read one at a time.
func poolPackage(t *testing.T) []model.File {
	files, dir := batchFiles(t), t.TempDir()
	var members []testkit.Member
	for i := range 6 {
		members = append(members, testkit.Member{fmt.Sprintf("p%d.pdf", i), string(testkit.PDF(fmt.Sprintf("token SECRET %d", i)))})
		files = append(files, model.NewFile(testkit.WriteFile(t, filepath.Join(dir, fmt.Sprintf("top%d.pdf", i)), testkit.PDF("token here")), "", -1, ""))
	}
	return append(files, model.NewFile(testkit.WriteFile(t, filepath.Join(dir, "docs.zip"), testkit.Zip(t, members...)), "", -1, ""))
}

// TestPoolResultsDoNotDependOnCores: one package at maxMemory 128 MiB gives the
// same messages on 1 core and on 8, and the pool is empty at the end of
// either run.
func TestPoolResultsDoNotDependOnCores(t *testing.T) {
	files := poolPackage(t)
	cfg := batchConfig(true, config.RuleSpec{Name: "one"})
	cfg.General.MaxMemory = 128 << 20
	run := func(procs int) []string {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(procs))
		r := runBatched(t, context.Background(), cfg, files, 0, batchScanners(nil))
		if got, want := r.sess.pool.Capacity(), int64(96<<20); got != want {
			t.Fatalf("pool capacity %d, want %d (3/4 with a secrets rule)", got, want)
		}
		if n := r.sess.pool.Used(); n != 0 {
			t.Fatalf("%d cores: %d bytes still reserved at the end of the run", procs, n)
		}
		out := slices.Clone(r.secrets)
		for _, m := range r.keywords {
			out = append(out, renderSecret(m))
		}
		slices.Sort(out)
		return out
	}
	one, eight := run(1), run(8)
	if len(one) < 20 {
		t.Fatalf("the fixture must find something, got %q", one)
	}
	if !slices.Equal(one, eight) {
		t.Errorf("1 core and 8 cores differ:\n1: %q\n8: %q", one, eight)
	}
}

// TestPoolBoundsPeakHeap: 16 text members of 9 MiB in eight zips, then eight
// tar.gz, walked by eight workers at maxMemory 64 MiB, keep the heap (garbage
// included) under the limit plus 64 MiB; without the pool they pass it.
func TestPoolBoundsPeakHeap(t *testing.T) {
	if os.Getenv("PC_HEAVY_TESTS") != "1" {
		t.Skip("heavy (writes 2 x 144 MiB): set PC_HEAVY_TESTS=1")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(16)) // eight archive workers
	const maxMemory, files = 64 << 20, 16
	rules := []config.RuleSpec{benchKeywordSpec()}
	for _, name := range benchNameChecks {
		rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: false})
	}
	plan := compilePlan(t, config.Config{Rules: rules, General: &config.GeneralConfig{MaxUnpackedSize: 1 << 30, MaxFileSize: 1 << 30, MaxMemory: maxMemory}})
	for ext, write := range map[string]func(testing.TB, string, string, int, int) []model.File{".zip": writePeakZipOf, ".tar.gz": writePeakTarGzOf} {
		var archives []model.File
		for p := range 8 {
			archives = append(archives, write(t, t.TempDir(), fmt.Sprintf("logs%d%s", p, ext), 2*p, 2*p+2)...)
		}
		runtime.GC()
		sampler := startHeapSampler(time.Millisecond)
		res := Run(t.Context(), &model.Logger{}, plan, archives, nil, nil)
		heap, _ := sampler.stop()
		if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != files {
			t.Fatalf("%s: %d keyword findings, want %d", ext, got, files)
		}
		if heap > 2*maxMemory {
			t.Errorf("%s: peak heap %d MiB, want under %d MiB", ext, heap>>20, 2*maxMemory>>20)
		}
	}
}

// TestArchiveWorkers pins the sizing with real semantics behind it: half the
// budget for memory reasons, but never below two extractions and never above
// the budget itself. Plain halving returns 1 at a budget of 2 or 3.
func TestArchiveWorkers(t *testing.T) {
	cases := []struct{ procs, want int }{
		{1, 1}, // never more than the budget
		{2, 2}, // plain halving would serialise here
		{3, 2},
		{4, 2},
		{8, 4},
		{16, 8},
	}
	for _, tc := range cases {
		if got := archiveWorkers(tc.procs); got != tc.want {
			t.Errorf("archiveWorkers(%d) = %d, want %d", tc.procs, got, tc.want)
		}
	}
}
