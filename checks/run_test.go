package checks

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// TestApplyAllChecks_NoFilesNotice pins the single "no files to analyse" notice for an
// empty file set: the repository scope may report its own findings there, but nothing
// else may turn up beside the notice.
func TestApplyAllChecks_NoFilesNotice(t *testing.T) {
	plan := compilePlan(t, config.Config{})
	repositoryChecks := map[string]bool{}
	for _, entry := range plan.scope(ScopeRepository) {
		repositoryChecks[entry.Def.Name] = true
	}
	cases := map[string]ProgressCallback{
		"nil progress":     nil,
		"non-nil progress": func(model.Progress) {},
	}
	for name, progress := range cases {
		t.Run(name, func(t *testing.T) {
			messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, nil, progress)
			var notices []model.Message
			for _, m := range messages {
				if m.Subtype == model.AllChecks {
					notices = append(notices, m)
					continue
				}
				if !repositoryChecks[m.TestName] {
					t.Errorf("empty set produced %q from check %q - only the notice and the repository checks may report here", m.Content, m.TestName)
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

// ruleAdmits compiles cfg and reports whether the file-scope rule of check admits
// the file. Selectors are never compiled at match time, so every filter test
// goes through the startup compile.
func ruleAdmits(t *testing.T, cfg config.Config, check string, file model.File) bool {
	t.Helper()
	var subjects gateSubjects
	subjects.set(file)
	return planRule(t, compilePlan(t, cfg), check, ScopeFile).match(&subjects)
}

func TestRuleAdmitsFile(t *testing.T) {
	asciiRule := func(include, exclude []string) config.Config {
		return config.Config{Rules: []config.RuleSpec{
			{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Include: include, Exclude: exclude},
		}}
	}
	tests := []struct {
		name         string
		config       config.Config
		expectedSkip bool
	}{
		{"No include or exclude", asciiRule(nil, nil), false},
		{"File in include", asciiRule([]string{"test.txt"}, nil), false},
		{"File matches include regex", asciiRule([]string{`.+\.txt`}, nil), false},
		{"File not in include", asciiRule([]string{"other.txt"}, nil), true},
		{"File in exclude", asciiRule(nil, []string{"txt"}), true},
		{"File not in exclude", asciiRule(nil, []string{"other.txt"}), false},
		{"Lists belong to a different check", config.Config{Rules: []config.RuleSpec{
			{Name: "IsValidName", Check: "IsValidName", Enabled: true, Include: []string{"other.txt"}},
		}}, false},
		{"Repository-scoped rule is not a file filter", config.Config{Rules: []config.RuleSpec{
			{Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: false, Include: []string{"other.txt"}},
		}}, false},
		{"No rules at all", config.Config{}, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := !ruleAdmits(t, test.config, "HasOnlyASCII", model.File{Name: "test.txt"})
			if result != test.expectedSkip {
				t.Errorf("%v: rule skipped file = %v; want %v", test.name, result, test.expectedSkip)
			}
		})
	}
}

// TestMatchPatterns pins the pattern semantics of a compiled rule selector:
// unanchored RE2 over the file name, one compiled pattern per list entry (never
// a joined expression).
func TestMatchPatterns(t *testing.T) {
	tests := []struct {
		name          string
		list          []string
		str           string
		expectedMatch bool
	}{
		{"Single pattern match", []string{"test"}, "this is a test", true},
		{"Single pattern no match", []string{"test"}, "this is a sample", false},
		{"Multiple patterns match", []string{"test", "sample"}, "this is a sample", true},
		{"Multiple patterns no match", []string{"test", "example"}, "this is a sample", false},
		{"Regex pattern match", []string{`t.st`}, "this is a test", true},
		// Per-pattern compilation scopes an inline flag to its own entry.
		{"Inline flag does not leak into the next pattern", []string{"(?i)readme", "LICENSE"}, "license.txt", false},
		{"Inline flag applies to the pattern that spells it", []string{"(?i)readme", "LICENSE"}, "README.md", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Config{Rules: []config.RuleSpec{
				{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Include: test.list},
			}}
			result := ruleAdmits(t, cfg, "HasOnlyASCII", model.File{Name: test.str})
			if result != test.expectedMatch {
				t.Errorf("%v: selector match of %v against %q = %v; want %v", test.name, test.list, test.str, result, test.expectedMatch)
			}
		})
	}
}

// mockEntry wraps a plain per-file function as a one-rule plan entry - the shape
// every dispatch function takes - so a dispatch test can exercise the dispatch
// rather than a real check.
func mockEntry(name string, run func(model.File) []model.Message) PlanEntry {
	ct := CheckType{
		Name: name,
		// The dispatch asserts the scope it hands RunFile against these, so a
		// mock has to declare the phases the dispatch tests drive it through.
		Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList, ScopeArchiveMember),
		RunFile: func(_ context.Context, file model.File, _ Scope, _ *Batch, rules []*BoundRule) []model.Message {
			var messages []model.Message
			for range rules {
				messages = append(messages, run(file)...)
			}
			return messages
		},
	}
	return PlanEntry{
		Def:   &ct,
		Batch: &Batch{},
		Rules: []*BoundRule{{Rule: name}},
	}
}

func mockCheckPass(file model.File) []model.Message {
	return []model.Message{{Content: "Check passed"}}
}

func mockCheckFail(file model.File) []model.Message {
	return []model.Message{{Content: "Check failed"}}
}

func TestApplyFileChecks(t *testing.T) {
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
			expected: []model.Message{{Content: "Check passed", TestName: "mockCheckPass"}},
		},
		{
			name:     "Single file, single check fail",
			entries:  []PlanEntry{mockEntry("mockCheckFail", mockCheckFail)},
			files:    []model.File{{Name: "test.txt"}},
			expected: []model.Message{{Content: "Check failed", TestName: "mockCheckFail"}},
		},
		{
			name: "Multiple files, multiple checks",
			entries: []PlanEntry{
				mockEntry("mockCheckPass", mockCheckPass),
				mockEntry("mockCheckFail", mockCheckFail),
			},
			files: []model.File{{Name: "test1.txt"}, {Name: "test2.txt"}},
			expected: []model.Message{
				{Content: "Check passed", TestName: "mockCheckPass"},
				{Content: "Check failed", TestName: "mockCheckFail"},
				{Content: "Check passed", TestName: "mockCheckPass"},
				{Content: "Check failed", TestName: "mockCheckFail"},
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
			result := applyFileChecks(context.Background(), &diagSink{}, test.entries, test.files, nil)
			if !reflect.DeepEqual(result, test.expected) {
				t.Errorf("%v: applyFileChecks() = %v; want %v", test.name, result, test.expected)
			}
		})
	}
}

// buildNamedZip writes a zip whose members all carry a check-triggering name.
func buildNamedZip(t *testing.T, names []string) string {
	t.Helper()
	members := make([]testkit.Member, len(names))
	for i, name := range names {
		members[i] = testkit.Member{name, "x"}
	}
	return testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), members...)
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
	msgs := applyChecksFilteredByFileOnArchiveFileList(context.Background(), &diagSink{}, limitsOf(capped), nameChecks, []model.File{archive})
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
	msgs = applyChecksFilteredByFileOnArchiveFileList(context.Background(), &diagSink{}, limitsOf(uncapped), nameChecks, []model.File{archive})
	if len(msgs) != 3 {
		t.Fatalf("expected one whitespace issue per member, got %d: %v", len(msgs), msgs)
	}

	// A zip whose end record puts its file list over the fixed cap: a sparse
	// file, the end record after MaxZipDirectory bytes.
	end := make([]byte, 22)
	binary.LittleEndian.PutUint32(end, 0x06054b50)
	binary.LittleEndian.PutUint16(end[10:], 1)
	binary.LittleEndian.PutUint32(end[12:], 46)
	big := testkit.WriteFile(t, filepath.Join(t.TempDir(), "big.zip"), nil)
	f, err := os.OpenFile(big, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt(end, parsers.MaxZipDirectory+1)
	if cerr := f.Close(); err != nil || cerr != nil {
		t.Fatal(err, cerr)
	}
	msgs = applyChecksFilteredByFileOnArchiveFileList(context.Background(), &diagSink{}, limitsOf(uncapped), nameChecks, []model.File{{Path: big, Name: "big.zip", DisplayName: "big.zip", IsArchive: true}})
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
	msgs := archiveFileListChecks(context.Background(), &diagSink{}, lim, nameChecks, archive)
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

			msgs := applyChecksFilteredByFileOnArchiveFileList(context.Background(), &diagSink{}, limitsOf(cfg), nameChecks, []model.File{archive})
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
	msgs := applyChecksFilteredByFileOnArchiveFileList(context.Background(), &diagSink{}, limitsOf(config.Config{}), nameChecks, []model.File{archive})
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
		return model.ToFile(path, "", -1, "")
	}

	return []model.File{
		write("notes b.txt", "password in here"), // whitespace + keyword hit
		write("naïve_data.csv", "a,b\n1,2\n"),    // non-ASCII name
	}
}

// buildMetadata returns metadata whose checks all fail, so RunChecks yields a
// known, non-empty message set.
func buildMetadata() *CKANMetadata {
	md := &CKANMetadata{}
	md.Entity("package", "pkg-one").Field("author", nil, MetaRequired())
	md.Entity("resource", "res-one").Field("description", nil, MetaRequired())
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
	_, ok := m.Source.(*MetaEntity)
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

	want := RunMetadataChecks(md)
	if len(want) == 0 {
		t.Fatal("fixture metadata produced no messages - it no longer pins the order")
	}

	messages := Run(context.Background(), &model.Logger{}, planFor(t, cfg), files, md, nil).Messages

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

// TestRun_ProgressReachesEngine pins the routing: a non-nil progress must
// reach applyAllChecks.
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
		t.Fatal("progress callback never fired - Run did not hand it to applyAllChecks")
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
	logger.FileWarningOf(model.File{Path: "/collected/" + collected, Name: collected}, "planted by a collector")
	broken := filepath.Join(t.TempDir(), name)
	testkit.WriteFile(t, broken, []byte("not a zip at all"))
	files = append(files, model.ToFile(broken, "", -1, ""))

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

// TestApplyAllChecks_CancelledContext_ReturnsPromptly asserts the analysis hard
// timeout is real for the checks phase: with an already-expired context the
// engine stops between files instead of scanning the whole set.
func TestApplyAllChecks_CancelledContext_ReturnsPromptly(t *testing.T) {
	files := writeTempFiles(t, 4)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // expired before the checks start

	done := make(chan []model.Message, 1)
	go func() {
		messages, _, _ := applyAllChecks(ctx, &model.Logger{}, compilePlan(t, config.Config{}), files, nil)
		done <- messages
	}()

	select {
	case <-done:
		// Returned promptly - content does not matter (a file in progress may
		// finish); the contract is coarse-grained early exit, not zero output.
	case <-time.After(5 * time.Second):
		t.Fatal("applyAllChecks did not return promptly on a cancelled context")
	}
}

// TestApplyFileChecks_CancelledMidScan_ReturnsPromptly pins that a context cancelled
// while the pool is busy ends the collect loop once the workers exit: a hang here
// would stall the one-analysis server slot.
func TestApplyFileChecks_CancelledMidScan_ReturnsPromptly(t *testing.T) {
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
		applyFileChecks(ctx, &diagSink{}, []PlanEntry{slow}, files, nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("applyFileChecks did not return after mid-scan cancellation")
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
		return model.ToFile(path, "", -1, "")
	}

	zipPath := writeZipFixture(t, dir)

	return []model.File{
		write("notes b.txt", "password in here"),   // whitespace + keyword hit
		write("naïve_data.csv", "a,b\n1,2\n"),      // non-ASCII name
		write(strings.Repeat("x", 70)+".txt", "x"), // over-long name
		write(".Rhistory", "history"),              // disallowed name
		model.ToFile(zipPath, "", -1, ""),          // archive: name walk + content scan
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
	return strings.Join([]string{m.TestName, m.Content, fmt.Sprint(m.Kind != model.Finding), source}, "\x1e")
}

func messageMultiset(messages []model.Message) map[string]int {
	counts := make(map[string]int, len(messages))
	for _, m := range messages {
		counts[messageKey(m)]++
	}
	return counts
}

// progressCall records one ProgressCallback invocation.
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

	plain, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)

	// Ticks are emitted from the pool's collect loop, which is this goroutine,
	// so an unguarded slice is safe here. Ticking from a worker breaks it.
	var calls []progressCall
	withProgress, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, func(p model.Progress) {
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

// TestApplyAllChecks_ProgressParity pins that progress reporting does not change
// results: a nil and a non-nil callback must produce the same messages.
func TestApplyAllChecks_ProgressParity(t *testing.T) {
	cfg, err := config.LoadConfig("../testdata/test_config.toml")
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	files := buildParityFixture(t)

	// Multi-file: applyFileChecks takes its parallel branch.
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

// TestApplyAllChecks_ProgressTotalCountsDispatchedItems pins the announced total to
// the dispatched work items: a file filtered out by every file-scope check is not
// counted, or the bar sticks below 100%.
func TestApplyAllChecks_ProgressTotalCountsDispatchedItems(t *testing.T) {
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
	applyAllChecks(context.Background(), &model.Logger{}, plan, files, func(p model.Progress) {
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

// TestApplyAllChecks_ReportsPhasesAndFileCounts pins what the engine reports: the
// phase of each report, the Start flag, and the file phase's counts, which open at
// nothing done and end on the size of the dispatched work list.
func TestApplyAllChecks_ReportsPhasesAndFileCounts(t *testing.T) {
	files := progressFiles(6)
	plan := NewPlan(map[Scope][]PlanEntry{
		ScopeFile: {mockEntry("counted", func(model.File) []model.Message { return nil })},
	})

	// Reports arrive on the collect loop's goroutine, which is this one, so an
	// unguarded slice is safe here.
	var reports []model.Progress
	applyAllChecks(context.Background(), &model.Logger{}, plan, files, func(p model.Progress) {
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
	_, diags, _ := applyAllChecks(ctx, &model.Logger{}, plan, files, nil)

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

// assertPanicSkip fails unless m acknowledges, for reason, that check panicked
// on source: a non-transient skip, so the result is cached like any verdict.
func assertPanicSkip(t *testing.T, m model.Message, check string, source model.Source, reason string) {
	t.Helper()
	if m.Kind == model.Finding || m.Transient || m.TestName != check || m.Content != reason || !reflect.DeepEqual(m.Source, source) {
		t.Errorf("expected a non-transient skip of %s on %+v, got %+v", check, source, m)
	}
}

// TestArchiveGuardPanicSkipsEveryCheckOfThePass drives each whole-archive guard
// into its recover path. Every check of the pass is acknowledged once on the
// archive, including one listed in both entry lists of the fused walk.
func TestArchiveGuardPanicSkipsEveryCheckOfThePass(t *testing.T) {
	// A nil rule panics in (*BoundRule).Match, called by matchRules while
	// archiveFileListMemberChecks selects the checks for a member - before
	// safeRunCheck runs, so only the whole-archive guard can recover it.
	broken := mockEntry("broken", nil)
	broken.Rules = []*BoundRule{nil}
	healthy := mockEntry("healthy", func(model.File) []model.Message { return nil })
	memberOnly := mockEntry("memberOnly", func(model.File) []model.Message { return nil })

	tests := []struct {
		name    string
		archive model.File
		run     func(sink *diagSink, archive model.File) []model.Message
		want    []string
	}{
		{
			name:    "file-list pass",
			archive: model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", IsArchive: true},
			run: func(sink *diagSink, archive model.File) []model.Message {
				return applyChecksFilteredByFileOnArchiveFileList(context.Background(), sink, limitsOf(config.Config{}),
					[]PlanEntry{broken, healthy}, []model.File{archive})
			},
			want: []string{"broken", "healthy"},
		},
		{
			name:    "stream-list pass",
			archive: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", IsArchive: true},
			run: func(sink *diagSink, archive model.File) []model.Message {
				return applyChecksFilteredByFileOnArchive(context.Background(), sink, limitsOf(config.Config{}),
					[]PlanEntry{broken, healthy}, []PlanEntry{healthy, memberOnly}, []model.File{archive})
			},
			want: []string{"broken", "healthy", "memberOnly"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := &diagSink{logger: &model.Logger{}}
			messages := tt.run(sink, tt.archive)
			assertPanicDiagnostic(t, sink.logger.Drain())

			if len(messages) != len(tt.want) {
				t.Fatalf("expected one skip per distinct check %v, got %v", tt.want, messages)
			}
			for _, check := range tt.want {
				if !slices.ContainsFunc(messages, func(m model.Message) bool { return m.TestName == check }) {
					t.Errorf("expected a skip of %s, got %v", check, messages)
				}
			}
			for _, m := range messages {
				assertPanicSkip(t, m, m.TestName, tt.archive, m.TestName+" skipped for the archive members: internal error in the check.")
			}
		})
	}
}
