package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// TestApplyAllChecks_NoFilesNotice verifies the engine, with and without a
// progress callback, appends a single skip-style "no files to analyse" notice when the file set is empty, so
// the CLI and server surface the same clear, non-issue acknowledgement. The
// repository scope runs over the empty set as well and reports what it finds
// there (no readme), so the notice is picked out of the messages rather than
// being the whole set - but nothing else may turn up beside the two, which is
// what keeps the empty-set message set pinned.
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
				if m.TestName == "FilesPresent" {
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
			if !notice.Skipped {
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

// TestApplyAllChecks_NilPlanPanics: a nil plan dispatches nothing and would
// report every package clean, so the engine refuses it loudly, with or without
// a progress callback.
func TestApplyAllChecks_NilPlanPanics(t *testing.T) {
	cases := map[string]ProgressCallback{
		"nil progress":     nil,
		"non-nil progress": func(model.Progress) {},
	}
	for name, progress := range cases {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("must panic on a nil plan")
				}
			}()
			applyAllChecks(context.Background(), &model.Logger{}, nil, nil, progress)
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

	tests := []struct {
		name         string
		config       config.Config
		file         model.File
		expectedSkip bool
	}{
		{
			name: "No include or exclude",
			config: config.Config{
				Rules: []config.RuleSpec{
					{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: false,
		},
		{
			name: "File in include",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
						Include: []string{"test.txt"},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: false,
		},
		{
			name: "File in exclude",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
						Exclude: []string{"txt"},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: true,
		},
		{
			name: "File not in include",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
						Include: []string{"other.txt"},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: true,
		},
		{
			name: "File not in exclude",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
						Exclude: []string{"other.txt"},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: false,
		},
		{
			name: "File matches include regex",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
						Include: []string{`.+\.txt`},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: false,
		},
		{
			name: "File matches exclude regex",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
						Exclude: []string{`.+\.txt`},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: true,
		},
		{
			name: "File with space matches exclude regex",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true,
						Exclude: []string{`.+\.txt`},
					},
				},
			},
			file:         model.File{Name: "test .txt"},
			expectedSkip: true,
		},
		{
			name: "Lists belong to a different check",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						Name: "IsValidName", Check: "IsValidName", Enabled: true,
						Include: []string{"other.txt"},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: false,
		},
		{
			name: "Repository-scoped rule is not a file filter",
			config: config.Config{
				Rules: []config.RuleSpec{
					{
						// The section carried no attrs.enabled, so the scan it
						// translated to was off: Enabled mirrors that.
						Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: false,
						Include: []string{"other.txt"},
					},
				},
			},
			file:         model.File{Name: "test.txt"},
			expectedSkip: false,
		},
		{
			name:         "No rules at all",
			config:       config.Config{},
			file:         model.File{Name: "test.txt"},
			expectedSkip: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := !ruleAdmits(t, test.config, "HasOnlyASCII", test.file)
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
		{
			name:          "Single pattern match",
			list:          []string{"test"},
			str:           "this is a test",
			expectedMatch: true,
		},
		{
			name:          "Single pattern no match",
			list:          []string{"test"},
			str:           "this is a sample",
			expectedMatch: false,
		},
		{
			name:          "Multiple patterns match",
			list:          []string{"test", "sample"},
			str:           "this is a sample",
			expectedMatch: true,
		},
		{
			name:          "Multiple patterns no match",
			list:          []string{"test", "example"},
			str:           "this is a sample",
			expectedMatch: false,
		},
		{
			name:          "Regex pattern match",
			list:          []string{`t.st`},
			str:           "this is a test",
			expectedMatch: true,
		},
		{
			name:          "Regex pattern no match",
			list:          []string{`t.st`},
			str:           "this is a sample",
			expectedMatch: false,
		},
		{
			name:          "Regex wildcard dot pattern match",
			list:          []string{".txt"},
			str:           "testfile.txt",
			expectedMatch: true,
		},
		{
			name:          "Regex character class pattern match",
			list:          []string{"t[a-z]t"},
			str:           "testfile.txt",
			expectedMatch: true,
		},
		{
			name:          "Regex character class pattern no match",
			list:          []string{"t[d-z]t"},
			str:           "abc",
			expectedMatch: false,
		},
		{
			// Per-pattern compilation scopes an inline flag to its own entry.
			// The joined regex leaked it into every later entry, so this list
			// used to admit "license.txt" as well.
			name:          "Inline flag does not leak into the next pattern",
			list:          []string{"(?i)readme", "LICENSE"},
			str:           "license.txt",
			expectedMatch: false,
		},
		{
			name:          "Inline flag applies to the pattern that spells it",
			list:          []string{"(?i)readme", "LICENSE"},
			str:           "README.md",
			expectedMatch: true,
		},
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
	if !msgs[0].Skipped || msgs[0].Content == "" {
		t.Errorf("walk-cap message must be a skip acknowledgement with a reason: %+v", msgs[0])
	}
	// The full sentence: a zip walk has no byte budget to bust, so its
	// acknowledgement names the member cap and nothing else - and cannot be
	// satisfied by the content pass's own member-count message.
	if want := fmt.Sprintf("Skipped name checks of archive members: member count exceeds maximum (%d).", memberLimit); msgs[0].Content != want {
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
}

// TestArchiveFileListChecks_BudgetSkipsTarGz: a tar.gz listing that runs out
// of decompression budget is acknowledged for the budget alone, never "member
// count ... or budget" in one sentence.
func TestArchiveFileListChecks_BudgetSkipsTarGz(t *testing.T) {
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

	lim := limitsOf(config.Config{General: &config.GeneralConfig{MaxTotalArchiveMemory: 2048}}) // budget 8192: the third member busts it
	msgs := archiveFileListChecks(context.Background(), &diagSink{}, lim, nameChecks, archive)
	want := "Skipped name checks of archive members: decompressed data exceeds the archive's decompression budget of 8192 bytes (4x the total archive memory limit)."
	if len(msgs) != 1 || msgs[0].Content != want {
		t.Fatalf("want the one budget note\n %q\ngot %v", want, msgs)
	}
}

// TestArchiveFileListSelectionReadsSubjects drives the REAL archive-file-list
// walk over members that live in directories, where the synthetic member file
// carries the FULL member path in both Name and RelPath: a "name" subject gate
// is therefore matched against the BASE of that path and a "path" subject
// against the whole of it. The selection pass is the only place that extraction
// happens, and nothing else in the dispatch observes it - a gate handed the
// wrong one of the two selects no member here and the archive comes back clean.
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

// TestArchiveFileListNamelessMemberIsNotTheArchive drives the real file-list
// walk over a zip holding a nameless member, in an archive whose own name
// carries a space: the member must not be checked under the archive's name,
// so the whitespace check, which reads only member names, reports nothing.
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
