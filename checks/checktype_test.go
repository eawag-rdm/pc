package checks

import (
	"context"
	"path"
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// TestMatchMemberGate pins the member gate the archive loop consults per member: a member
// selector admits case-insensitively what its pattern reaches, against the subject the rule
// declares - the full member path, or the base name for subject "name".
func TestMatchMemberGate(t *testing.T) {
	bind := func(subject string, include []string) *BoundRule {
		t.Helper()
		spec := config.RuleSpec{Name: "member-rule", Check: "IsFreeOfKeywords", Enabled: true, Subject: subject, IgnoreCase: true, Include: include}
		selectors, err := compileRuleSelectors(spec, []Scope{ScopeArchiveMember})
		if err != nil {
			t.Fatalf("compile selectors: %v", err)
		}
		rule := &BoundRule{}
		rule.setSelectors(selectors[0])
		return rule
	}
	byPath := bind("", []string{`\.log`})
	byName := bind("name", []string{"deep"})

	// The two "name" rows are not independent guards: "deep" sits in the base
	// name AND in the full path of "logs/deep_scan.txt", so that row holds
	// under either reading and is a positive control only.
	cases := []struct {
		name string
		rule *BoundRule
		path string
		want bool
	}{
		{"case-insensitive pattern over the member path", byPath, "deep/run.LOG", true},
		{"non-matching path refused", byPath, "deep/notes.txt", false},
		{`a "name" subject reads the base name`, byName, "logs/deep_scan.txt", true},
		{`a "name" subject never reads a directory component`, byName, "deep/notes.txt", false},
	}
	// Both scratches carry every member, as the archive loop sets them: the row
	// decides which of the two its rule reads.
	var pathScratch, nameScratch config.Scratch
	for _, tc := range cases {
		pathScratch.Set(tc.path)
		nameScratch.Set(path.Base(tc.path))
		if got := tc.rule.matchMember(&pathScratch, &nameScratch); got != tc.want {
			t.Errorf("%s: matchMember(%q) = %v, want %v", tc.name, tc.path, got, tc.want)
		}
	}
}

// TestArchiveFileListBaseNames pins the base-name reading of a [[rule]] at archive-file-list
// scope: a "name" subject matches the base name of the member path, as at file scope. A
// declared "path" subject keeps the whole path.
func TestArchiveFileListBaseNames(t *testing.T) {
	member := model.File{Name: "data/report.csv", RelPath: "data/report.csv"}
	plain := model.File{Name: "report.csv", RelPath: "data/report.csv"}
	bind := func(t *testing.T, subject string, include []string, scope Scope) *BoundRule {
		t.Helper()
		spec := config.RuleSpec{Name: "list-rule", Check: "HasOnlyASCII", Enabled: true, Subject: subject, Include: include}
		selectors, err := compileRuleSelectors(spec, []Scope{scope})
		if err != nil {
			t.Fatalf("compile selectors: %v", err)
		}
		rule := &BoundRule{}
		rule.setSelectors(selectors[0])
		return rule
	}

	// One gateSubjects per file, as the selection pass holds one per walk: every gate
	// below reads the subject it declares out of it.
	var memberSubjects, plainSubjects gateSubjects
	memberSubjects.set(member)
	plainSubjects.set(plain)

	if !bind(t, "", []string{`^report`}, ScopeArchiveFileList).match(&memberSubjects) {
		t.Error("a basename pattern must match the member's BASE name at archive-file-list scope")
	}
	if !bind(t, "", []string{`^report`}, ScopeFile).match(&plainSubjects) {
		t.Error("a basename pattern must match the file's name at file scope")
	}
	if bind(t, "", []string{`^data/`}, ScopeArchiveFileList).match(&memberSubjects) {
		t.Error("a path-prefix pattern must not match a member's base name")
	}
	if bind(t, "", []string{`^data/`}, ScopeFile).match(&plainSubjects) {
		t.Error("a path-prefix pattern must not match a file's name")
	}
	if !bind(t, "path", []string{`^data/`}, ScopeArchiveFileList).match(&memberSubjects) {
		t.Error("a declared \"path\" subject must match the full member path")
	}
}

// TestDefaultRuleLeavesMessagesUntagged pins that a synthesized default rule's name never
// reaches a message, while an operator-authored rule name still stamps its findings.
func TestDefaultRuleLeavesMessagesUntagged(t *testing.T) {
	// ReadMeContainsTOC is the check the shipped configs leave undeclared, so
	// the rule below is the synthesized one.
	plan := compileAnchored(t, anchoredConfig([]config.RuleSpec{
		{Name: "readme-present", Check: "HasReadme", Enabled: true,
			Params: []map[string]interface{}{{"readme_names": []string{"readme.md"}}}},
	}))

	toc := planEntry(t, plan, "ReadMeContainsTOC", ScopeRepository).Rules[0]
	if toc.Rule != config.DefaultRulePrefix+"ReadMeContainsTOC" {
		t.Fatalf("expected the synthesized default rule, got %q", toc.Rule)
	}
	synthesized := tag(toc.Rules, []model.Message{{Content: "no table of contents"}})
	if len(synthesized) != 1 || len(synthesized[0].Rules) != 0 {
		t.Errorf("a synthesized default rule must leave Rules empty, got %q", synthesized[0].Rules)
	}

	readme := planEntry(t, plan, "HasReadme", ScopeRepository).Rules[0]
	authored := tag(readme.Rules, []model.Message{{Content: "no README"}})
	if len(authored) != 1 || len(authored[0].Rules) != 1 || authored[0].Rules[0] != "readme-present" {
		t.Errorf("an operator-authored rule must stamp its name, got %q", authored[0].Rules)
	}
}

// TestMergedFindingNamesEveryContributingRule pins the merge: two rules of a check without
// parameters bind one unit, so a file both admit is checked once and reports one finding naming both.
func TestMergedFindingNamesEveryContributingRule(t *testing.T) {
	// Two rules the loader accepts as different rules while both admit every
	// file: what separates them is a field that does no work without a pattern
	// to apply it to.
	cfg := config.Config{Rules: []config.RuleSpec{
		{Name: "ascii-names", Check: "HasOnlyASCII", Enabled: true},
		{Name: "ascii-names-folded", Check: "HasOnlyASCII", Enabled: true, IgnoreCase: true},
	}}
	def, rules, batch := bindTestRule(t, "HasOnlyASCII", cfg, ScopeFile)
	if len(rules) != 2 {
		t.Fatalf("expected both rules in the plan, got %d", len(rules))
	}

	file := model.File{Name: "grösse.csv", RelPath: "grösse.csv"}
	msgs := def.RunFile(context.Background(), file, ScopeFile, batch, rules)
	if len(msgs) != 1 {
		t.Fatalf("two rules that bound one unit must report once, got %d: %v", len(msgs), msgs)
	}
	if got := msgs[0].Rules; len(got) != 2 || got[0] != "ascii-names" || got[1] != "ascii-names-folded" {
		t.Errorf("the finding must name every contributing rule, got %q", got)
	}
	// The attribution of "all contributors matched" is interned at graph build:
	// the finding carries the node's own slice, never one built per message.
	if names := batch.merged.units[0].names; &msgs[0].Rules[0] != &names[0] {
		t.Error("the finding must carry the interned attribution, not a fresh slice")
	}
}

// TestMergedAttributionExcludesNonMatchingRules is the other half: a merged
// unit runs for whoever matched, and names only them.
func TestMergedAttributionExcludesNonMatchingRules(t *testing.T) {
	// Three rules of a check without parameters bind its one scan. What keeps the loader from
	// refusing them is the case folding and the subject: every fixture name is its own RelPath
	// and lower case, so all three gates read what they read today.
	cfg := config.Config{Rules: []config.RuleSpec{
		{Name: "ascii-csv", Check: "HasOnlyASCII", Enabled: true, Include: []string{`\.csv$`}},
		{Name: "ascii-messwerte", Check: "HasOnlyASCII", Enabled: true, IgnoreCase: true, Include: []string{`^messwerte`}},
		{Name: "ascii-logs", Check: "HasOnlyASCII", Enabled: true, Subject: "path", Include: []string{`\.log$`}},
	}}
	def, rules, batch := bindTestRule(t, "HasOnlyASCII", cfg, ScopeFile)

	cases := []struct {
		name string
		want []string
	}{
		{"messwerte_grösse.csv", []string{"ascii-csv", "ascii-messwerte"}},
		{"grösse.log", []string{"ascii-logs"}},
	}
	for _, tc := range cases {
		file := model.File{Name: tc.name, RelPath: tc.name}
		// The selection the dispatch runs per (file, rule) before it invokes
		// the check.
		var subjects gateSubjects
		subjects.set(file)
		var matched []*BoundRule
		for _, rule := range rules {
			if rule.match(&subjects) {
				matched = append(matched, rule)
			}
		}
		if len(matched) != len(tc.want) {
			t.Fatalf("%s: %d rules admit the file, want %d", tc.name, len(matched), len(tc.want))
		}
		msgs := def.RunFile(context.Background(), file, ScopeFile, batch, matched)
		if len(msgs) != 1 {
			t.Fatalf("%s: the shared unit must report once, got %d: %v", tc.name, len(msgs), msgs)
		}
		if got := msgs[0].Rules; !slices.Equal(got, tc.want) {
			t.Errorf("%s: the finding names %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestEntryWithNoMatchedRuleRunsNoUnit pins the merged walk's gate: an entry
// dispatched with no matched rule reports nothing.
func TestEntryWithNoMatchedRuleRunsNoUnit(t *testing.T) {
	cfg := config.Config{Rules: []config.RuleSpec{
		{Name: "ascii-csv", Check: "HasOnlyASCII", Enabled: true, Include: []string{`\.csv$`}},
	}}
	def, rules, batch := bindTestRule(t, "HasOnlyASCII", cfg, ScopeFile)

	file := model.File{Name: "grösse.log", RelPath: "grösse.log"}
	var subjects gateSubjects
	subjects.set(file)
	if rules[0].match(&subjects) {
		t.Fatal("the fixture's rule must refuse the file, or the dispatch would hand it over")
	}
	if msgs := def.RunFile(context.Background(), file, ScopeFile, batch, nil); len(msgs) != 0 {
		t.Errorf("no rule matched the file, so nothing may report on it: %v", msgs)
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
