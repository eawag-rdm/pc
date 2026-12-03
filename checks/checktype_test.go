package checks

import (
	"context"
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func TestDefaultRuleLeavesMessagesUntagged(t *testing.T) {
	// ReadMeContainsTOC is the check the shipped configs leave undeclared, so
	// the rule below is the synthesized one.
	plan := compilePlan(t, planConfig([]config.RuleSpec{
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

// ruleAdmits compiles cfg and reports whether the file-scope rule of check admits
// the file. Selectors are never compiled at match time, so every filter test
// goes through the startup compile.
func ruleAdmits(t *testing.T, cfg config.Config, check string, file model.File) bool {
	t.Helper()
	var subjects gateSubjects
	subjects.set(file)
	return planRule(t, compilePlan(t, cfg), check, ScopeFile).match(&subjects)
}

func TestMatchPatterns(t *testing.T) {
	ascii := func(include, exclude []string) config.Config {
		return config.Config{Rules: []config.RuleSpec{
			{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Include: include, Exclude: exclude},
		}}
	}
	tests := []struct {
		name  string
		cfg   config.Config
		file  string
		admit bool
	}{
		{"no include or exclude", ascii(nil, nil), "test.txt", true},
		{"file in include", ascii([]string{"test.txt"}, nil), "test.txt", true},
		{"file not in include", ascii([]string{"other.txt"}, nil), "test.txt", false},
		{"file in exclude", ascii(nil, []string{"txt"}), "test.txt", false},
		{"file not in exclude", ascii(nil, []string{"other.txt"}), "test.txt", true},
		{"one of several patterns matches", ascii([]string{"test", "sample"}, nil), "this is a sample", true},
		{"none of several patterns matches", ascii([]string{"test", "example"}, nil), "this is a sample", false},
		{"inline flag does not leak into the next pattern", ascii([]string{"(?i)readme", "LICENSE"}, nil), "license.txt", false},
		{"inline flag applies to the pattern that spells it", ascii([]string{"(?i)readme", "LICENSE"}, nil), "README.md", true},
		{"lists belong to a different check", config.Config{Rules: []config.RuleSpec{
			{Name: "IsValidName", Check: "IsValidName", Enabled: true, Include: []string{"other.txt"}},
		}}, "test.txt", true},
		{"repository-scoped rule is not a file filter", config.Config{Rules: []config.RuleSpec{
			{Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: false, Include: []string{"other.txt"}},
		}}, "test.txt", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ruleAdmits(t, test.cfg, "HasOnlyASCII", model.File{Name: test.file}); got != test.admit {
				t.Errorf("rule admits %q = %v; want %v", test.file, got, test.admit)
			}
		})
	}
}
