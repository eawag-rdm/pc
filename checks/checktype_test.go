package checks

import (
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// findingRules is the rule names of each finding of check, in message order.
func findingRules(messages []model.Message, check string) [][]string {
	var rules [][]string
	for _, m := range messages {
		if m.Check == check && m.Kind == model.Finding {
			rules = append(rules, m.Rules)
		}
	}
	return rules
}

func TestDefaultRuleLeavesMessagesUntagged(t *testing.T) {
	messages := runFakeRules(t, []model.File{{Name: "a.txt"}}, config.RuleSpec{Name: "declared", Check: "names", Enabled: true})
	if got := findingRules(messages, "names"); len(got) != 1 || !slices.Equal(got[0], []string{"declared"}) {
		t.Errorf("a declared rule must stamp its name, got %q", got)
	}
	if got := findingRules(messages, "repo"); len(got) != 1 || got[0] != nil {
		t.Errorf("a synthesized default rule must leave Rules empty, got %q", got)
	}
}

func TestMergedFindingNamesEveryContributingRule(t *testing.T) {
	// Two rules the loader accepts as different rules while both admit every
	// file: what separates them is a field that does no work without a pattern
	// to apply it to.
	messages := runFakeRules(t, []model.File{{Name: "a.txt"}},
		config.RuleSpec{Name: "names", Check: "names", Enabled: true},
		config.RuleSpec{Name: "names-folded", Check: "names", Enabled: true, IgnoreCase: true})
	if got := findingRules(messages, "names"); len(got) != 1 || !slices.Equal(got[0], []string{"names", "names-folded"}) {
		t.Errorf("two rules that bound one unit must report once, naming both; got %q", got)
	}
}

func TestMergedAttributionExcludesNonMatchingRules(t *testing.T) {
	// Three rules of a parameterless check share one scan; fixture names equal their RelPath and are lower case.
	rules := []config.RuleSpec{
		{Name: "names-csv", Check: "names", Enabled: true, Include: []string{`\.csv$`}},
		{Name: "names-messwerte", Check: "names", Enabled: true, IgnoreCase: true, Include: []string{`^messwerte`}},
		{Name: "names-logs", Check: "names", Enabled: true, Subject: "path", Include: []string{`\.log$`}},
	}
	for _, tc := range []struct {
		name string
		want []string
	}{
		{"messwerte_grösse.csv", []string{"names-csv", "names-messwerte"}},
		{"grösse.log", []string{"names-logs"}},
	} {
		messages := runFakeRules(t, []model.File{{Name: tc.name, RelPath: tc.name}}, rules...)
		if got := findingRules(messages, "names"); len(got) != 1 || !slices.Equal(got[0], tc.want) {
			t.Errorf("%s: the shared unit must report once, naming %q; got %q", tc.name, tc.want, got)
		}
	}
}

func TestMatchPatterns(t *testing.T) {
	names := func(include, exclude []string) []config.RuleSpec {
		return []config.RuleSpec{{Name: "names", Check: "names", Enabled: true, Include: include, Exclude: exclude}}
	}
	tests := []struct {
		name  string
		rules []config.RuleSpec
		file  string
		admit bool
	}{
		{"no include or exclude", names(nil, nil), "test.txt", true},
		{"file in include", names([]string{"test.txt"}, nil), "test.txt", true},
		{"file not in include", names([]string{"other.txt"}, nil), "test.txt", false},
		{"file in exclude", names(nil, []string{"txt"}), "test.txt", false},
		{"file not in exclude", names(nil, []string{"other.txt"}), "test.txt", true},
		{"one of several patterns matches", names([]string{"test", "sample"}, nil), "this is a sample", true},
		{"none of several patterns matches", names([]string{"test", "example"}, nil), "this is a sample", false},
		{"inline flag does not leak into the next pattern", names([]string{"(?i)readme", "LICENSE"}, nil), "license.txt", false},
		{"inline flag applies to the pattern that spells it", names([]string{"(?i)readme", "LICENSE"}, nil), "README.md", true},
		{"lists belong to a different check", []config.RuleSpec{{Name: "words", Check: "words", Enabled: true, Include: []string{"other.txt"}}}, "test.txt", true},
		{"repository-scoped rule is not a file filter", []config.RuleSpec{{Name: "repo", Check: "repo", Include: []string{"other.txt"}}}, "test.txt", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			messages := runFakeRules(t, []model.File{{Name: test.file}}, test.rules...)
			if got := countFindings(messages, "names") == 1; got != test.admit {
				t.Errorf("rule admits %q = %v; want %v", test.file, got, test.admit)
			}
		})
	}
}
