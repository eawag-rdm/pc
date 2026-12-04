package checks

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func TestCompileRejectsUnsupportedScope(t *testing.T) {
	mustFail(t, refusal(config.RuleSpec{Name: "r", Check: "names", Enabled: true, Scope: []string{"repository"}}), `check "names" does not support scope "repository"`)
}

func TestScopeResolutionAgreesAcrossIdentityAndPlan(t *testing.T) {
	// Refusal and plan resolve a scope list alike: an unknown scope is reported once, not also as a duplicate.
	pair := func(scope string) error {
		return refusal(
			config.RuleSpec{Name: "words-by-name", Check: "words", Scope: []string{scope}, Enabled: true, Include: []string{"data/"}},
			config.RuleSpec{Name: "words-by-path", Check: "words", Scope: []string{scope}, Enabled: true, Include: []string{"data/"}, Subject: "path"},
		)
	}

	err := pair("fil")
	mustFail(t, err, `unknown scope "fil"`)
	if err != nil && strings.Contains(err.Error(), "resolves to the same rule as") {
		t.Errorf("two rules the misspelled scope left unresolved must not be reported as duplicates: %v", err)
	}

	// Spelled correctly, the scope decides the subject reading and the pair is two different rules.
	if err := pair("file"); err != nil {
		t.Errorf("the same pair under a scope that resolves gates two different subjects, so both must load: %v", err)
	}
}

func TestCompileAggregatesLoadErrors(t *testing.T) {
	mustFail(t, refusal(
		config.RuleSpec{Name: "names", Check: "names", Enabled: true, Include: []string{"("}},
		config.RuleSpec{Name: "words", Check: "words", Enabled: true, Exclude: []string{"[a-"}},
		config.RuleSpec{Name: "repo", Check: "repo", Enabled: true, Exclude: []string{"keep.txt", ""}},
		config.RuleSpec{Name: "typo", Check: "namesXX", Enabled: true},
	),
		`rule "typo": unknown check "namesXX"`,
		`rule "names": selector for rule "names": include[0] "("`,
		`rule "words": selector for rule "words": exclude[0] "[a-"`,
		`rule "repo": selector for rule "repo": exclude[1] "": empty pattern`)
}

func TestCompileReportsTwinsWithSiblingFaults(t *testing.T) {
	mustFail(t, refusal(
		config.RuleSpec{Name: "names-a", Check: "names", Scope: []string{"file"}, Enabled: true, Include: []string{`\.csv$`}},
		config.RuleSpec{Name: "names-b", Check: "names", Scope: []string{"file"}, Enabled: true, Include: []string{`\.csv$`}},
		config.RuleSpec{Name: "names-bad", Check: "names", Scope: []string{"file"}, Enabled: true, Include: []string{"("}},
	), `rule "names-b": resolves to the same rule as "names-a"`, `selector for rule "names-bad"`)
}

func TestPlanRuleInfo(t *testing.T) {
	plan, err := compileFakeRules()
	if err != nil || plan.RuleInfo() != nil {
		t.Fatalf("no declared rule: got %v, want nil", err)
	}
	plan, err = compileFakeRules(
		config.RuleSpec{Name: "names", Check: "names", Enabled: true, Message: "Use ASCII names.", Priority: "must"},
		config.RuleSpec{Name: "words", Check: "words", Enabled: false, Message: "No spaces.", Priority: "recommended"},
		config.RuleSpec{Name: "repo", Check: "repo", Enabled: true},
	)
	if err != nil {
		t.Fatal(err)
	}
	// A disabled rule and a synthesized default rule have no entry; no priority is the default.
	want := map[string]model.RuleInfo{
		"names": {Message: "Use ASCII names.", Priority: model.PriorityMust},
		"repo":  {Priority: model.DefaultPriority},
	}
	if got := plan.RuleInfo(); !maps.Equal(got, want) {
		t.Errorf("RuleInfo() = %+v, want %+v", got, want)
	}
}

func TestCompileRejectsBadPriority(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		mustFail(t, refusal(
			config.RuleSpec{Name: "high", Check: "names", Enabled: enabled, Priority: "high"},
			config.RuleSpec{Name: "case", Check: "words", Enabled: enabled, Priority: "Must", Scope: []string{"nowhere"}},
		),
			`rule "high": unknown priority "high" (want one of must, should, recommended)`,
			`rule "case": unknown priority "Must"`,
			`rule "case": unknown scope`)
	}
}

func TestCompileRejectsMissingGeneral(t *testing.T) {
	// A zero GeneralConfig would skip every file as oversized, so a missing one is a load error.
	if _, err := Compile(&config.Config{}, fakeRegistry()); err == nil {
		t.Fatal("a config without [general] must fail the compile")
	}
}

func TestCompileValidatesDisabledRules(t *testing.T) {
	mustFail(t, refusal(config.RuleSpec{Name: "off", Check: "names", Include: []string{"("}}), `selector for rule "off"`)
	mustFail(t, refusal(config.RuleSpec{Name: "off", Check: "names", Params: []map[string]interface{}{{"nonsense": true}}}), "takes no parameters")
}

func TestCompileRefusesMoreThan64RulesOfOneCheck(t *testing.T) {
	// Contributor bits are a uint64: a 65th rule of one check in one scope is a load error.
	// Each rule needs a word of its own: rules binding the same parameters at one gate are refused.
	specs := func(n int) []config.RuleSpec {
		rules := make([]config.RuleSpec, 0, n)
		for i := 0; i < n; i++ {
			rules = append(rules, config.RuleSpec{
				Name: fmt.Sprintf("words-%02d", i), Check: "words", Enabled: true,
				Include: []string{fmt.Sprintf(`_%02d\.csv$`, i)}, Params: []map[string]interface{}{{"word": fmt.Sprintf("w%02d", i)}},
			})
		}
		return rules
	}

	if err := refusal(specs(64)...); err != nil {
		t.Fatalf("64 rules of one check must compile: %v", err)
	}
	mustFail(t, refusal(specs(65)...), `check "words"`, "65")
}
