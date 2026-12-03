package checks

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func TestCompileRejectsBadParamType(t *testing.T) {
	cases := map[string]struct {
		config config.Config
		want   string
	}{
		"keywords is not a list": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
					{"keywords": "password", "info": "found"},
				}},
			}),
			want: `"keywords" must be a list of strings`,
		},
		"info is not a string": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
					{"keywords": []string{"password"}, "info": []string{"found"}},
				}},
			}),
			want: `"info" must be a string`,
		},
		"disallowed_names missing": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsValidName", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{{"names": []string{".git"}}}},
			}),
			want: `unknown key "names"`,
		},
		"readme_names is not a list": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "HasReadme", Check: "HasReadme", Enabled: true, Params: []map[string]interface{}{{"readme_names": "readme.md"}}},
			}),
			want: `"readme_names" must be a list of strings`,
		},
		"a check that takes no parameters": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Params: []map[string]interface{}{{"keywords": []string{"x"}}}},
			}),
			want: `check "HasOnlyASCII" takes no parameters`,
		},
		"maxLength is zero": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsFileNameTooLong", Check: "IsFileNameTooLong", Enabled: true, Params: []map[string]interface{}{{"maxLength": int64(0)}}},
			}),
			want: `"maxLength" has the wrong type or an invalid value (0)`,
		},
		"maxLength is a string": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsFileNameTooLong", Check: "IsFileNameTooLong", Enabled: true, Params: []map[string]interface{}{{"maxLength": "abc"}}},
			}),
			want: `"maxLength" has the wrong type or an invalid value ("abc")`,
		},
		"IsFileNameTooLong with two parameter sets": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsFileNameTooLong", Check: "IsFileNameTooLong", Enabled: true, Params: []map[string]interface{}{{"maxLength": int64(10)}, {"maxLength": int64(20)}}},
			}),
			want: `check "IsFileNameTooLong" takes one parameter set`,
		},
		"IsFileNameTooLong with an unknown key": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsFileNameTooLong", Check: "IsFileNameTooLong", Enabled: true, Params: []map[string]interface{}{{"maxlength": int64(64)}}},
			}),
			want: `unknown key "maxlength"`,
		},
		"IsNotPublisherPDF takes no parameters": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "papers", Check: "IsNotPublisherPDF", Enabled: true, Params: []map[string]interface{}{{"keywords": []string{"x"}}}},
			}),
			want: `check "IsNotPublisherPDF" takes no parameters`,
		},
		"a keyword rule with an unknown key": {
			config: anchoredConfig([]config.RuleSpec{
				{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
					{"keywords": []string{"password"}, "info": "found", "keyword": []string{"typo"}},
				}},
			}),
			want: `unknown key "keyword"`,
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := test.config
			_, err := Compile(&cfg, NewRegistry())
			if err == nil {
				t.Fatal("a wrong-typed parameter must fail the compile")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("the compile must fail on %s: %v", test.want, err)
			}
		})
	}
}

func TestCompileRejectsUnsupportedScope(t *testing.T) {
	keywords, _ := NewRegistry().lookup("IsFreeOfKeywords")

	if _, err := ruleScopes(config.RuleSpec{Check: "IsFreeOfKeywords", Scope: []string{"repository"}}, keywords); err == nil || !strings.Contains(err.Error(), "does not support scope") {
		t.Errorf("a scope the check does not support must be a load error, got %v", err)
	}
}

func TestScopeResolutionAgreesAcrossIdentityAndPlan(t *testing.T) {
	// Refusal and plan resolve a scope list alike: an unknown scope is reported once, not also as a duplicate.
	pair := func(scope string) config.Config {
		return anchoredConfig([]config.RuleSpec{
			{Name: "keywords-by-name", Check: "IsFreeOfKeywords", Scope: []string{scope}, Enabled: true, Include: []string{"data/"}},
			{Name: "keywords-by-path", Check: "IsFreeOfKeywords", Scope: []string{scope}, Enabled: true, Include: []string{"data/"}, Subject: "path"},
		})
	}

	cfg := pair("fil")
	_, err := Compile(&cfg, NewRegistry())
	if err == nil {
		t.Fatal("a scope name no scope answers to must fail the compile")
	}
	if want := `unknown scope "fil"`; !strings.Contains(err.Error(), want) {
		t.Errorf("the load must report %s: %v", want, err)
	}
	if strings.Contains(err.Error(), "resolves to the same rule as") {
		t.Errorf("two rules the misspelled scope left unresolved must not be reported as duplicates: %v", err)
	}

	// Spelled correctly, the scope decides the subject reading and the pair is two different rules.
	cfg = pair("file")
	if _, err := Compile(&cfg, NewRegistry()); err != nil {
		t.Errorf("the same pair under a scope that resolves gates two different subjects, so both must load: %v", err)
	}
}

func TestCompileAggregatesLoadErrors(t *testing.T) {
	cfg := anchoredConfig([]config.RuleSpec{
		{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Include: []string{"("}},
		{Name: "HasNoWhiteSpace", Check: "HasNoWhiteSpace", Enabled: true, Exclude: []string{"[a-"}},
		{Name: "IsValidName", Check: "IsValidName", Enabled: true, Exclude: []string{"keep.txt", ""}},
		{Name: "typo", Check: "IsFreeOfKeywordsXX", Enabled: true},
	})
	_, err := Compile(&cfg, NewRegistry())
	if err == nil {
		t.Fatal("expected a load error")
	}
	for _, want := range []string{
		`rule "typo": unknown check "IsFreeOfKeywordsXX"`,
		`rule "HasOnlyASCII": selector for rule "HasOnlyASCII": include[0] "("`,
		`rule "HasNoWhiteSpace": selector for rule "HasNoWhiteSpace": exclude[0] "[a-"`,
		`rule "IsValidName": selector for rule "IsValidName": exclude[1] "": empty pattern`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("aggregated error must name %q: %v", want, err)
		}
	}
}

func TestCompileReportsTwinsWithSiblingFaults(t *testing.T) {
	cfg := anchoredConfig([]config.RuleSpec{
		{Name: "ascii-a", Check: "HasOnlyASCII", Scope: []string{"file"}, Enabled: true, Include: []string{`\.csv$`}},
		{Name: "ascii-b", Check: "HasOnlyASCII", Scope: []string{"file"}, Enabled: true, Include: []string{`\.csv$`}},
		{Name: "ascii-bad", Check: "HasOnlyASCII", Scope: []string{"file"}, Enabled: true, Include: []string{"("}},
	})
	_, err := Compile(&cfg, NewRegistry())
	if err == nil {
		t.Fatal("a twin rule and an uncompilable pattern must both refuse the load")
	}
	for _, want := range []string{
		`rule "ascii-b": resolves to the same rule as "ascii-a"`,
		`selector for rule "ascii-bad"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the aggregate must report %q alongside the check's other fault: %v", want, err)
		}
	}
}

func TestPlanRuleInfo(t *testing.T) {
	if got := NewPlan(nil).RuleInfo(); got != nil {
		t.Errorf("no declared rule: got %+v, want nil", got)
	}
	plan := compilePlan(t, planConfig([]config.RuleSpec{
		{Name: "ascii", Check: "HasOnlyASCII", Enabled: true, Message: "Use ASCII names.", Priority: "must"},
		{Name: "spaces", Check: "HasNoWhiteSpace", Enabled: false, Message: "No spaces.", Priority: "recommended"},
		{Name: "length", Check: "IsFileNameTooLong", Enabled: true, Priority: "recommended"},
	}))
	got := plan.RuleInfo()
	want := map[string]model.RuleInfo{
		"ascii":  {Message: "Use ASCII names.", Priority: model.PriorityMust},
		"length": {Priority: model.PriorityRecommended},
	}
	// The anchors set no priority: they get the default. Every other check
	// has a synthesized default rule, which has no entry.
	for _, check := range AnchoredChecks() {
		want[check] = model.RuleInfo{Priority: model.DefaultPriority}
	}
	if !maps.Equal(got, want) {
		t.Errorf("RuleInfo() = %+v, want %+v", got, want)
	}
}

func TestCompileRejectsBadPriority(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		cfg := anchoredConfig([]config.RuleSpec{
			{Name: "high", Check: "HasOnlyASCII", Enabled: enabled, Priority: "high"},
			{Name: "case", Check: "HasNoWhiteSpace", Enabled: enabled, Priority: "Must", Scope: []string{"nowhere"}},
		})
		_, err := Compile(&cfg, NewRegistry())
		if err == nil {
			t.Fatalf("enabled = %v: compile accepted unknown priorities", enabled)
		}
		for _, want := range []string{
			`rule "high": unknown priority "high" (want one of must, should, recommended)`,
			`rule "case": unknown priority "Must"`,
			`rule "case": unknown scope`,
		} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("enabled = %v: error does not name %q:\n%v", enabled, want, err)
			}
		}
	}
}

func TestCompileRejectsMissingGeneral(t *testing.T) {
	// A zero GeneralConfig would skip every file as oversized, so a missing one is a load error.
	cfg := config.Config{Rules: []config.RuleSpec{{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true}}}
	if _, err := Compile(&cfg, NewRegistry()); err == nil {
		t.Fatal("a config without [general] must fail the compile")
	}
}

func TestCompileShippedConfigs(t *testing.T) {
	for _, path := range []string{
		"../pc.toml.example",
		"../testdata/test_config.toml",
	} {
		t.Run(path, func(t *testing.T) {
			cfg, err := config.LoadConfig(path)
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			plan, err := Compile(cfg, NewRegistry())
			if err != nil {
				t.Fatalf("compile config: %v", err)
			}
			// Every shipped config carries one keyword rule, so the archive path takes the single-member-rule admission.
			entry := planEntry(t, plan, "IsFreeOfKeywords", ScopeArchiveMember)
			if len(entry.Rules) != 1 || entry.Batch.perRule {
				t.Errorf("shipped configs must keep the single-member-rule fast path: %d rules, perRule %v", len(entry.Rules), entry.Batch.perRule)
			}
		})
	}
}

func TestCompileValidatesDisabledRules(t *testing.T) {
	cfg := anchoredConfig([]config.RuleSpec{
		{Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: false, Include: []string{"("}},
	})
	if _, err := Compile(&cfg, NewRegistry()); err == nil {
		t.Fatal("a disabled rule's uncompilable list must refuse the load")
	}
	cfg = anchoredConfig([]config.RuleSpec{
		{Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: false,
			Params: []map[string]interface{}{{"nonsense": true}}},
	})
	if _, err := Compile(&cfg, NewRegistry()); err == nil {
		t.Fatal("a disabled rule's unknown parameter must refuse the load")
	}
}

func TestCompileRefusesMoreThan64RulesOfOneCheck(t *testing.T) {
	// Rules of one check binding the same parameters at one gate are refused, so each needs a keyword of its own,
	// which a parameter-less check cannot offer.
	// Contributor bits are a uint64: a 65th rule of one check in one scope is a load error.
	specs := func(n int) []config.RuleSpec {
		rules := make([]config.RuleSpec, 0, n)
		for i := 0; i < n; i++ {
			rules = append(rules, config.RuleSpec{
				Name:    fmt.Sprintf("keywords-%02d", i),
				Check:   "IsFreeOfKeywords",
				Enabled: true,
				Include: []string{fmt.Sprintf(`_%02d\.csv$`, i)},
				Params:  []map[string]interface{}{{"keywords": []string{fmt.Sprintf("kw_%02d", i)}, "info": "found"}},
			})
		}
		return rules
	}

	cfg := anchoredConfig(specs(64))
	if _, err := Compile(&cfg, NewRegistry()); err != nil {
		t.Fatalf("64 rules of one check must compile: %v", err)
	}
	cfg = anchoredConfig(specs(65))
	_, err := Compile(&cfg, NewRegistry())
	if err == nil {
		t.Fatal("a 65th rule of one check must refuse the load")
	}
	for _, want := range []string{`check "IsFreeOfKeywords"`, "65"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal must name %s: %v", want, err)
		}
	}
}
