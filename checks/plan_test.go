package checks

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// anchoredConfig fills in what every config needs to compile - the [general]
// section and a [[rule]] for each anchored check - so a test that only cares
// about its own rules can leave both out.
func anchoredConfig(rules []config.RuleSpec) config.Config {
	return config.Config{
		General: &config.GeneralConfig{},
		Rules:   testkit.WithAnchors(rules, AnchoredChecks()),
	}
}

// compileAnchored compiles an anchoredConfig against the real registry, the way
// both frontends do at startup.
// admits runs sel over one subject through a Scratch, as the dispatch does.
func admits(sel *config.Selector, subject string) bool {
	var sc config.Scratch
	sc.Set(subject)
	return sel.MatchScratch(&sc)
}

func compileAnchored(t *testing.T, cfg config.Config) *Plan {
	t.Helper()
	plan, err := Compile(&cfg, NewRegistry())
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	return plan
}

// planEntry returns the entry of one check in one scope of a *Plan or a *Session.
func planEntry(t *testing.T, from interface{ scope(Scope) []PlanEntry }, name string, scope Scope) PlanEntry {
	t.Helper()
	for _, entry := range from.scope(scope) {
		if entry.Def.Name == name {
			return entry
		}
	}
	t.Fatalf("%s has no entry in scope %s", name, scope)
	return PlanEntry{}
}

func TestCompileRejectsUnknownCheck(t *testing.T) {
	cfg := anchoredConfig([]config.RuleSpec{
		{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true},
		{Name: "typo", Check: "IsFreeOfKeywordsXX", Enabled: true},
	})
	_, err := Compile(&cfg, NewRegistry())
	if err == nil {
		t.Fatal("a declaration naming no known check must fail the compile")
	}
	// The rule's own name and the check it asks for, so the author finds the
	// declaration.
	for _, want := range []string{`"typo"`, `"IsFreeOfKeywordsXX"`, "unknown check"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must say %q: %v", want, err)
		}
	}
}

// TestCompileRejectsBadParamType pins the fault each config carries: the anchors are
// filled in, so a corrected config compiles clean and the case cannot pass on another error.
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

	// A scope the check does not serve.
	if _, err := ruleScopes(config.RuleSpec{Check: "IsFreeOfKeywords", Scope: []string{"repository"}}, keywords); err == nil || !strings.Contains(err.Error(), "does not support scope") {
		t.Errorf("a scope the check does not support must be a load error, got %v", err)
	}
	// A scope that does not exist at all.
	if _, err := ruleScopes(config.RuleSpec{Check: "IsFreeOfKeywords", Scope: []string{"nonsense"}}, keywords); err == nil || !strings.Contains(err.Error(), "unknown scope") {
		t.Errorf("an unknown scope name must be a load error, got %v", err)
	}
	// The scopes it does serve resolve.
	scopes, err := ruleScopes(config.RuleSpec{Check: "IsFreeOfKeywords", Scope: []string{"file", "archive-member"}}, keywords)
	if err != nil || len(scopes) != 2 {
		t.Errorf("supported scopes must resolve, got (%v, %v)", scopes, err)
	}
	// Naming none takes the check's own.
	if scopes, err = ruleScopes(config.RuleSpec{Check: "IsFreeOfKeywords"}, keywords); err != nil || len(scopes) != 2 {
		t.Errorf("a rule naming no scope takes the check's own, got (%v, %v)", scopes, err)
	}
}

// TestScopeResolutionAgreesAcrossIdentityAndPlan pins one reading of a declared scope list:
// the duplicate refusal and the plan resolve it alike, so an unknown scope is reported once,
// never also as a duplicate.
func TestScopeResolutionAgreesAcrossIdentityAndPlan(t *testing.T) {
	// One pair of rules, spelled two ways.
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

	// The premise of the arm above: spelled correctly, the scope decides the
	// subject reading and the pair is two DIFFERENT rules.
	cfg = pair("file")
	if _, err := Compile(&cfg, NewRegistry()); err != nil {
		t.Errorf("the same pair under a scope that resolves gates two different subjects, so both must load: %v", err)
	}
}

// TestCompileAggregatesLoadErrors pins that a config author is told every fault
// at once - all bad patterns, and every rule that names no check - rather than
// one per run.
func TestCompileAggregatesLoadErrors(t *testing.T) {
	cfg := anchoredConfig([]config.RuleSpec{
		{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Include: []string{"("}},
		{Name: "HasNoWhiteSpace", Check: "HasNoWhiteSpace", Enabled: true, Exclude: []string{"[a-"}},
		{Name: "IsValidName", Check: "IsValidName", Enabled: true, Exclude: []string{"keep.txt", ""}},
		{Name: "NoSuchCheck", Check: "NoSuchCheck", Enabled: true},
	})
	_, err := Compile(&cfg, NewRegistry())
	if err == nil {
		t.Fatal("expected a load error")
	}
	for _, want := range []string{"HasOnlyASCII", "HasNoWhiteSpace", "IsValidName", "NoSuchCheck"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("aggregated error must name %q: %v", want, err)
		}
	}
}

// TestCompileReportsTwinsWithSiblingFaults pins that a twin does not take the check's other
// rules out of the load: a sibling's fault is reported in the same run. Only Compile shows it.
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

// TestCompileSkipsDisabledSecretScan pins the phase gate's new home: the secrets
// scan runs off its rule's enabled flag, so a disabled scan is simply not in
// the plan.
func TestCompileSkipsDisabledSecretScan(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cfg := anchoredConfig([]config.RuleSpec{
			{Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: enabled},
		})
		plan, err := Compile(&cfg, fakeSecretsRegistry(&goScanner{}))
		if err != nil {
			t.Fatalf("compile rules: %v", err)
		}
		found := false
		for _, entry := range plan.scope(ScopeRepository) {
			found = found || entry.Def.Name == "IsFreeOfSecrets"
		}
		if found != enabled {
			t.Errorf("enabled = %v: secrets rule in plan = %v", enabled, found)
		}
	}
}

// TestPlanRuleInfo pins that the plan gives the data of its enabled declared
// rules only - not of a disabled rule or a synthesized default - with the
// configured priority or the default one, and a fresh map on every call.
func TestPlanRuleInfo(t *testing.T) {
	if got := NewPlan(nil).RuleInfo(); got != nil {
		t.Errorf("no declared rule: got %+v, want nil", got)
	}
	plan := compileAnchored(t, anchoredConfig([]config.RuleSpec{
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
	got["ascii"] = model.RuleInfo{}
	if plan.RuleInfo()["ascii"].Message != "Use ASCII names." {
		t.Error("RuleInfo() hands out the plan's own map")
	}
}

// TestCompileRejectsBadPriority: an unknown priority fails the load on an
// enabled and on a disabled rule, joined with the rule's other faults.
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

// TestCompileRejectsMissingGeneral pins that the scan bounds are never fabricated: a zero
// GeneralConfig would skip every file as oversized, so it is a load error.
func TestCompileRejectsMissingGeneral(t *testing.T) {
	cfg := config.Config{Rules: []config.RuleSpec{{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true}}}
	if _, err := Compile(&cfg, NewRegistry()); err == nil {
		t.Fatal("a config without [general] must fail the compile")
	}
}

// TestCompileErrorExposesSelectorFault pins that a pattern fault stays
// MATCHABLE through the aggregate: callers that want the faulty patterns rather
// than the message text match *config.SelectorError with errors.As.
func TestCompileErrorExposesSelectorFault(t *testing.T) {
	cfg := anchoredConfig([]config.RuleSpec{{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true, Include: []string{"("}}})
	_, err := Compile(&cfg, NewRegistry())
	if err == nil {
		t.Fatal("an uncompilable pattern must fail the compile")
	}
	var compileErr *config.SelectorError
	if !errors.As(err, &compileErr) {
		t.Fatalf("the aggregate must stay matchable as *config.SelectorError: %v", err)
	}
	if compileErr.Rule != "HasOnlyASCII" || len(compileErr.Faults) == 0 {
		t.Errorf("the fault must name its rule and its patterns: %+v", compileErr)
	}
	// The message carries the faulty list position and the regexp engine's own
	// diagnosis, not just the pattern.
	for _, want := range []string{"include[0]", "missing closing"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must say %q: %v", want, err)
		}
	}
}

// TestBuildMemberAdmissionTwoRules pins the plan-wide member decision on the production path:
// two member rules give the iterator the UNION of their literals, and the per-rule gates
// still run, since the union is nobody's own filter.
func TestBuildMemberAdmissionTwoRules(t *testing.T) {
	// Case-SENSITIVE literals: a case-folding selector may never gate a union
	// skip (config.UnionLiterals), pinned by the ignoreCase case below.
	raw := testkit.MemberRule("raw-members", []string{"raw/"}, false)
	raw.Params = []map[string]interface{}{{"keywords": []string{"token"}, "info": "found"}}
	plan := compileAnchored(t, anchoredConfig([]config.RuleSpec{
		testkit.MemberRule("data-members", []string{"data/"}, false),
		raw,
	}))

	entry := planEntry(t, plan, "IsFreeOfKeywords", ScopeArchiveMember)
	if len(entry.Rules) != 2 {
		t.Fatalf("expected 2 member rules, got %d", len(entry.Rules))
	}
	batch := entry.Batch
	if !batch.perRule {
		t.Fatal("a union admission is nobody's own filter: the per-rule gates must still run")
	}
	if batch.admit == nil {
		t.Fatal("two literal member selectors must produce a union pre-filter")
	}
	// Subject "path": the union carries member-path literals, so matching it
	// against a base name would skip every nested member.
	if !admits(batch.admit, "data/one.csv") || !admits(batch.admit, "raw/two.csv") {
		t.Error("the union must admit the members of both rules, matched by PATH")
	}
	if admits(batch.admit, "docs/three.csv") {
		t.Error("the union must skip a member no rule can match")
	}
	// A member rule's dispatch gate admits every ARCHIVE: the selector
	// addresses members, so the container is never gated on it.
	if !entry.Rules[0].unfiltered {
		t.Error("a member rule's dispatch gate must admit every archive")
	}

	// An ignoreCase selector may never gate a union skip: fastMatcher-style
	// folding is narrower than RE2 (?i), so the pass is disabled entirely.
	plan = compileAnchored(t, anchoredConfig([]config.RuleSpec{
		testkit.MemberRule("data-members", []string{"data/"}, false),
		testkit.MemberRule("raw-members", []string{"raw/"}, true),
	}))
	entry = planEntry(t, plan, "IsFreeOfKeywords", ScopeArchiveMember)
	if entry.Batch.admit != nil {
		t.Error("an ignoreCase member rule must disable the union pre-filter")
	}
	if !entry.Batch.perRule {
		t.Error("without a union, the per-rule gates are the only member filter")
	}
}

// TestRuleMemberScopeGatesMembers pins that at archive-member scope the selector addresses
// members: the dispatch gate admits every archive and the member gate matches the pattern.
func TestRuleMemberScopeGatesMembers(t *testing.T) {
	plan := compileAnchored(t, anchoredConfig([]config.RuleSpec{{
		Name: "csv-members", Check: "IsFreeOfKeywords", Scope: []string{"archive-member"}, Enabled: true,
		Include: []string{`\.csv$`},
		Params:  []map[string]interface{}{{"keywords": []string{"password"}, "info": "found"}},
	}}))
	entry := planEntry(t, plan, "IsFreeOfKeywords", ScopeArchiveMember)
	if len(entry.Rules) != 1 {
		t.Fatalf("expected 1 member rule, got %d", len(entry.Rules))
	}
	rule := entry.Rules[0]
	if !rule.unfiltered {
		t.Error("a member rule's dispatch gate must admit every archive")
	}
	if rule.Member == nil {
		t.Fatal("the member gate must carry the rule's selector")
	}
	if !admits(rule.Member, "one.csv") || admits(rule.Member, "two.txt") {
		t.Error("the member gate must match the pattern against members")
	}
	// One member rule: the iterator filters through that rule's own config.
	if entry.Batch.admit != rule.Member || entry.Batch.perRule {
		t.Error("with one member rule the iterator must use its selector directly")
	}
}

// TestCompileShippedConfigs runs every shipped config through LoadConfig and Compile. It lives
// here because LoadConfig alone rejects neither an unknown check, a bad parameter type, nor
// an unsupported scope.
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
			// Every shipped config carries ONE keyword rule, so the archive path takes the
			// single-member-rule admission: the iterator gets that rule's own selector.
			entry := planEntry(t, plan, "IsFreeOfKeywords", ScopeArchiveMember)
			if len(entry.Rules) != 1 || entry.Batch.perRule {
				t.Errorf("shipped configs must keep the single-member-rule fast path: %d rules, perRule %v", len(entry.Rules), entry.Batch.perRule)
			}
		})
	}
}

// TestCompileValidatesDisabledRules pins that a disabled rule still binds its parameters and
// compiles its selectors, so a config the scan could not honour fails at load. Only then is it
// left out of the plan.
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

// TestCompileRefusesMoreThan64RulesOfOneCheck pins the merge mask's edge: contributor bits
// are a uint64, so a 65th rule of one check in one scope is a load error, while 64 still compiles.
func TestCompileRefusesMoreThan64RulesOfOneCheck(t *testing.T) {
	// Rules of one check that bind the same parameters where their gates meet
	// are refused, so each rule scans for a keyword of its own - which a
	// parameter-less check has no room for, its rules all binding its one scan.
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

// TestRepositoryRuleRejectsBadPattern pins that the repository rule's lists, now live, refuse
// an uncompilable pattern at boot instead of sitting inert.
func TestRepositoryRuleRejectsBadPattern(t *testing.T) {
	cfg := anchoredConfig([]config.RuleSpec{
		{
			Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Include: []string{"^raw/("},
			Params:  []map[string]interface{}{{"readme_names": []string{"readme.md"}}},
		},
	})
	if _, err := Compile(&cfg, NewRegistry()); err == nil {
		t.Fatal("an uncompilable HasReadme pattern must refuse the boot")
	}
}
