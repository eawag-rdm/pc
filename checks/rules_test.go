package checks

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// loadRuleSpecs drives doc through the real loader and ruleSpecs, not hand-built specs,
// so a new non-data field on RuleSpec cannot silently retire the duplicate refusal.
func loadRuleSpecs(t *testing.T, doc string) ([]config.RuleSpec, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pc.toml")
	testkit.WriteFile(t, path, []byte(doc))
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return ruleSpecs(cfg, NewRegistry())
}

// assembleRuleSpecs runs ruleSpecs over hand-built specs plus the anchors, so
// only the rules under test decide the verdict.
func assembleRuleSpecs(rules ...config.RuleSpec) ([]config.RuleSpec, error) {
	cfg := config.Config{Rules: testkit.WithAnchors(rules, AnchoredChecks())}
	return ruleSpecs(&cfg, NewRegistry())
}

// specsForCheck returns the assembled specs of one check.
func specsForCheck(specs []config.RuleSpec, check string) []config.RuleSpec {
	var out []config.RuleSpec
	for _, spec := range specs {
		if spec.Check == check {
			out = append(out, spec)
		}
	}
	return out
}

func TestRuleSpecsRefuseSharedParams(t *testing.T) {
	_, err := loadRuleSpecs(t, anchors()+`
[[rule]]
name    = "csv-credentials"
check   = "IsFreeOfKeywords"
include = ["\\.csv$"]
  [[rule.params]]
  keywords = ["password"]
  info     = "credential keyword"

[[rule]]
name    = "txt-credentials"
check   = "IsFreeOfKeywords"
include = ["\\.txt$"]
  [[rule.params]]
  keywords = ["password"]
  info     = "credential keyword"
`)
	if want := `rules "csv-credentials" and "txt-credentials" bind the same parameters at the same scope`; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error must name %q: %v", want, err)
	}
}

func TestRuleSpecsNormalizesBeforeCompare(t *testing.T) {
	// HasOnlyASCII serves the file and archive-file-list scopes, so an omitted
	// subject means "name" there and the spelled-out one is the same subject.
	cases := []struct {
		name string
		key  string
	}{
		{"declared subject equals the default", `subject = "name"`},
		{"empty scope equals the check's own scopes", `scope   = []`},
		{"a spelled-out scope equals the check's own scopes", `scope   = ["file", "archive-file-list"]`},
		{"a scope set in another order equals the check's own scopes", `scope   = ["archive-file-list", "file"]`},
		{"empty include equals no include", `include = []`},
		{"empty exclude equals no exclude", `exclude = []`},
		{"an empty params array equals no params", `params  = []`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadRuleSpecs(t, anchors()+`
[[rule]]
name    = "a"
check   = "HasOnlyASCII"

[[rule]]
name    = "b"
check   = "HasOnlyASCII"
`+tc.key+"\n")
			if err == nil {
				t.Fatal("a cosmetic difference must not save a duplicate rule")
			}
			if !strings.Contains(err.Error(), `rule "b": resolves to the same rule as "a"`) {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestRuleSpecsIgnoresPriority: two rules that differ only in their priority
// are one rule, and the error says why.
func TestRuleSpecsIgnoresPriority(t *testing.T) {
	_, err := assembleRuleSpecs(
		config.RuleSpec{Name: "a", Check: "HasOnlyASCII", Enabled: true},
		config.RuleSpec{Name: "b", Check: "HasOnlyASCII", Enabled: true, Priority: "must"},
	)
	if err == nil {
		t.Fatal("a priority difference must not save a duplicate rule")
	}
	if want := `rule "b": resolves to the same rule as "a" (a different priority does not make a rule distinct)`; !strings.Contains(err.Error(), want) {
		t.Errorf("error must say %q: %v", want, err)
	}
}

// TestRuleSpecsRefusesTwinsAtThePathDefault pins that at the member scope an omitted
// subject and subject = "path" compile to one selector, so they are one rule.
func TestRuleSpecsRefusesTwinsAtThePathDefault(t *testing.T) {
	_, err := assembleRuleSpecs(
		config.RuleSpec{Name: "members", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"archive-member"}, Include: []string{"data/"}},
		config.RuleSpec{Name: "paths", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"archive-member"}, Subject: "path", Include: []string{"data/"}},
	)
	if err == nil {
		t.Fatal("spelling out the subject the scopes already read must not save a duplicate rule")
	}
	if !strings.Contains(err.Error(), `rule "paths": resolves to the same rule as "members"`) {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestRuleSpecsRefusesDisabledTwins pins that disabling a rule is no exemption: the
// load validates disabled rules, so a duplicate is caught before it is re-enabled.
func TestRuleSpecsRefusesDisabledTwins(t *testing.T) {
	_, err := assembleRuleSpecs(
		config.RuleSpec{Name: "off-a", Check: "HasOnlyASCII", Include: []string{`\.csv$`}},
		config.RuleSpec{Name: "off-b", Check: "HasOnlyASCII", Include: []string{`\.csv$`}},
	)
	if err == nil {
		t.Fatal("two identical disabled rules must be refused too")
	}
	if !strings.Contains(err.Error(), `rule "off-b": resolves to the same rule as "off-a"`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestRuleSpecsReportsEveryCopyAgainstTheFirst(t *testing.T) {
	_, err := loadRuleSpecs(t, anchors()+`
[[rule]]
name    = "csv-a"
check   = "HasOnlyASCII"
include = ["\\.csv$"]

[[rule]]
name    = "csv-b"
check   = "HasOnlyASCII"
include = ["\\.csv$"]

[[rule]]
name    = "csv-c"
check   = "HasOnlyASCII"
include = ["\\.csv$"]
`)
	if err == nil {
		t.Fatal("three copies of one rule must be refused")
	}
	if got := strings.Count(err.Error(), "resolves to the same rule as"); got != 2 {
		t.Errorf("three copies must be reported twice, got %d: %v", got, err)
	}
	for _, want := range []string{`rule "csv-b": resolves to the same rule as "csv-a"`, `rule "csv-c": resolves to the same rule as "csv-a"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must name %q: %v", want, err)
		}
	}
}

func TestRuleSpecsRefusesSiblingsDrivingOneScan(t *testing.T) {
	keywords := []map[string]any{{"keywords": []string{"password"}, "info": "found"}}
	cases := []struct {
		name  string
		rules []config.RuleSpec
		want  string
	}{
		{
			"one rule excludes what the other includes",
			[]config.RuleSpec{
				{Name: "skip-csv", Check: "IsFreeOfKeywords", Enabled: true, Exclude: []string{`\.csv$`}, Params: keywords},
				{Name: "only-csv", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.csv$`}, Params: keywords},
			},
			`rules "skip-csv" and "only-csv" bind the same parameters at the same scope`,
		},
		{
			// The repeated [[rule.params]] form declares several sets, and
			// sharing ONE of them is the scan both rules drive.
			"one shared group among several",
			[]config.RuleSpec{
				{Name: "credentials", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"password"}, "info": "found"}, {"keywords": []string{"Q:"}, "info": "internal"}}},
				{Name: "internals", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.txt$`},
					Params: []map[string]any{{"keywords": []string{"Q:"}, "info": "internal"}, {"keywords": []string{"token"}, "info": "token"}}},
			},
			`rules "credentials" and "internals" bind the same parameters at the same scope`,
		},
		{
			// A check serving both scope classes reads the subjects once per class:
			// at the file scope an undeclared subject means the name, as the sibling says.
			"they meet where an undeclared subject means the name",
			[]config.RuleSpec{
				{Name: "by-path", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{"data/"}},
				{Name: "by-name", Check: "IsFreeOfKeywords", Enabled: true, Subject: "name", Include: []string{"data/"}},
			},
			`rules "by-path" and "by-name" both drive its only scan`,
		},
		{
			// The mirror image: they meet at the member path both read.
			"they meet where an undeclared subject means the path",
			[]config.RuleSpec{
				{Name: "default-subject", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{"data/"}},
				{Name: "path-subject", Check: "IsFreeOfKeywords", Enabled: true, Subject: "path", Include: []string{"data/"}},
			},
			`rules "default-subject" and "path-subject" both drive its only scan`,
		},
		{
			"a check taking no parameters, meeting at the defaulted subject",
			[]config.RuleSpec{
				{Name: "skip-csv", Check: "HasOnlyASCII", Enabled: true, Exclude: []string{`\.csv$`}},
				{Name: "only-csv", Check: "HasOnlyASCII", Enabled: true, Subject: "name", Include: []string{`\.csv$`}},
			},
			`rules "skip-csv" and "only-csv" both drive its only scan (no parameters declared)`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := assembleRuleSpecs(tc.rules...)
			if err == nil {
				t.Fatal("two rules driving one scan must be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error must name %q: %v", tc.want, err)
			}
		})
	}
}

func TestRuleSpecsKeepsSiblingsOnDifferentScans(t *testing.T) {
	cases := []struct {
		name  string
		check string
		rules []config.RuleSpec
	}{
		{
			"the same files scanned for different keywords",
			"IsFreeOfKeywords",
			[]config.RuleSpec{
				{Name: "credentials", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"password"}, "info": "credential keyword"}}},
				{Name: "internals", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"Q:"}, "info": "internal keyword"}}},
			},
		},
		{
			"one rule excludes the pattern the other includes, with different parameters",
			"IsFreeOfKeywords",
			[]config.RuleSpec{
				{Name: "skip-csv", Check: "IsFreeOfKeywords", Enabled: true, Exclude: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"secret"}, "info": "found"}}},
				{Name: "only-csv", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"Q:"}, "info": "found"}}},
			},
		},
		{
			// Groups are compared as WRITTEN: a field spelled differently is two
			// parameter sets, whatever the compiled scans end up sharing.
			"the same keywords under a different info",
			"IsFreeOfKeywords",
			[]config.RuleSpec{
				{Name: "credentials", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"password"}, "info": "credential keyword"}}},
				{Name: "internals", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.txt$`},
					Params: []map[string]any{{"keywords": []string{"password"}, "info": "internal keyword"}}},
			},
		},
		{
			// "No group at all" is no set the other can share: only a check taking
			// no parameters would make the two one scan.
			"a rule declaring no group beside one that declares one",
			"IsFreeOfKeywords",
			[]config.RuleSpec{
				{Name: "credentials", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"password"}, "info": "credential keyword"}}},
				{Name: "no-parameters", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`}},
			},
		},
		{
			// ignoreCase is part of what a pair binds: the two file sets cannot come from one rule.
			"the same keywords folded differently",
			"IsFreeOfKeywords",
			[]config.RuleSpec{
				{Name: "folded", Check: "IsFreeOfKeywords", Enabled: true, IgnoreCase: true, Include: []string{`\.csv$`},
					Params: []map[string]any{{"keywords": []string{"password"}, "info": "found"}}},
				{Name: "exact", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.CSV$`},
					Params: []map[string]any{{"keywords": []string{"password"}, "info": "found"}}},
			},
		},
		{
			"a check taking no parameters folded differently",
			"HasOnlyASCII",
			[]config.RuleSpec{
				{Name: "folded", Check: "HasOnlyASCII", Enabled: true, IgnoreCase: true, Include: []string{`\.csv$`}},
				{Name: "exact", Check: "HasOnlyASCII", Enabled: true, Include: []string{`\.CSV$`}},
			},
		},
		{
			"one shared empty parameter set across scopes, which never meet",
			"IsFreeOfKeywords",
			[]config.RuleSpec{
				{Name: "files", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"file"}, Exclude: []string{"^data/"}},
				{Name: "members", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"archive-member"}, Include: []string{"^data/"}},
			},
		},
		{
			"a path pattern and a name pattern, which gate different files",
			"HasOnlyASCII",
			[]config.RuleSpec{
				{Name: "skip-raw-paths", Check: "HasOnlyASCII", Enabled: true, Subject: "path", Exclude: []string{"^raw/"}},
				{Name: "only-raw-names", Check: "HasOnlyASCII", Enabled: true, Subject: "name", Include: []string{"^raw/"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			specs, err := assembleRuleSpecs(tc.rules...)
			if err != nil {
				t.Fatalf("rules on different scans must load: %v", err)
			}
			if got := specsForCheck(specs, tc.check); len(got) != 2 {
				t.Fatalf("both rules must be kept, got %d", len(got))
			}
		})
	}
}

// TestRuleSpecsRefusesARepeatedParamsGroup pins the same contract inside ONE
// rule: a [[rule.params]] group declared twice buys that rule the second
// scan a sibling would have bought it.
func TestRuleSpecsRefusesARepeatedParamsGroup(t *testing.T) {
	_, err := assembleRuleSpecs(
		config.RuleSpec{Name: "twice", Check: "IsFreeOfKeywords", Enabled: true,
			Params: []map[string]any{
				{"keywords": []string{"password"}, "info": "found"},
				{"keywords": []string{"password"}, "info": "found"},
			}},
	)
	if err == nil {
		t.Fatal("one rule declaring the same parameter group twice must be refused")
	}
	if want := `rule "twice" declares [[rule.params]] group 1 again as group 2`; !strings.Contains(err.Error(), want) {
		t.Errorf("error must name %q: %v", want, err)
	}

	specs, err := assembleRuleSpecs(
		config.RuleSpec{Name: "both", Check: "IsFreeOfKeywords", Enabled: true,
			Params: []map[string]any{
				{"keywords": []string{"password"}, "info": "found"},
				{"keywords": []string{"Q:"}, "info": "found"},
			}},
	)
	if err != nil {
		t.Fatalf("two different groups are what the repeated form is for: %v", err)
	}
	if got := specsForCheck(specs, "IsFreeOfKeywords"); len(got) != 1 {
		t.Fatalf("the rule must be kept, got %d", len(got))
	}
}

// TestRuleSpecsRefusesAParkedDuplicate pins that a rule with enabled = false still binds
// its parameters, so the duplicate is refused now, not when it is re-enabled.
func TestRuleSpecsRefusesAParkedDuplicate(t *testing.T) {
	keywords := []map[string]any{{"keywords": []string{"password"}, "info": "found"}}
	_, err := assembleRuleSpecs(
		config.RuleSpec{Name: "parked-skip", Check: "IsFreeOfKeywords", Exclude: []string{`\.csv$`}, Params: keywords},
		config.RuleSpec{Name: "live-only", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.csv$`}, Params: keywords},
	)
	if err == nil {
		t.Fatal("a duplicate a disabled rule takes part in must be refused too")
	}
	if want := `rules "parked-skip" and "live-only" bind the same parameters at the same scope`; !strings.Contains(err.Error(), want) {
		t.Errorf("error must name %q: %v", want, err)
	}
}

// TestRuleSpecsReportsEveryDuplicatePairAtOnce pins the aggregation the rest
// of this file promises: a check binding two of its parameter sets twice is
// told about both pairs, rather than one refusal per load.
func TestRuleSpecsReportsEveryDuplicatePairAtOnce(t *testing.T) {
	credentials := []map[string]any{{"keywords": []string{"password"}, "info": "found"}}
	internals := []map[string]any{{"keywords": []string{"Q:"}, "info": "found"}}
	_, err := assembleRuleSpecs(
		config.RuleSpec{Name: "csv-credentials", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.csv$`}, Params: credentials},
		config.RuleSpec{Name: "txt-credentials", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.txt$`}, Params: credentials},
		config.RuleSpec{Name: "csv-internals", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.csv$`}, Params: internals},
		config.RuleSpec{Name: "txt-internals", Check: "IsFreeOfKeywords", Enabled: true, Include: []string{`\.txt$`}, Params: internals},
	)
	if err == nil {
		t.Fatal("two duplicate pairs must be refused")
	}
	for _, want := range []string{
		`check "IsFreeOfKeywords": rules "csv-credentials" and "txt-credentials" bind the same parameters at the same scope`,
		`check "IsFreeOfKeywords": rules "csv-internals" and "txt-internals" bind the same parameters at the same scope`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must name %q: %v", want, err)
		}
	}
	if got := strings.Count(err.Error(), "bind the same parameters"); got != 2 {
		t.Errorf("only the two pairs sharing a parameter set may be reported, got %d: %v", got, err)
	}
}

// baseTOML is the [general] section every [[rule]] fixture below shares.
const baseTOML = "[general]\nmaxFileSize = 1048576\n\n"

// anchors declares the rules Compile requires for the checks not set by the fixture,
// derived from AnchoredChecks so fixtures cannot drift. The keyword anchor is scoped to
// "file", so a fixture probing archive members keeps that scope to itself.
func anchors(except ...string) string {
	var doc strings.Builder
	for _, check := range AnchoredChecks() {
		if slices.Contains(except, check) {
			continue
		}
		doc.WriteString("[[rule]]\nname  = \"anchor-" + check + "\"\ncheck = \"" + check + "\"\n")
		if check == "IsFreeOfKeywords" {
			doc.WriteString("scope = [\"file\"]\n")
		}
		doc.WriteString("\n")
	}
	return doc.String()
}

// loadAndCompile drives doc through the REAL pipeline both frontends use:
// LoadConfig, then Compile against the real registry.
func loadAndCompile(t *testing.T, doc string) (*Plan, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pc.toml")
	testkit.WriteFile(t, path, []byte(baseTOML+doc))
	cfg, err := config.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	return Compile(cfg, NewRegistry())
}

// mustFail asserts the pipeline refuses doc with an error naming every want.
func mustFail(t *testing.T, doc string, want ...string) {
	t.Helper()
	_, err := loadAndCompile(t, doc)
	if err == nil {
		t.Fatal("expected a load error")
	}
	for _, sub := range want {
		if !strings.Contains(err.Error(), sub) {
			t.Errorf("error must name %q: %v", sub, err)
		}
	}
}

func TestRuleDuplicateName(t *testing.T) {
	mustFail(t, `
[[rule]]
name  = "twice"
check = "HasOnlyASCII"

[[rule]]
name  = "twice"
check = "HasNoWhiteSpace"
`, "twice", "duplicate rule name")
}

func TestRuleContradictoryIncludeExclude(t *testing.T) {
	mustFail(t, `
[[rule]]
name    = "self-cancelling"
check   = "HasOnlyASCII"
include = ["\\.csv$"]
exclude = ["\\.csv$"]
`, "self-cancelling", "include AND exclude")

	// The gate's honest scope ends there: an exclude that HAPPENS to match
	// everything is legal - recognizing ".*" while missing its infinitely many
	// spellings would be a dishonest promise, so the load accepts it.
	if _, err := loadAndCompile(t, anchors()+`
[[rule]]
name    = "excludes-everything"
check   = "HasOnlyASCII"
exclude = [".*"]
`); err != nil {
		t.Fatalf("an exclude-all pattern is the operator's business: %v", err)
	}
}

// TestRuleDisabledLeavesPlan pins the new surface's off switch: enabled = false
// validates like a live rule but is dispatched nowhere, and no default rule is
// synthesized in its place - the operator said off.
func TestRuleDisabledLeavesPlan(t *testing.T) {
	plan, err := loadAndCompile(t, anchors("HasReadme")+`
[[rule]]
name    = "no-readme-check"
check   = "HasReadme"
enabled = false
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	for _, entry := range plan.scope(ScopeRepository) {
		if entry.Def.Name == "HasReadme" {
			t.Fatal("a disabled rule's check must not be dispatched")
		}
	}
}

// TestRuleAnchorsRequired pins the restored pre-rules contract: the keyword,
// name and readme checks are load-bearing enough that a config silent about
// them refuses the load instead of running defaults.
func TestRuleAnchorsRequired(t *testing.T) {
	mustFail(t, "",
		`check "IsFreeOfKeywords" is not configured`,
		`check "IsValidName" is not configured`,
		`check "HasReadme" is not configured`)
}

// TestRuleDuplicateScope pins that a scope named twice is a load error: the
// rule would enter that scope's plan twice and double its findings.
func TestRuleDuplicateScope(t *testing.T) {
	mustFail(t, `
[[rule]]
name  = "twice-scoped"
check = "IsFreeOfKeywords"
scope = ["file", "file"]
  [rule.params]
  keywords = ["password"]
  info     = "found"
`, "twice-scoped", "declared twice")
}

func TestReadmeTOCTakesNoParams(t *testing.T) {
	mustFail(t, anchors()+`
[[rule]]
name  = "toc-one"
check = "ReadMeContainsTOC"
  [rule.params]
  readme_names = ["a.md"]

[[rule]]
name  = "toc-two"
check = "ReadMeContainsTOC"
  [rule.params]
  readme_names = ["b.md"]
`, "toc-one", "toc-two", "takes no parameters")
}

// TestRuleAmbiguousReadmeBlamesOnlyDeclaredRules pins the other order of the refused pair:
// two declared readme rules elect neither, so the synthesized TOC rule keeps its defaults
// and only the two rules written by the operator are blamed, each for its bad key.
func TestRuleAmbiguousReadmeBlamesOnlyDeclaredRules(t *testing.T) {
	for _, tc := range []struct {
		name   string
		second string
	}{
		{"both enabled", ""},
		{"second disabled", "enabled = false\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadAndCompile(t, anchors("HasReadme")+`
[[rule]]
name  = "readme-one"
check = "HasReadme"
  [rule.params]
  readme_nmaes = ["manual.rst"]

[[rule]]
name  = "readme-two"
check = "HasReadme"
`+tc.second+`
  [rule.params]
  raedme_names = ["handbook.rst"]
`)
			if err == nil {
				t.Fatal("expected a load error")
			}
			for _, want := range []string{
				`check "HasReadme" allows exactly one rule`,
				`rule "readme-one": params: unknown key "readme_nmaes"`,
				`rule "readme-two": params: unknown key "raedme_names"`,
			} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error must name %q: %v", want, err)
				}
			}
			if phantom := config.DefaultRulePrefix + "ReadMeContainsTOC"; strings.Contains(err.Error(), phantom) {
				t.Errorf("no fault may be reported against %q, which no config declares: %v", phantom, err)
			}
		})
	}
}

// TestRuleDisabledReadmeLeavesTOCDefaults pins that a DISABLED HasReadme rule contributes
// nothing: the synthesized ReadMeContainsTOC keeps the check's default names, so it still
// recognizes README.md.
func TestRuleDisabledReadmeLeavesTOCDefaults(t *testing.T) {
	dir := t.TempDir()
	readme := filepath.Join(dir, "README.md")
	testkit.WriteFile(t, readme, []byte("lists nothing\n"))
	plan, err := loadAndCompile(t, anchors("HasReadme")+`
[[rule]]
name    = "readme-off"
check   = "HasReadme"
enabled = false
  [rule.params]
  readme_names = ["manual.rst"]
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	files := []model.File{
		{Path: readme, Name: "README.md", RelPath: "README.md"},
		{Path: filepath.Join(dir, "data.csv"), Name: "data.csv", RelPath: "data.csv"},
	}
	toc := 0
	for _, m := range runRepositoryChecks(context.Background(), &Session{}, plan.scope(ScopeRepository), files) {
		if m.Check == "ReadMeContainsTOC" && strings.Contains(m.Content, "data.csv") {
			toc++
		}
	}
	if toc != 1 {
		t.Fatalf("the default names must recognize README.md and report the missing file, got %d TOC findings", toc)
	}
}

// TestRuleNameMayShadowCheckName pins the synthesized rules' namespace: a
// [[rule]] reusing a check's name for ANOTHER check must not collide with the
// default rule synthesized for that check.
func TestRuleNameMayShadowCheckName(t *testing.T) {
	plan, err := loadAndCompile(t, anchors()+`
[[rule]]
name  = "HasNoWhiteSpace"
check = "HasOnlyASCII"
`)
	if err != nil {
		t.Fatalf("a rule named after another check must not collide with its default rule: %v", err)
	}
	planRule(t, plan, "HasOnlyASCII", ScopeFile)
	// The shadowed check's default rule is still synthesized and dispatched.
	planRule(t, plan, "HasNoWhiteSpace", ScopeArchiveFileList)
}

// TestRuleRepositorySubjectDefaultsToPath pins that the repository scope selects by the
// collection-relative PATH unless the rule declares a subject, as the legacy lists did.
func TestRuleRepositorySubjectDefaultsToPath(t *testing.T) {
	plan, err := loadAndCompile(t, anchors("HasReadme")+`
[[rule]]
name    = "data-tree"
check   = "HasReadme"
include = ["^data"]
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	rule := planRule(t, plan, "HasReadme", ScopeRepository)
	var subjects gateSubjects
	subjects.set(model.File{Name: "notes.txt", RelPath: "data/notes.txt"})
	if !rule.match(&subjects) {
		t.Error("an undeclared subject must match the collection-relative path at repository scope")
	}
	subjects.set(model.File{Name: "data.csv", RelPath: "docs/data.csv"})
	if rule.match(&subjects) {
		t.Error("the path default must not fall back to matching the file name")
	}

	declared, err := loadAndCompile(t, anchors("HasReadme")+`
[[rule]]
name    = "named-readme"
check   = "HasReadme"
subject = "name"
include = ["^data"]
`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	named := planRule(t, declared, "HasReadme", ScopeRepository)
	subjects.set(model.File{Name: "data.csv", RelPath: "docs/data.csv"})
	byName := named.match(&subjects)
	subjects.set(model.File{Name: "notes.txt", RelPath: "data/notes.txt"})
	if !byName || named.match(&subjects) {
		t.Error("a declared \"name\" subject must stay respected at repository scope")
	}
}

// TestCompileSynthesizesDefaultRules is the guard against silently deleting
// a check no rule names: the shipped configs leave ReadMeContainsTOC (and,
// in testdata, three name checks) undeclared.
func TestCompileSynthesizesDefaultRules(t *testing.T) {
	dir := t.TempDir()
	readme := filepath.Join(dir, "myreadme.md")
	testkit.WriteFile(t, readme, []byte("only lists itself\n"))
	cfg := planConfig([]config.RuleSpec{
		// No rule for ReadMeContainsTOC, none for HasOnlyASCII.
		{Name: "HasReadme", Check: "HasReadme", Enabled: true, Params: []map[string]interface{}{
			{"readme_names": []string{"myreadme.md"}},
		}},
	})
	plan := compilePlan(t, cfg)

	// The parameterless check is synthesized into both of its scopes and runs.
	naive := model.File{Name: "naïve.csv", RelPath: "naïve.csv"}
	var subjects gateSubjects
	subjects.set(naive)
	for _, scope := range []Scope{ScopeFile, ScopeArchiveFileList} {
		rule := planRule(t, plan, "HasOnlyASCII", scope)
		if !rule.match(&subjects) {
			t.Errorf("a synthesized rule must carry an empty selector that admits everything (%s)", scope)
		}
	}

	// The synthesized TOC rule is bound to the CONFIGURED readme name, not to
	// some default: it must recognise myreadme.md as the readme and report the
	// file missing from it.
	repo := model.Repository{Files: []model.File{
		{Path: readme, Name: "myreadme.md", RelPath: "myreadme.md"},
		{Path: filepath.Join(dir, "data.csv"), Name: "data.csv", RelPath: "data.csv"},
	}}
	msgs := runRepositoryChecks(context.Background(), &Session{}, plan.scope(ScopeRepository), repo.Files)
	toc := 0
	for _, m := range msgs {
		if m.Check == "ReadMeContainsTOC" {
			toc++
			if !strings.Contains(m.Content, "data.csv") {
				t.Errorf("the TOC rule must report the file missing from the readme: %q", m.Content)
			}
		}
		if m.Check == "HasReadme" {
			t.Errorf("myreadme.md is the configured readme, so HasReadme must stay silent: %q", m.Content)
		}
	}
	if toc != 1 {
		t.Fatalf("expected exactly one ReadMeContainsTOC message, got %d: %v", toc, msgs)
	}
}
