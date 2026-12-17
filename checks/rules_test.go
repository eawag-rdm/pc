package checks

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// baseTOML is the [general] section every [[rule]] fixture below shares.
const baseTOML = "[general]\nmaxFileSize = 1048576\n\n"

// loadAndCompile drives doc through the real loader, then Compile against fakeRegistry,
// so a new non-data field on RuleSpec cannot silently retire the duplicate refusal.
func loadAndCompile(t *testing.T, doc string) (*Plan, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pc.toml")
	testkit.WriteFile(t, path, []byte(baseTOML+doc))
	cfg, err := config.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	return Compile(cfg, fakeRegistry())
}

// loadRefusal is the error doc's load returns.
func loadRefusal(t *testing.T, doc string) error {
	t.Helper()
	_, err := loadAndCompile(t, doc)
	return err
}

func TestRuleSpecsRefuseSharedParams(t *testing.T) {
	mustFail(t, loadRefusal(t, `
[[rule]]
name    = "csv-credentials"
check   = "words"
include = ["\\.csv$"]
  [[rule.params]]
  word = "password"

[[rule]]
name    = "txt-credentials"
check   = "words"
include = ["\\.txt$"]
  [[rule.params]]
  word = "password"
`), `rules "csv-credentials" and "txt-credentials" bind the same parameters at the same scope`)
}

func TestRuleSpecsNormalizesBeforeCompare(t *testing.T) {
	// The names check serves the file and archive-file-list scopes, so an omitted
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
			mustFail(t, loadRefusal(t, `
[[rule]]
name    = "a"
check   = "names"

[[rule]]
name    = "b"
check   = "names"
`+tc.key+"\n"), `rule "b": resolves to the same rule as "a"`)
		})
	}
}

func TestRuleSpecsIgnoresPriority(t *testing.T) {
	mustFail(t, refusal(
		config.RuleSpec{Name: "a", Check: "names", Enabled: true},
		config.RuleSpec{Name: "b", Check: "names", Enabled: true, Priority: "must"},
	), `rule "b": resolves to the same rule as "a" (a different priority does not make a rule distinct)`)
}

func TestRuleSpecsRefusesTwinsAtThePathDefault(t *testing.T) {
	mustFail(t, refusal(
		config.RuleSpec{Name: "members", Check: "words", Enabled: true, Scope: []string{"archive-member"}, Include: []string{"data/"}},
		config.RuleSpec{Name: "paths", Check: "words", Enabled: true, Scope: []string{"archive-member"}, Subject: "path", Include: []string{"data/"}},
	), `rule "paths": resolves to the same rule as "members"`)
}

func TestRuleSpecsRefusesDisabledTwins(t *testing.T) {
	mustFail(t, refusal(
		config.RuleSpec{Name: "off-a", Check: "names", Include: []string{`\.csv$`}},
		config.RuleSpec{Name: "off-b", Check: "names", Include: []string{`\.csv$`}},
	), `rule "off-b": resolves to the same rule as "off-a"`)
}

func TestRuleSpecsReportsEveryCopyAgainstTheFirst(t *testing.T) {
	err := loadRefusal(t, `
[[rule]]
name    = "csv-a"
check   = "names"
include = ["\\.csv$"]

[[rule]]
name    = "csv-b"
check   = "names"
include = ["\\.csv$"]

[[rule]]
name    = "csv-c"
check   = "names"
include = ["\\.csv$"]
`)
	mustFail(t, err, `rule "csv-b": resolves to the same rule as "csv-a"`, `rule "csv-c": resolves to the same rule as "csv-a"`)
	if got := strings.Count(err.Error(), "resolves to the same rule as"); got != 2 {
		t.Errorf("three copies must be reported twice, got %d: %v", got, err)
	}
}

func TestRuleSpecsRefusesSiblingsDrivingOneScan(t *testing.T) {
	password := []map[string]any{{"word": "password"}}
	cases := []struct {
		name  string
		rules []config.RuleSpec
		want  string
	}{
		{
			"one rule excludes what the other includes",
			[]config.RuleSpec{
				{Name: "skip-csv", Check: "words", Enabled: true, Exclude: []string{`\.csv$`}, Params: password},
				{Name: "only-csv", Check: "words", Enabled: true, Include: []string{`\.csv$`}, Params: password},
			},
			`rules "skip-csv" and "only-csv" bind the same parameters at the same scope`,
		},
		{
			// The repeated [[rule.params]] form declares several sets; sharing ONE of them is the scan both rules drive.
			"one shared group among several",
			[]config.RuleSpec{
				{Name: "credentials", Check: "words", Enabled: true, Include: []string{`\.csv$`}, Params: []map[string]any{{"word": "password"}, {"word": "Q:"}}},
				{Name: "internals", Check: "words", Enabled: true, Include: []string{`\.txt$`}, Params: []map[string]any{{"word": "Q:"}, {"word": "token"}}},
			},
			`rules "credentials" and "internals" bind the same parameters at the same scope`,
		},
		{
			// A check serving both scope classes reads the subjects once per class.
			"they meet where an undeclared subject means the name",
			[]config.RuleSpec{
				{Name: "by-path", Check: "words", Enabled: true, Include: []string{"data/"}},
				{Name: "by-name", Check: "words", Enabled: true, Subject: "name", Include: []string{"data/"}},
			},
			`rules "by-path" and "by-name" both drive its only scan`,
		},
		{
			// The mirror image: they meet at the member path both read.
			"they meet where an undeclared subject means the path",
			[]config.RuleSpec{
				{Name: "default-subject", Check: "words", Enabled: true, Include: []string{"data/"}},
				{Name: "path-subject", Check: "words", Enabled: true, Subject: "path", Include: []string{"data/"}},
			},
			`rules "default-subject" and "path-subject" both drive its only scan`,
		},
		{
			"a check taking no parameters, meeting at the defaulted subject",
			[]config.RuleSpec{
				{Name: "skip-csv", Check: "names", Enabled: true, Exclude: []string{`\.csv$`}},
				{Name: "only-csv", Check: "names", Enabled: true, Subject: "name", Include: []string{`\.csv$`}},
			},
			`rules "skip-csv" and "only-csv" both drive its only scan (no parameters declared)`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mustFail(t, refusal(tc.rules...), tc.want)
		})
	}
}

func TestRuleSpecsKeepsSiblingsOnDifferentScans(t *testing.T) {
	cases := []struct {
		name  string
		rules []config.RuleSpec
	}{
		{
			"the same files scanned for different words",
			[]config.RuleSpec{
				{Name: "credentials", Check: "words", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`}, Params: []map[string]any{{"word": "password"}}},
				{Name: "internals", Check: "words", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`}, Params: []map[string]any{{"word": "Q:"}}},
			},
		},
		{
			"one rule excludes the pattern the other includes, with different parameters",
			[]config.RuleSpec{
				{Name: "skip-csv", Check: "words", Enabled: true, Exclude: []string{`\.csv$`}, Params: []map[string]any{{"word": "secret"}}},
				{Name: "only-csv", Check: "words", Enabled: true, Include: []string{`\.csv$`}, Params: []map[string]any{{"word": "Q:"}}},
			},
		},
		{
			// Groups are compared as written: a field spelled differently is two parameter sets.
			"the same word under a different info",
			[]config.RuleSpec{
				{Name: "credentials", Check: "words", Enabled: true, Include: []string{`\.csv$`}, Params: []map[string]any{{"word": "password", "info": "credential"}}},
				{Name: "internals", Check: "words", Enabled: true, Include: []string{`\.txt$`}, Params: []map[string]any{{"word": "password", "info": "internal"}}},
			},
		},
		{
			// No group at all is no set the other can share; only a parameterless check makes them one scan.
			"a rule declaring no group beside one that declares one",
			[]config.RuleSpec{
				{Name: "credentials", Check: "words", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`}, Params: []map[string]any{{"word": "password"}}},
				{Name: "no-parameters", Check: "words", Enabled: true, Scope: []string{"file"}, Include: []string{`\.csv$`}},
			},
		},
		{
			// ignoreCase is part of what a pair binds: the two file sets cannot come from one rule.
			"the same word folded differently",
			[]config.RuleSpec{
				{Name: "folded", Check: "words", Enabled: true, IgnoreCase: true, Include: []string{`\.csv$`}, Params: []map[string]any{{"word": "password"}}},
				{Name: "exact", Check: "words", Enabled: true, Include: []string{`\.CSV$`}, Params: []map[string]any{{"word": "password"}}},
			},
		},
		{
			"a check taking no parameters folded differently",
			[]config.RuleSpec{
				{Name: "folded", Check: "names", Enabled: true, IgnoreCase: true, Include: []string{`\.csv$`}},
				{Name: "exact", Check: "names", Enabled: true, Include: []string{`\.CSV$`}},
			},
		},
		{
			"one shared empty parameter set across scopes, which never meet",
			[]config.RuleSpec{
				{Name: "files", Check: "words", Enabled: true, Scope: []string{"file"}, Exclude: []string{"^data/"}},
				{Name: "members", Check: "words", Enabled: true, Scope: []string{"archive-member"}, Include: []string{"^data/"}},
			},
		},
		{
			"a path pattern and a name pattern, which gate different files",
			[]config.RuleSpec{
				{Name: "skip-raw-paths", Check: "names", Enabled: true, Subject: "path", Exclude: []string{"^raw/"}},
				{Name: "only-raw-names", Check: "names", Enabled: true, Subject: "name", Include: []string{"^raw/"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := compileFakeRules(tc.rules...)
			if err != nil {
				t.Fatalf("rules on different scans must load: %v", err)
			}
			if got := plan.RuleInfo(); len(got) != 2 {
				t.Fatalf("both rules must be kept, got %v", got)
			}
		})
	}
}

func TestRuleSpecsRefusesARepeatedParamsGroup(t *testing.T) {
	mustFail(t, refusal(config.RuleSpec{Name: "twice", Check: "words", Enabled: true, Params: []map[string]any{{"word": "password"}, {"word": "password"}}}),
		`rule "twice" declares [[rule.params]] group 1 again as group 2`)

	if err := refusal(config.RuleSpec{Name: "both", Check: "words", Enabled: true, Params: []map[string]any{{"word": "password"}, {"word": "Q:"}}}); err != nil {
		t.Fatalf("two different groups are what the repeated form is for: %v", err)
	}
}

func TestRuleSpecsRefusesAParkedDuplicate(t *testing.T) {
	password := []map[string]any{{"word": "password"}}
	mustFail(t, refusal(
		config.RuleSpec{Name: "parked-skip", Check: "words", Exclude: []string{`\.csv$`}, Params: password},
		config.RuleSpec{Name: "live-only", Check: "words", Enabled: true, Include: []string{`\.csv$`}, Params: password},
	), `rules "parked-skip" and "live-only" bind the same parameters at the same scope`)
}

func TestRuleSpecsReportsEveryDuplicatePairAtOnce(t *testing.T) {
	credentials := []map[string]any{{"word": "password"}}
	internals := []map[string]any{{"word": "Q:"}}
	err := refusal(
		config.RuleSpec{Name: "csv-credentials", Check: "words", Enabled: true, Include: []string{`\.csv$`}, Params: credentials},
		config.RuleSpec{Name: "txt-credentials", Check: "words", Enabled: true, Include: []string{`\.txt$`}, Params: credentials},
		config.RuleSpec{Name: "csv-internals", Check: "words", Enabled: true, Include: []string{`\.csv$`}, Params: internals},
		config.RuleSpec{Name: "txt-internals", Check: "words", Enabled: true, Include: []string{`\.txt$`}, Params: internals},
	)
	mustFail(t, err,
		`check "words": rules "csv-credentials" and "txt-credentials" bind the same parameters at the same scope`,
		`check "words": rules "csv-internals" and "txt-internals" bind the same parameters at the same scope`)
	if got := strings.Count(err.Error(), "bind the same parameters"); got != 2 {
		t.Errorf("only the two pairs sharing a parameter set may be reported, got %d: %v", got, err)
	}
}

func TestRuleDuplicateName(t *testing.T) {
	mustFail(t, loadRefusal(t, `
[[rule]]
name  = "twice"
check = "names"

[[rule]]
name  = "twice"
check = "words"
`), "twice", "duplicate rule name")
}

func TestRuleContradictoryIncludeExclude(t *testing.T) {
	mustFail(t, loadRefusal(t, `
[[rule]]
name    = "self-cancelling"
check   = "names"
include = ["\\.csv$"]
exclude = ["\\.csv$"]
`), "self-cancelling", "include AND exclude")

	// The gate's honest scope ends there: an exclude that HAPPENS to match
	// everything is legal - recognizing ".*" while missing its infinitely many
	// spellings would be a dishonest promise, so the load accepts it.
	if err := loadRefusal(t, `
[[rule]]
name    = "excludes-everything"
check   = "names"
exclude = [".*"]
`); err != nil {
		t.Fatalf("an exclude-all pattern is the operator's business: %v", err)
	}
}

func TestDefaultRuleRunsAtEachScopeOfItsCheck(t *testing.T) {
	archive := model.NewFile(testkit.WriteZip(t, filepath.Join(t.TempDir(), "bundle.zip"), testkit.Member{"m.txt", "x"}), "", -1, "")
	var got []string
	for _, m := range runFakeRules(t, []model.File{archive}) {
		if m.Check == "names" {
			got = append(got, m.Source.(model.File).ArchiveName+">"+m.Source.(model.File).Name)
		}
	}
	if want := []string{">bundle.zip", "bundle.zip>m.txt"}; !slices.Equal(got, want) {
		t.Errorf("names findings on %q, want %q", got, want)
	}
}

func TestDisabledRuleRunsNowhere(t *testing.T) {
	if messages := runFakeRules(t, []model.File{{Name: "a.txt"}}, config.RuleSpec{Name: "off", Check: "repo"}); countFindings(messages, "repo") != 0 {
		t.Errorf("a disabled rule, and no default in its place, must not run: %v", messages)
	}
}

func TestRuleRequiredAndOff(t *testing.T) {
	required, off := fakeCheck("required", ScopesOf(ScopeFile), findingOnEach), fakeCheck("off", ScopesOf(ScopeFile), findingOnEach)
	required.required, off.off = true, true
	_, err := Compile(&config.Config{General: &config.GeneralConfig{}}, Registry{required, off})
	mustFail(t, err, `check "required" is not configured: declare a [[rule]] for it`)

	plan := compileFakes(t, config.Config{Rules: []config.RuleSpec{{Name: "r", Check: "required", Enabled: true}}}, required, off)
	messages := Run(t.Context(), &model.Logger{}, plan, []model.File{{Name: "a.txt"}}, nil, nil, nil).Messages
	if countFindings(messages, "required") != 1 || countFindings(messages, "off") != 0 {
		t.Errorf("want the declared rule to run and the default-off check silent, got %v", messages)
	}
}

func TestRuleDuplicateScope(t *testing.T) {
	// A scope named twice would enter the plan twice and double the findings.
	mustFail(t, loadRefusal(t, `
[[rule]]
name  = "twice-scoped"
check = "words"
scope = ["file", "file"]
  [rule.params]
  word = "password"
`), "twice-scoped", "declared twice")
}

func TestRuleNameMayShadowCheckName(t *testing.T) {
	// A [[rule]] reusing a check's name for another check must not collide with that check's default rule.
	messages := runFakeRules(t, []model.File{{Name: "a.txt"}}, config.RuleSpec{Name: "repo", Check: "names", Enabled: true})
	if countFindings(messages, "names") != 1 || countFindings(messages, "repo") != 1 {
		t.Fatalf("the shadowed check's default rule must still run: %v", messages)
	}
}

func TestRuleRepositorySubjectDefaultsToPath(t *testing.T) {
	files := []model.File{{Name: "notes.txt", RelPath: "data/notes.txt"}, {Name: "data.csv", RelPath: "docs/data.csv"}}
	for _, tt := range []struct {
		name, subject, want string
	}{
		{"an undeclared subject matches the path", "", "notes.txt"},
		{"a declared name subject matches the name", "name", "data.csv"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			messages := runFakeRules(t, files, config.RuleSpec{Name: "data", Check: "repo", Enabled: true, Subject: tt.subject, Include: []string{"^data"}})
			i := slices.IndexFunc(messages, func(m model.Message) bool { return m.Check == "repo" })
			if i < 0 || messages[i].Content != tt.want {
				t.Errorf("the repository rule saw %v, want only %s", messages, tt.want)
			}
		})
	}
}
