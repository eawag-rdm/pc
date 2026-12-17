package checks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/sources"
	"github.com/eawag-rdm/pc/testkit"
)

// compileMetadataRules compiles the [[rule]] tables of doc against the MetadataField check alone.
func compileMetadataRules(t *testing.T, doc string) (*Plan, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pc.toml")
	testkit.WriteFile(t, path, []byte(doc))
	cfg, err := config.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	return Compile(cfg, Registry{*registered(NewRegistry(), MetadataField)})
}

// metadataFindings runs plan's metadata rules over a package_show result and
// returns each finding as "rule: sentence".
func metadataFindings(t *testing.T, plan *Plan, packageShow []byte) []string {
	t.Helper()
	var doc struct{ Result *sources.Package }
	if err := json.Unmarshal(packageShow, &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range plan.checkMetadata(metadata.FromCKAN(doc.Result)) {
		if m.Check != MetadataField || len(m.Rules) != 1 {
			t.Errorf("finding %q has check %q and rules %q", m.Content, m.Check, m.Rules)
		}
		got = append(got, m.Rules[0]+": "+m.Content)
	}
	return got
}

func TestMetadataExampleRules(t *testing.T) {
	cfg, err := config.LoadConfig("../pc.toml.example")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := Compile(cfg, NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"test_ckan_metadata.json": {
			`first-author-email: package "integrated-monitoring-of-icing-up-of-selected-swiss-lakes-finalreport", field "author": invalid format of the first value: Manu, Tom`,
			`usage-contact-set: package "integrated-monitoring-of-icing-up-of-selected-swiss-lakes-finalreport", field "usage_contact": required, but not set`,
		},
		"package_show_incomplete.json": {
			`title-format: package "public-perception-of-microplastics", field "title": invalid format: Public perception of microplastics pollution in Switzerland: Psychological distance, concern, and willingness to engage in mitigation activities`,
			`status-complete: package "public-perception-of-microplastics", field "status": must be "complete", got: incomplete`,
			`reviewed-by-set: package "public-perception-of-microplastics", field "reviewed_by": required, but not set`,
		},
	}
	for _, res := range []string{"Psychological distance of microplastics_N707.sav", "Sample plus those with missing income_N828.sav",
		"SEM_income controlled.amw", "SEM_not controlled for income (control analysis).amw", "Hierarchical regression analysis.R", "CFA_PD.R"} {
		cases["package_show_incomplete.json"] = append(cases["package_show_incomplete.json"],
			`resources-public: resource "`+res+`", field "restricted_level": must be "public", got: same_organization`)
	}
	for file, want := range cases {
		raw, err := os.ReadFile(filepath.Join("../testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		if got := metadataFindings(t, plan, raw); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", file, got, want)
		}
	}
}

func TestMetadataFieldValues(t *testing.T) {
	plan, err := compileMetadataRules(t, `
[[rule]]
name = "count"
check = "MetadataField"
params = {level = "package", field = "count", equals = "3"}
[[rule]]
name = "open"
check = "MetadataField"
params = {level = "package", field = "open", equals = "true"}
[[rule]]
name = "tags"
check = "MetadataField"
params = {level = "package", field = "tags", one_of = ["a", "b"]}
[[rule]]
name = "blank"
check = "MetadataField"
params = {level = "package", field = "blank", required = true}
[[rule]]
name = "kind"
check = "MetadataField"
params = {level = "resource", field = "kind", equals = "data"}
`)
	if err != nil {
		t.Fatal(err)
	}
	got := metadataFindings(t, plan, []byte(`{"result": {"name": "p", "count": 3, "open": true, "tags": [" a", "", "b", 7],
		"blank": "  ", "kind": "other", "resources": [{"name": "r1", "kind": "data"}, {"name": "r2", "kind": "notes"}]}}`))
	want := []string{
		`blank: package "p", field "blank": required, but not set`,
		`kind: resource "r2", field "kind": must be "data", got: notes`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestMetadataRuleSettings(t *testing.T) {
	plan, err := compileMetadataRules(t, `
[[rule]]
name = "off"
check = "MetadataField"
enabled = false
params = {level = "package", field = "kind", equals = "off"}
[[rule]]
name = "equals-case"
check = "MetadataField"
ignoreCase = true
params = {level = "package", field = "kind", equals = "DATA"}
[[rule]]
name = "one-of-case"
check = "MetadataField"
ignoreCase = true
params = {level = "package", field = "kind", one_of = ["NOTES", "DATA"]}
[[rule]]
name = "matches-case"
check = "MetadataField"
ignoreCase = true
params = {level = "package", field = "kind", matches = "^DATA$"}
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := metadataFindings(t, plan, []byte(`{"result": {"name": "p", "kind": "Data"}}`)); got != nil {
		t.Errorf("a disabled rule ran, or ignoreCase did not reach its condition: %q", got)
	}
}

func TestMetadataNoRuleNoCheck(t *testing.T) {
	plan, err := compileMetadataRules(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := metadataFindings(t, plan, []byte(`{"result": {"name": "p", "resources": [{"name": "r"}]}}`)); got != nil {
		t.Errorf("without a MetadataField rule pc checked metadata: %q", got)
	}
}

func TestMetadataBadRuleStopsStart(t *testing.T) {
	cases := map[string]struct{ params, extra, want string }{
		"unknown level":          {`level = "dataset", field = "title", required = true`, "", `"level" must be "package" or "resource", got "dataset"`},
		"no condition":           {`level = "package", field = "title"`, "", `takes exactly one condition of required, equals, one_of, matches, first_matches, date_passed, got 0`},
		"two conditions":         {`level = "package", field = "title", required = true, equals = "x"`, "", `exactly one condition`},
		"bad regex":              {`level = "package", field = "title", matches = "("`, "", "rule \"r\": \"matches\" pattern \"(\": error parsing regexp: missing closing ): `(`"},
		"empty regex":            {`level = "package", field = "title", first_matches = ""`, "", `rule "r": "first_matches" pattern "": empty pattern`},
		"empty one_of":           {`level = "package", field = "title", one_of = []`, "", `"one_of" is empty`},
		"ignoreCase on required": {`level = "package", field = "title", required = true`, `ignoreCase = true`, `ignoreCase does nothing for "required"; remove it`},
		"empty field":            {`level = "package", field = "", required = true`, "", `"field" is empty`},
		"wrong type":             {`level = "package", field = "title", one_of = "x"`, "", `"one_of" must be a list of strings`},
		"required false":         {`level = "package", field = "title", required = false`, "", `"required" must be true`},
		"no field":               {`level = "package", required = true`, "", `"field" is required`},
		"unknown key":            {`level = "package", field = "title", requird = true`, "", `unknown key "requird"`},
		"include":                {`level = "package", field = "title", required = true`, `include = ["x"]`, `remove include, exclude and subject`},
		"scope":                  {`level = "package", field = "title", required = true`, `scope = ["file"]`, `does not support scope "file"`},
		"two param sets":         {`level = "package", field = "title", required = true}, {level = "package", field = "name", required = true`, "", `takes one parameter set`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := compileMetadataRules(t, "[[rule]]\nname = \"r\"\ncheck = \"MetadataField\"\n"+tc.extra+"\nparams = [{"+tc.params+"}]\n")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want one that says %s", err, tc.want)
			}
		})
	}
}
