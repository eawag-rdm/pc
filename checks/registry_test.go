package checks

import (
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
)

func TestCheckScopes(t *testing.T) {
	want := map[string]struct {
		scopes                   []Scope
		required, off, noDefault bool
	}{
		"HasOnlyASCII":            {scopes: []Scope{ScopeFile, ScopeArchiveFileList}},
		"HasNoWhiteSpace":         {scopes: []Scope{ScopeArchiveFileList}},
		"IsValidName":             {scopes: []Scope{ScopeFile, ScopeArchiveFileList}, required: true},
		"HasFileNameSpecialChars": {scopes: []Scope{ScopeFile, ScopeArchiveFileList}},
		"IsFileNameTooLong":       {scopes: []Scope{ScopeFile, ScopeArchiveFileList}},
		"IsFreeOfKeywords":        {scopes: []Scope{ScopeFile, ScopeArchiveMember}, required: true},
		"HasReadme":               {scopes: []Scope{ScopeRepository}, required: true},
		"ReadMeContainsTOC":       {scopes: []Scope{ScopeRepository}},
		"IsFreeOfSecrets":         {scopes: []Scope{ScopeRepository}, off: true},
		"IsNotPublisherPDF":       {scopes: []Scope{ScopeFile, ScopeArchiveFileList}, off: true},
		"MetadataField":           {noDefault: true},
	}
	registry := NewRegistry()
	if len(registry) != len(want) {
		t.Fatalf("registry holds %d checks, want %d", len(registry), len(want))
	}
	for name, w := range want {
		def, known := registry.lookup(name)
		if !known {
			t.Fatalf("check %q is not registered", name)
		}
		if def.Scopes != ScopesOf(w.scopes...) || def.required != w.required || def.off != w.off || def.noDefault != w.noDefault {
			t.Errorf("%s: scopes %b, required %v, off %v, noDefault %v; want %b, %v, %v, %v", name, def.Scopes, def.required, def.off, def.noDefault,
				ScopesOf(w.scopes...), w.required, w.off, w.noDefault)
		}
	}
}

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

// planEntry returns the entry of one check in one scope of plan.
func planEntry(t *testing.T, plan *Plan, name string, scope Scope) PlanEntry {
	t.Helper()
	for _, entry := range plan.scopes[scope] {
		if entry.Def.Name == name {
			return entry
		}
	}
	t.Fatalf("%s has no entry in scope %s", name, scope)
	return PlanEntry{}
}
