package checks

import (
	"context"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// bindTestRule compiles cfg through the real boot gate, Compile, and returns the plan entry
// of the named check in one scope. Fixtures are validated as a whole, and only enabled rules
// are planned, so a check test runs the rules the scan would actually dispatch.
func bindTestRule(t testing.TB, name string, cfg config.Config, scope Scope) (CheckType, []*BoundRule, *Batch) {
	t.Helper()
	return bindTestRuleIn(t, NewRegistry(), name, cfg, scope)
}

// bindTestRuleIn is bindTestRule against registry, for a fixture that swaps
// one check's Bind (the secrets check's scanner).
func bindTestRuleIn(t testing.TB, registry Registry, name string, cfg config.Config, scope Scope) (CheckType, []*BoundRule, *Batch) {
	t.Helper()
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	if cfg.General == nil {
		cfg.General = &config.GeneralConfig{}
	}
	plan, err := Compile(&cfg, registry)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	for _, entry := range plan.scope(scope) {
		if entry.Def.Name == name {
			return *entry.Def, entry.Rules, entry.Batch
		}
	}

	// The scope is empty: name WHICH of the three reasons, so a fixture that
	// forgot Enabled: true does not read like a missing declaration.
	specs, _ := ruleSpecs(&cfg, registry) // its error, if any, already failed the compile
	assembled, live := 0, 0
	for _, spec := range specs {
		if spec.Check != name {
			continue
		}
		assembled++
		if spec.Enabled {
			live++
		}
	}
	switch {
	case assembled == 0:
		t.Fatalf("check %q is not registered", name)
	case live == 0:
		t.Fatalf("every rule of check %q is disabled, so none is planned", name)
	default:
		def, _ := registry.lookup(name)
		t.Fatalf("no rule of check %q resolves to scope %s; the check serves %v", name, scope, defaultScopes(def))
	}
	return CheckType{}, nil, nil
}

// mergedBatch is the batch a plan entry carries, for rules bound BY HAND: the
// scan bounds plus the merge node, which every acquisition of a merged scope
// walks. A fixture that goes through bindTestRule gets both from the plan.
func mergedBatch(t testing.TB, general *config.GeneralConfig, rules ...*BoundRule) *Batch {
	t.Helper()
	batch := newBatch(general)
	node, err := mergeUnits(rules)
	if err != nil {
		t.Fatalf("merge units: %v", err)
	}
	batch.merged = node
	return batch
}

// runRule runs one check over one file through its bound rules, batched as the
// dispatch batches them.
func runRule(t testing.TB, name string, cfg config.Config, scope Scope, file model.File) []model.Message {
	t.Helper()
	def, rules, batch := bindTestRule(t, name, cfg, scope)
	return def.RunFile(context.Background(), file, scope, batch, rules)
}

// runRepoRule is runRule for the repository-scoped checks, whose rules narrow
// the file set before the check sees it.
func runRepoRule(t testing.TB, name string, cfg config.Config, repository model.Repository) []model.Message {
	t.Helper()
	return runRepoRuleIn(t, context.Background(), NewRegistry(), name, cfg, repository, nil)
}

// runRepoRuleIn is runRepoRule against registry and under ctx, in a run of
// its own - Begin before, End after - as the engine runs it: the secrets
// check runs only in one.
func runRepoRuleIn(t testing.TB, ctx context.Context, registry Registry, name string, cfg config.Config, repository model.Repository, logger *model.Logger) []model.Message {
	t.Helper()
	bindTestRuleIn(t, registry, name, cfg, ScopeRepository) // fails a fixture that plans no such rule, naming why
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	if cfg.General == nil {
		cfg.General = &config.GeneralConfig{}
	}
	plan, err := Compile(&cfg, registry)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	sess := plan.Begin(logger)
	defer sess.End()
	for _, entry := range sess.scope(ScopeRepository) {
		if entry.Def.Name == name {
			return entry.Def.RunRepository(ctx, repository, entry.Batch, entry.Rules)
		}
	}
	t.Fatalf("no %s entry in the run", name)
	return nil
}

// TestRegistryScopesCoverDispatch pins that every check names a scope, sets the runner that
// scope needs, and the keyword check owns both the file and the archive-member scope.
func TestRegistryScopesCoverDispatch(t *testing.T) {
	want := map[string][]Scope{
		"HasOnlyASCII":            {ScopeFile, ScopeArchiveFileList},
		"HasNoWhiteSpace":         {ScopeArchiveFileList},
		"IsValidName":             {ScopeFile, ScopeArchiveFileList},
		"HasFileNameSpecialChars": {ScopeFile, ScopeArchiveFileList},
		"IsFileNameTooLong":       {ScopeFile, ScopeArchiveFileList},
		"IsFreeOfKeywords":        {ScopeFile, ScopeArchiveMember},
		"HasReadme":               {ScopeRepository},
		"ReadMeContainsTOC":       {ScopeRepository},
		"IsFreeOfSecrets":         {ScopeRepository},
		"IsNotPublisherPDF":       {ScopeFile, ScopeArchiveFileList},
	}
	registry := NewRegistry()
	if registry.len() != len(want) {
		t.Fatalf("registry holds %d checks, want %d", registry.len(), len(want))
	}
	for name, scopes := range want {
		def, known := registry.lookup(name)
		if !known {
			t.Fatalf("check %q is not registered", name)
		}
		for scope := Scope(0); scope < numScopes; scope++ {
			expected := false
			for _, s := range scopes {
				expected = expected || s == scope
			}
			if def.Scopes.has(scope) != expected {
				t.Errorf("%s: scope %s = %v, want %v", name, scope, def.Scopes.has(scope), expected)
			}
		}
	}
	for _, def := range registry.checkDefs() {
		if def.Scopes == 0 {
			t.Errorf("%s: no scopes", def.Name)
		}
		fileScoped := def.Scopes.has(ScopeFile) || def.Scopes.has(ScopeArchiveFileList) || def.Scopes.has(ScopeArchiveMember)
		if fileScoped && (def.RunFile == nil || def.RunRepository != nil) {
			t.Errorf("%s: a file-scoped check must set RunFile and only that", def.Name)
		}
		if def.Scopes.has(ScopeRepository) && (def.RunRepository == nil || def.RunFile != nil) {
			t.Errorf("%s: a repository check must set RunRepository and only that", def.Name)
		}
		if (def.RunFile == nil) == (def.RunRepository == nil) {
			t.Errorf("%s: exactly one of RunFile / RunRepository must be set", def.Name)
		}
		if def.Bind == nil {
			t.Errorf("%s: no Bind", def.Name)
		}
	}
}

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

// TestBindKeywordsMultipleParamSets pins the [[rule.params]] batching: ONE
// rule carries N parameter sets, each matched and reported with its own info -
// exactly as a legacy section's keywordArguments list bound.
func TestBindKeywordsMultipleParamSets(t *testing.T) {
	path := tempFile(t, []byte("the password sits next to Q:\\share\n"))
	defer os.Remove(path)
	general := &config.GeneralConfig{MaxFileSize: 1024 * 1024}
	def, _ := NewRegistry().lookup("IsFreeOfKeywords")
	rule, err := def.Bind(config.RuleSpec{
		Name: "multi", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "credential keyword"},
			{"keywords": []string{"Q:"}, "info": "internal keyword"},
		},
	}, general)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	rules := []*BoundRule{rule}
	msgs := def.RunFile(context.Background(), model.File{Path: path, Name: "notes.txt"}, ScopeFile, mergedBatch(t, general, rules...), rules)
	if len(msgs) != 2 {
		t.Fatalf("expected one finding per parameter set, got %v", msgs)
	}
	if !strings.Contains(msgs[0].Content, "credential keyword") || !strings.Contains(msgs[1].Content, "internal keyword") {
		t.Errorf("each set must report with its own info: %v", msgs)
	}
}

// TestBindValidNameMultipleParamSets is the same pin for the check that
// reads no content: ONE rule carries N disallowed-name lists, and the file
// is matched against every one of them.
func TestBindValidNameMultipleParamSets(t *testing.T) {
	general := &config.GeneralConfig{}
	def, _ := NewRegistry().lookup("IsValidName")
	rule, err := def.Bind(config.RuleSpec{
		Name: "multi", Check: "IsValidName", Enabled: true,
		Params: []map[string]interface{}{
			{"disallowed_names": []string{"notes.Rhistory"}},
			{"disallowed_names": []string{".Rhistory"}},
		},
	}, general)
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	file := model.File{Name: "notes.Rhistory", Path: "notes.Rhistory"}
	rules := []*BoundRule{rule}
	msgs := def.RunFile(context.Background(), file, ScopeFile, mergedBatch(t, general, rules...), rules)
	if len(msgs) != 2 {
		t.Fatalf("expected one finding per parameter set, got %v", msgs)
	}
	if !strings.Contains(msgs[0].Content, "invalid name") || !strings.Contains(msgs[1].Content, "invalid suffix") {
		t.Errorf("each set must report its own verdict: %v", msgs)
	}
}

// TestBindFileNameTooLongMaxLength pins the bound limit: a rule's maxLength is
// what the scan compares against, and a rule without one takes 64.
func TestBindFileNameTooLongMaxLength(t *testing.T) {
	cases := []struct {
		name   string
		params []map[string]interface{}
		file   string
		want   int
	}{
		{"default at the limit", nil, strings.Repeat("a", 64), 0},
		{"default over the limit", nil, strings.Repeat("a", 65), 1},
		{"custom at the limit", []map[string]interface{}{{"maxLength": int64(10)}}, strings.Repeat("a", 10), 0},
		{"custom over the limit", []map[string]interface{}{{"maxLength": int64(10)}}, strings.Repeat("a", 11), 1},
	}
	general := &config.GeneralConfig{}
	def, _ := NewRegistry().lookup("IsFileNameTooLong")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule, err := def.Bind(config.RuleSpec{Name: "name-length", Check: "IsFileNameTooLong", Enabled: true, Params: tc.params}, general)
			if err != nil {
				t.Fatalf("bind: %v", err)
			}
			rules := []*BoundRule{rule}
			msgs := def.RunFile(context.Background(), model.File{Name: tc.file}, ScopeFile, mergedBatch(t, general, rules...), rules)
			if len(msgs) != tc.want {
				t.Errorf("%q: expected %d finding(s), got %v", tc.file, tc.want, msgs)
			}
		})
	}
}

// TestBindFileNameTooLongDistinctLimits pins the unit key: two rules with
// different limits stay two scans, so a name between the limits is reported
// once and a name over both is reported by each rule.
func TestBindFileNameTooLongDistinctLimits(t *testing.T) {
	general := &config.GeneralConfig{}
	def, _ := NewRegistry().lookup("IsFileNameTooLong")
	var rules []*BoundRule
	for _, r := range []struct {
		name  string
		limit int64
	}{{"name-length-10", 10}, {"name-length-20", 20}} {
		rule, err := def.Bind(config.RuleSpec{
			Name: r.name, Check: "IsFileNameTooLong", Enabled: true,
			Params: []map[string]interface{}{{"maxLength": r.limit}},
		}, general)
		if err != nil {
			t.Fatalf("bind: %v", err)
		}
		rules = append(rules, rule)
	}
	batch := mergedBatch(t, general, rules...)
	for _, tc := range []struct {
		length, want int
	}{{15, 1}, {25, 2}} {
		file := model.File{Name: strings.Repeat("a", tc.length)}
		if msgs := def.RunFile(context.Background(), file, ScopeFile, batch, rules); len(msgs) != tc.want {
			t.Errorf("%d-byte name: expected %d finding(s), got %v", tc.length, tc.want, msgs)
		}
	}
}
