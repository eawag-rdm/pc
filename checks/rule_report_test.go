package checks

import (
	"context"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// asciiRule is one [[rule]] for the parameterless name check, as the config
// surface produces it.
func asciiRule(name string, scope []string, include ...string) config.RuleSpec {
	return config.RuleSpec{
		Name:    name,
		Check:   "HasOnlyASCII",
		Scope:   scope,
		Enabled: true,
		Include: include,
	}
}

// foldedAsciiRule is asciiRule with ignoreCase on. Two parameterless rules differ
// only by ignoreCase, or the loader refuses them as one scan. Fixture names are
// lower case, so both admit the same files.
func foldedAsciiRule(name string, scope []string, include ...string) config.RuleSpec {
	rule := asciiRule(name, scope, include...)
	rule.IgnoreCase = true
	return rule
}

// pathAsciiRule is the same difference read off the other field that does no
// work here, for the cases that need a THIRD rule of the check: the subject
// its pattern is matched against.
func pathAsciiRule(name string, scope []string, include ...string) config.RuleSpec {
	rule := asciiRule(name, scope, include...)
	rule.Subject = "path"
	return rule
}

// keywordRule is one [[rule]] for the parameterised keyword check at file
// scope, as the config surface produces it.
func keywordRule(name string, keywords []string, include ...string) config.RuleSpec {
	return config.RuleSpec{
		Name:    name,
		Check:   "IsFreeOfKeywords",
		Scope:   []string{"file"},
		Enabled: true,
		Include: include,
		Params:  []map[string]interface{}{{"keywords": keywords, "info": "found"}},
	}
}

// pairSeenIn reports whether these marks record that rules a and b of one
// check's entry met on a file.
func pairSeenIn(t *testing.T, marks *ruleMarks, entries []PlanEntry, check string, a, b int) bool {
	t.Helper()
	for i, entry := range entries {
		if entry.Def.Name == check {
			return marks.pairSeen[i][pairBase(a, len(entry.Rules))+b]
		}
	}
	t.Fatalf("%s has no entry in this scope", check)
	return false
}

// ruleReportFiles writes one file per name into a fresh temp dir. The files are
// real because the file phase acquires content: a missing file would add a
// diagnostic of its own.
func ruleReportFiles(t *testing.T, names ...string) []model.File {
	t.Helper()
	dir := t.TempDir()
	files := make([]model.File, 0, len(names))
	for _, name := range names {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte("harmless\n"))
		files = append(files, model.ToFile(path, name, -1, ""))
	}
	return files
}

// ruleReportArchives builds two archives whose member sets are DISJOINT:
// a.zip holds only alpha.txt, b.zip only beta.txt.
func ruleReportArchives(t *testing.T) []model.File {
	t.Helper()
	archives := []model.File{
		model.ToFile(buildNamedZip(t, []string{"alpha.txt"}), "a.zip", -1, ""),
		model.ToFile(buildNamedZip(t, []string{"beta.txt"}), "b.zip", -1, ""),
	}
	// The disjointness is the fixture's contract, so it is checked rather than
	// assumed: a shared member would silently defuse every fold assertion below.
	seen := map[string]string{}
	for _, archive := range archives {
		if !archive.IsArchive {
			t.Fatalf("fixture %q is not recognised as an archive", archive.Name)
		}
		members := ruleReportMembers(t, archive)
		if len(members) != 1 {
			t.Fatalf("archive %q must hold exactly one member, got %v", archive.Name, members)
		}
		if other, shared := seen[members[0]]; shared {
			t.Fatalf("member %q is in both %q and %q - the archives must be disjoint", members[0], other, archive.Name)
		}
		seen[members[0]] = archive.Name
	}
	return archives
}

// ruleReportMembers asks the reader the same question the archive file list
// phase asks, with the same bounds, so a fixture's member set is verified rather
// than assumed.
func ruleReportMembers(t *testing.T, archive model.File) []string {
	t.Helper()
	limits := limitsOf(planConfig(nil))
	list, stop, err := parsers.ReadArchiveFileList(archive, limits, nil)
	if err != nil || stop != 0 {
		t.Fatalf("archive %q must be readable and untruncated: stop %v, err %v", archive.Name, stop, err)
	}
	names := make([]string, 0, len(list))
	for _, member := range list {
		names = append(names, member.Name)
	}
	return names
}

// ruleDiagsNaming returns the diagnostics of one level whose text names
// every rule given.
func ruleDiagsNaming(diags []model.Diagnostic, level model.DiagLevel, names ...string) []model.Diagnostic {
	var found []model.Diagnostic
	for _, diag := range diags {
		if diag.Level != level {
			continue
		}
		named := true
		for _, name := range names {
			if !strings.Contains(diag.Message, strconv.Quote(name)) {
				named = false
				break
			}
		}
		if named {
			found = append(found, diag)
		}
	}
	return found
}

// assertRuleDiags asserts how many rule diagnostics of one level name the given
// rules, and that each one carries an EMPTY subject - the operator channel that
// keeps a configuration note out of the depositor-facing response.
func assertRuleDiags(t *testing.T, diags []model.Diagnostic, level model.DiagLevel, want int, names ...string) {
	t.Helper()
	found := ruleDiagsNaming(diags, level, names...)
	if len(found) != want {
		t.Fatalf("%s diagnostics naming %v: got %d, want %d (all: %v)", level, names, len(found), want, diags)
	}
	for _, diag := range found {
		if diag.Subject != "" {
			t.Errorf("a rule diagnostic must carry an empty subject, got %q: %s", diag.Subject, diag.Message)
		}
	}
}

// assertNoDeadRule asserts that no notice accuses the named rule of matching no file,
// at any level. assertRuleDiags cannot do this: an overlap notice names both rules of
// its pair, so a count by name would read it as an accusation.
func assertNoDeadRule(t *testing.T, diags []model.Diagnostic, name string) {
	t.Helper()
	for _, diag := range diags {
		// Quoted, the way the report spells a rule name, so "alpha" never matches
		// an accusation against "alpha-two".
		if strings.Contains(diag.Message, strconv.Quote(name)) && strings.Contains(diag.Message, deadRuleReason) {
			t.Fatalf("rule %q must not be reported dead: %s", name, diag.Message)
		}
	}
}

// TestRuleReportDeadRuleWarnsOnce pins the dead-rule warning: a file-scope rule that
// selects no collected file is reported once, its sibling is not, and rules sharing a
// check raise no overlap notice unless they met on a file.
func TestRuleReportDeadRuleWarnsOnce(t *testing.T) {
	files := ruleReportFiles(t, "alpha.csv", "beta.csv", "gamma.txt")
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{
		asciiRule("csv-only", []string{"file"}, `\.csv$`),
		foldedAsciiRule("tar-only", []string{"file"}, `\.tar$`),
	}
	plan := compilePlan(t, cfg)

	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)

	assertRuleDiags(t, diags, model.DiagWarning, 1, "tar-only")
	assertRuleDiags(t, diags, model.DiagWarning, 0, "csv-only")
	// The two rules never admitted the same file, so nothing may claim they did.
	assertRuleDiags(t, diags, model.DiagWarning, 0, "csv-only", "tar-only")
}

// TestRuleReportOverlapOnFilteredPath pins the overlap notice on the selection pass:
// the two rules bind one empty parameter set, so they are one scan, and the file both
// admit carries one finding naming both.
func TestRuleReportOverlapOnFilteredPath(t *testing.T) {
	files := ruleReportFiles(t, "alpha.csv", "alpha_two.csv", "beta.csv", "gamma.txt")
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{
		asciiRule("csv-rule", []string{"file"}, `\.csv$`),
		foldedAsciiRule("alpha-rule", []string{"file"}, `^alpha`),
	}
	plan := compilePlan(t, cfg)
	entries := plan.scope(ScopeFile)

	// Anti-vacuity: two files carry BOTH rules, so a per-file notice would show
	// up as two.
	if allUnfiltered(entries) {
		t.Fatal("the fixture must take the filtered selection path")
	}
	// The other half: the pair really is recorded here, so the silence below is
	// the gate's rather than a selection pass that never saw the two meet.
	marks := newRuleMarks(entries)
	filterChecksForFiles(entries, ScopeFile, files, marks)
	if !pairSeenIn(t, marks, entries, "HasOnlyASCII", 0, 1) {
		t.Fatal("the filtered pass must record two rules that admitted the same file")
	}

	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)

	assertRuleDiags(t, diags, model.DiagWarning, 0, "csv-rule", "alpha-rule")
	assertNoDeadRule(t, diags, "csv-rule")
	assertNoDeadRule(t, diags, "alpha-rule")
}

// TestRuleReportOverlapNeedsASharedFile pins the gate's other half: its two
// conditions are AND-ed, and this pair satisfies only one of them.
func TestRuleReportOverlapNeedsASharedFile(t *testing.T) {
	files := ruleReportFiles(t, "alpha.csv", "beta.txt")
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{
		keywordRule("csv-secrets", []string{"password"}, `\.csv$`),
		keywordRule("txt-tokens", []string{"token"}, `\.txt$`),
	}
	plan := compilePlan(t, cfg)

	// Anti-vacuity: on the units this pair is exactly the one due a notice, so
	// the silence below is the file the two never shared and nothing else.
	if !planEntry(t, plan, "IsFreeOfKeywords", ScopeFile).pairScansDiffer(0, 1) {
		t.Fatal("the fixture must make the two rules scan for different things")
	}

	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)

	assertRuleDiags(t, diags, model.DiagWarning, 0, "csv-secrets", "txt-tokens")
	// Each rule did admit a file of its own, so neither is silent for being dead.
	assertNoDeadRule(t, diags, "csv-secrets")
	assertNoDeadRule(t, diags, "txt-tokens")
}

// TestRuleReportEmptyPackageStaysSilent pins both halves of the fast path's
// empty-input guard, which the same fixture reaches from two directions.
func TestRuleReportEmptyPackageStaysSilent(t *testing.T) {
	cfg := planConfig(nil)
	// Same difference as above, for the same reason: the loader refuses two rules of the
	// parameterless check at one gate unless ignoreCase or subject differ, and an include
	// pattern would take the pair off the fast path this case must reach.
	cfg.Rules = []config.RuleSpec{
		asciiRule("wide-one", []string{"file"}),
		foldedAsciiRule("wide-two", []string{"file"}),
	}
	plan := compilePlan(t, cfg)
	entries := plan.scope(ScopeFile)
	// The pair would be recorded wholesale if the guard let the empty pass mark:
	// the entry has to be on the fast path for this case to reach it.
	if !allUnfiltered(entries) {
		t.Fatal("the fixture must take the unfiltered fast path")
	}

	// What the guard prevents, asserted where it happens: an empty pass that
	// marked would record the pair wholesale, and the marks say so directly -
	// the diagnostics below only report what became of it.
	marks := newRuleMarks(entries)
	filterChecksForFiles(entries, ScopeFile, nil, marks)
	if pairSeenIn(t, marks, entries, "HasOnlyASCII", 0, 1) {
		t.Error("a pass over no file must not record a pair: the two rules met on nothing")
	}

	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, nil, nil)

	assertRuleDiags(t, diags, model.DiagWarning, 0, "wide-one", "wide-two")
	assertRuleDiags(t, diags, model.DiagWarning, 0, "wide-one")
	assertRuleDiags(t, diags, model.DiagWarning, 0, "wide-two")
}

// TestRuleReportCancelledRunEmitsNothing pins that a run cut short by the deadline
// reports no dead rule: it stopped early, so "matched nothing" would describe the walk,
// not the configuration. A completed run does accuse the rule, which keeps this honest.
func TestRuleReportCancelledRunEmitsNothing(t *testing.T) {
	files := ruleReportFiles(t, "alpha.csv", "beta.csv")
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{
		asciiRule("csv-only", []string{"file"}, `\.csv$`),
		foldedAsciiRule("tar-only", []string{"file"}, `\.tar$`),
	}
	plan := compilePlan(t, cfg)

	_, complete, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)
	assertRuleDiags(t, complete, model.DiagWarning, 1, "tar-only")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, plain, _ := applyAllChecks(ctx, &model.Logger{}, plan, files, nil)
	assertRuleDiags(t, plain, model.DiagWarning, 0, "tar-only")

	_, progress, _ := applyAllChecks(ctx, &model.Logger{}, plan, files, func(model.Progress) {})
	assertRuleDiags(t, progress, model.DiagWarning, 0, "tar-only")
}

// TestRuleReportUnexercisedScopeStaysSilent pins that a scope whose phase never iterated
// candidates proves nothing, so a package without archives leaves the archive file list
// unreported. The same rule over a package that does exercise the scope is reported dead.
func TestRuleReportUnexercisedScopeStaysSilent(t *testing.T) {
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{
		asciiRule("list-dead", []string{"archive-file-list"}, "zzz-no-such-member"),
	}
	plan := compilePlan(t, cfg)

	// No archive file: the phase returns before it reaches a member list, so its
	// rules may not be called dead.
	plainFiles := ruleReportFiles(t, "alpha.csv", "beta.csv")
	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, plainFiles, nil)
	assertRuleDiags(t, diags, model.DiagWarning, 0, "list-dead")

	// Same rule, same plan, a package whose member lists are walked: now the
	// silence above is the scope's, not a report that never fires.
	_, diags, _ = applyAllChecks(context.Background(), &model.Logger{}, plan, ruleReportArchives(t), nil)
	assertRuleDiags(t, diags, model.DiagWarning, 1, "list-dead")
}

// TestRuleReportArchiveFileListFold pins the worker path end to end: every
// archive walks its member list in its own goroutine with its own marks
// buffer, and the run's totals are the OR-fold of them at the join.
func TestRuleReportArchiveFileListFold(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		// The fan-out is gated on the CPU budget, so on one CPU this would pass
		// down the sequential path without ever running two workers.
		t.Skip("the archive file list fans out only above one CPU")
	}
	archives := ruleReportArchives(t)
	cfg := planConfig(nil)
	// Three rules of the parameterless check bind its one scan, so each pair
	// needs a difference the loader can see: the case folding, and - for the
	// third - the subject its pattern is read from.
	cfg.Rules = []config.RuleSpec{
		asciiRule("list-alpha", []string{"archive-file-list"}, "alpha"),
		foldedAsciiRule("list-beta", []string{"archive-file-list"}, "beta"),
		pathAsciiRule("list-dead", []string{"archive-file-list"}, "zzz-no-such-member"),
	}
	plan := compilePlan(t, cfg)

	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, archives, nil)

	// Each rule was marked in one worker's buffer only; both must survive the join.
	assertRuleDiags(t, diags, model.DiagWarning, 0, "list-alpha")
	assertRuleDiags(t, diags, model.DiagWarning, 0, "list-beta")
	// The rule no member of either archive matches is still reported, once.
	assertRuleDiags(t, diags, model.DiagWarning, 1, "list-dead")
	// Disjoint members: the two live rules never met on one file.
	assertRuleDiags(t, diags, model.DiagWarning, 0, "list-alpha", "list-beta")
}

// withSecretsRule adds an enabled secrets rule to cfg, its scanner a stand-in
// script that reports no finding. With it on, Session.Begin serves the phases
// copies of the plan's entries, and the report must still recognise them.
func withSecretsRule(t *testing.T, cfg config.Config) config.Config {
	t.Helper()
	cfg.Rules = append(slices.Clone(cfg.Rules), testkit.SilentSecretsRule(t))
	return cfg
}
