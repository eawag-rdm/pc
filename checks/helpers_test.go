package checks

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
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

// benchArchiveMembers is the member count the archive gates are stated against.
const benchArchiveMembers = 1000

// benchArchiveFile writes a zip of benchArchiveMembers small text members, one
// in five carrying a keyword hit.
func benchArchiveFile(b *testing.B) model.File {
	b.Helper()
	body := "station report, 240 bytes of otherwise unremarkable text about the sampling campaign and its instruments; " +
		"the numbers below are placeholders for the real series and exist only to give the scanner something to read.\n"
	members := make([]testkit.Member, 0, benchArchiveMembers)
	for i := 0; i < benchArchiveMembers; i++ {
		name := fmt.Sprintf("campaign/site_%03d/report_%04d.txt", i%20, i)
		content := body
		switch i % 5 {
		case 0:
			content += "credential note: password rotated last week\n"
		case 1:
			content += "path note: staged under /Users/rdm/incoming\n"
		case 2:
			content += "account note: uploaded by admin\n"
		}
		members = append(members, testkit.Member{name, content})
	}
	path := testkit.WriteZip(b, filepath.Join(b.TempDir(), "campaign.zip"), members...)
	return model.NewFile(path, "campaign.zip", -1, "")
}

// TestMain hands over to the PDF worker loop when the binary was re-executed as a worker:
// extraction runs in a subprocess started from this test binary, which must not run the suite again.
func TestMain(m *testing.M) {
	pdf.RunWorker()
	os.Exit(m.Run())
}

func writePDFFixture(t *testing.T, data []byte) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "doc.pdf")
	testkit.WriteFile(t, path, data)
	return model.File{Path: path, Name: "doc.pdf"}
}

// keywordConfig builds a config that scans for the given literal keywords.
func keywordConfig(keywords []string) config.Config {
	return config.Config{
		General: &config.GeneralConfig{
			MaxFileSize:           1 << 30,
			MaxUnpackedSize:       100 * 1024 * 1024,
			MaxArchiveMemberCount: 1000,
		},
		Rules: []config.RuleSpec{{
			Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true,
			Params: []map[string]interface{}{
				{"keywords": keywords, "info": "Sensitive data found:"},
			},
		}},
	}
}

// tempFile writes content to a file in the test's temporary directory and
// returns its path.
func tempFile(t *testing.T, content []byte) string {
	t.Helper()
	return testkit.WriteFile(t, filepath.Join(t.TempDir(), "content"), content)
}

// smallLimits are distinct small numbers, so a note shows which limit it names.
var smallLimits = config.Limits{
	MaxFileSize:           1000,
	MaxUnpackedSize:       3000,
	MaxMemory:             120000, // containers: 10000 declared bytes
	MaxArchiveMemberCount: 7,
	MaxPDFPages:           5,
	MaxPDFFileSize:        64 * 1024,
}

func namedFile(t *testing.T, name string, data []byte) model.File {
	t.Helper()
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), name), data)
	return model.NewFile(path, name, -1, "")
}

// failingReadPath is a file that opens and stats but fails its first read with
// EIO: /proc/self/mem at offset 0, unmapped in every process. chmod cannot give
// that to root.
func failingReadPath(t *testing.T) string {
	t.Helper()
	const path = "/proc/self/mem"
	f, err := os.Open(path)
	if err != nil {
		t.Skipf("no %s: %v", path, err)
	}
	defer f.Close()
	if _, err := f.Read(make([]byte, 1)); !model.IsTransientRead(err) {
		t.Skipf("%s read = %v, want a read failure", path, err)
	}
	return path
}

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

// readmeTestConfig builds the REQUIRED HasReadme rule the readme checks read
// their filename list from.
func readmeTestConfig() config.Config {
	return config.Config{Rules: []config.RuleSpec{{
		Name: "HasReadme", Check: "HasReadme", Enabled: true,
		Params: []map[string]interface{}{
			{"readme_names": []string{"readme.md", "readme.txt"}},
		},
	}}}
}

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

// planConfig fills in the [general] section every config needs to compile, so a
// test that only cares about its rules can leave it out.
func planConfig(rules []config.RuleSpec) config.Config {
	return config.Config{
		General: &config.GeneralConfig{},
		Rules:   rules,
	}
}

// limitsOf is the archive limits Compile resolves for cfg; a cfg without
// [general] gets the defaults.
func limitsOf(cfg config.Config) config.Limits {
	if cfg.General == nil {
		return newPlan(&config.GeneralConfig{}).limits
	}
	return newPlan(cfg.General).limits
}

// newBatch is the batch Compile gives every entry under general.
func newBatch(general *config.GeneralConfig) *Batch {
	return &Batch{limits: newPlan(general).limits}
}

// withRequiredAnchors is cfg with a bare rule for every anchored check it
// leaves undeclared (testkit.WithAnchors).
func withRequiredAnchors(cfg config.Config) config.Config {
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	return cfg
}

// compilePlan compiles cfg against the real registry, the way both frontends do
// at startup.
func compilePlan(t *testing.T, cfg config.Config) *Plan {
	t.Helper()
	if cfg.General == nil {
		cfg.General = &config.GeneralConfig{}
	}
	cfg = withRequiredAnchors(cfg)
	plan, err := Compile(&cfg, NewRegistry())
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	return plan
}

// planRule returns the single bound rule of one check in one scope.
func planRule(t *testing.T, plan *Plan, name string, scope Scope) *BoundRule {
	t.Helper()
	for _, entry := range plan.scope(scope) {
		if entry.Def.Name == name {
			if len(entry.Rules) != 1 {
				t.Fatalf("%s@%s: %d rules, want 1", name, scope, len(entry.Rules))
			}
			return entry.Rules[0]
		}
	}
	t.Fatalf("%s has no rule in scope %s", name, scope)
	return nil
}

// mockEntry wraps a plain per-file function as a one-rule plan entry - the shape
// every dispatch function takes - so a dispatch test can exercise the dispatch
// rather than a real check.
func mockEntry(name string, run func(model.File) []model.Message) PlanEntry {
	ct := CheckType{
		Name: name,
		// The dispatch asserts the scope it hands RunFile against these, so a
		// mock has to declare the phases the dispatch tests drive it through.
		Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList, ScopeArchiveMember),
		RunFile: func(_ context.Context, file model.File, _ Scope, _ *Batch, rules []*BoundRule) []model.Message {
			var messages []model.Message
			for range rules {
				messages = append(messages, run(file)...)
			}
			return messages
		},
	}
	return PlanEntry{
		Def:   &ct,
		Batch: &Batch{},
		Rules: []*BoundRule{{Rule: name}},
	}
}

// buildNamedZip writes a zip whose members all carry a check-triggering name.
func buildNamedZip(t *testing.T, names []string) string {
	t.Helper()
	members := make([]testkit.Member, len(names))
	for i, name := range names {
		members[i] = testkit.Member{name, "x"}
	}
	return testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), members...)
}

// assertPanicSkip fails unless m acknowledges, for reason, that check panicked
// on source: a non-transient skip, so the result is cached like any verdict.
func assertPanicSkip(t *testing.T, m model.Message, check string, source model.Source, reason string) {
	t.Helper()
	if m.Kind == model.Finding || m.Transient || m.Check != check || m.Content != reason || !reflect.DeepEqual(m.Source, source) {
		t.Errorf("expected a non-transient skip of %s on %+v, got %+v", check, source, m)
	}
}

// secretLines is a goScanner report: one finding for each line of the file
// at p that holds "SECRET".
func secretLines(p string) []secretFinding {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out []secretFinding
	for i, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "SECRET") {
			out = append(out, secretFinding{Path: p, Rule: "fake", Line: i + 1})
		}
	}
	return out
}

// spoolUsage is the bytes of the copies in the spool's directory and the
// number of scan folders in it.
func spoolUsage(dir string) (used int64, folders int) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			folders++
			continue
		}
		if fi, err := e.Info(); err == nil {
			used += fi.Size()
		}
	}
	return used, folders
}

// batchFiles writes the package of the batch tests: plain files scanned where
// they are, a docx whose text is copied, a zip and a tar.gz of small members,
// every third with a secret. No copy is over 200 bytes.
func batchFiles(t *testing.T) []model.File {
	t.Helper()
	dir := t.TempDir()
	var files []model.File
	write := func(name string, data []byte) {
		p := filepath.Join(dir, name)
		testkit.WriteFile(t, p, data)
		files = append(files, model.NewFile(p, "", -1, ""))
	}
	member := func(i int) string {
		body := fmt.Sprintf("line one of %d\n", i)
		if i%3 == 0 {
			body += fmt.Sprintf("key = SECRET%d\nagain SECRET\n", i)
		}
		return body + strings.Repeat("x", 40) + "\n"
	}
	var zipped, tarred []testkit.Member
	for i := range 30 {
		zipped = append(zipped, testkit.Member{fmt.Sprintf("dir/m%02d.txt", i), member(i)})
	}
	for i := range 10 {
		tarred = append(tarred, testkit.Member{fmt.Sprintf("t%02d.txt", i), member(i)})
	}
	write("a.txt", []byte("key = SECRETa\n"))
	write("b.txt", []byte("nothing here\n"))
	write("notes.docx", testkit.Zip(t, testkit.Member{"word/document.xml", docxXML("token SECRET in a doc")}))
	write("data.zip", testkit.Zip(t, zipped...))
	write("tree.tar.gz", testkit.TarGz(t, tarred...))
	write("c.txt", []byte("one\nSECRET two\n"))
	return files
}

// batchConfig is the keyword check, when keywords, beside the given secrets
// rules, each run by the scanner named like the rule.
func batchConfig(keywords bool, secrets ...config.RuleSpec) config.Config {
	cfg := keywordConfig([]string{"token"})
	cfg.Rules[0].Enabled = keywords
	for _, r := range secrets {
		r.Check, r.Enabled = "IsFreeOfSecrets", true
		params := map[string]interface{}{"binary": r.Name}
		for _, p := range r.Params {
			for k, v := range p {
				params[k] = v
			}
		}
		r.Params = []map[string]interface{}{params}
		cfg.Rules = append(cfg.Rules, r)
	}
	cfg.Rules = testkit.WithAnchors(cfg.Rules, AnchoredChecks())
	return cfg
}

// batchScanners is a fake whose rules each get a scanner of their own.
func batchScanners(hook func(ctx context.Context, run int) error) *goScanner {
	return &goScanner{report: secretLines, perRule: true, hook: hook}
}

// batchRun is one analysis: the secrets messages rendered in order, the
// run's session and its diagnostics.
type batchRun struct {
	secrets  []string
	keywords []model.Message
	sess     *Session
	diags    []model.Diagnostic
}

// renderSecret is one secrets message as a comparable line.
func renderSecret(m model.Message) string {
	src := "repository"
	if f, ok := m.Source.(model.File); ok {
		src = f.ArchiveName + ">" + f.Name
	}
	return fmt.Sprintf("%s | %s | skipped=%v transient=%v rules=%v", m.Content, src, m.Kind != model.Finding, m.Transient, m.Rules)
}

// runBatched runs cfg over files with the secrets scan's temporary space set
// to budget (0: the default), the rules' scanners built by fake.
func runBatched(t *testing.T, ctx context.Context, cfg config.Config, files []model.File, budget int64, fake *goScanner) batchRun {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir())
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var run batchRun
	plan.onBegin = func(s *Session) {
		if budget > 0 {
			s.spool.budget = budget
		}
		run.sess = s
		for _, r := range fake.rules {
			r.spool = s.spool
		}
	}
	msgs, diags, _ := runAll(ctx, &model.Logger{}, plan, files, nil)
	run.diags = diags
	for _, m := range msgs {
		switch m.Check {
		case "IsFreeOfSecrets":
			run.secrets = append(run.secrets, renderSecret(m))
		case "IsFreeOfKeywords":
			run.keywords = append(run.keywords, m)
		}
	}
	return run
}

// goScanner is an in-process secretScanner: it records what bind built it
// with and what each run was handed, and reports what report returns for
// each file.
type goScanner struct {
	report func(path string) []secretFinding        // nil: no finding
	err    error                                    // returned by every run
	hook   func(ctx context.Context, run int) error // when set, ends each run, numbered from 0, and may fail it
	// perRule has the factory build a goScanner of its own for each rule,
	// in rules by binary, with this one's report and hook.
	perRule bool

	// What bind built it with.
	binary   string
	maxProcs int
	rules    map[string]*goScanner

	// spool, when set, is measured at each run: the bytes of the copies its
	// directory holds, in peaks, and its scan folders, in folders.
	spool    *spool
	peaks    []int64
	folders  []int
	mu       sync.Mutex // guards what the runs record
	runs     int
	dirs     []string          // each run's folder
	paths    []string          // the files the runs read: a symlink's target for a symlink
	contents map[string]string // the files among paths, read during the run
	names    [][]string        // per run: the names of the files read, sorted, a copy's number cut
}

// copyNumber is the sequence number the spool puts before a copy's name.
var copyNumber = regexp.MustCompile(`^[0-9]+_`)

// Scan walks dir as betterleaks does: every regular file, and every symlink
// to one, is read - its target for a symlink - and handed to report by the
// path it is read at.
func (s *goScanner) Scan(ctx context.Context, dir string) ([]secretFinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	run := s.runs
	s.runs++
	s.dirs = append(s.dirs, dir)
	if s.contents == nil {
		s.contents = map[string]string{}
	}
	if s.spool != nil {
		used, folders := spoolUsage(s.spool.dir)
		s.peaks, s.folders = append(s.peaks, used), append(s.folders, folders)
	}
	var names []string
	var out []secretFinding
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		read := p
		if d.Type()&fs.ModeSymlink != 0 {
			if read, err = filepath.EvalSymlinks(p); err != nil {
				return err
			}
		}
		if fi, err := os.Stat(read); err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		s.paths = append(s.paths, read)
		names = append(names, copyNumber.ReplaceAllString(filepath.Base(p), ""))
		// Read now: a temp copy is gone once the check returns.
		data, err := os.ReadFile(read)
		if err != nil {
			return err
		}
		s.contents[read] = string(data)
		if s.report != nil {
			for _, fd := range s.report(read) {
				if fd.Path == read {
					fd.Path = p
				}
				out = append(out, fd)
			}
		}
		return nil
	})
	slices.Sort(names)
	s.names = append(s.names, names)
	if err != nil {
		return nil, err
	}
	if s.hook != nil {
		if err := s.hook(ctx, run); err != nil {
			return nil, err
		}
	}
	return out, s.err
}

// factory is the scannerFactory bind is handed: it records the binary and the
// cap and returns the fake itself, or with perRule a new one for the rule.
func (s *goScanner) factory(binary string, maxProcs int, _ bool) (secretScanner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perRule {
		if s.rules == nil {
			s.rules = map[string]*goScanner{}
		}
		r := &goScanner{report: s.report, hook: s.hook, binary: binary, maxProcs: maxProcs}
		s.rules[binary] = r
		return r, nil
	}
	s.binary, s.maxProcs = binary, maxProcs
	return s, nil
}

// handed reports whether some path the scanner was handed satisfies match.
func (s *goScanner) handed(match func(string) bool) bool {
	return slices.ContainsFunc(s.paths, match)
}

// echoFinding reports one finding (rule "fake-rule", line 1) for every regular
// file, so a test can map findings back to sources whose temp paths it cannot
// know in advance.
func echoFinding(p string) []secretFinding {
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	return []secretFinding{{Path: p, Rule: "fake-rule", Line: 1}}
}

// fakeSecretsRegistry is the real registry with the secrets check's scanner
// replaced by fake.
func fakeSecretsRegistry(fake *goScanner) Registry {
	registry := NewRegistry()
	registry.defs[registry.index["IsFreeOfSecrets"]].Bind = func(spec config.RuleSpec, general *config.GeneralConfig) (*BoundRule, error) {
		return bindSecretsWith(spec, general, fake.factory)
	}
	return registry
}

// testRun is a run for the tests that drive the secrets staging below the
// registry: its spool is sp and its stage empty. The test's cleanup ends it.
func testRun(t *testing.T, sp *spool) *Session {
	t.Helper()
	s := &Session{spool: sp, stage: testStage()}
	t.Cleanup(s.End)
	return s
}

// runScan runs the secrets scan of the rule with attrs over repo in in's run,
// with the rule added to the run first, as Begin adds the plan's.
func runScan(ctx context.Context, in *scanInput, repo model.Repository, attrs *secretAttrs, limits config.Limits, memberFilter *config.Selector) []model.Message {
	in.rs = in.run.addScan(attrs)
	return runSecretsScan(ctx, in, repo, limits, memberFilter)
}

// testStage is an empty stage with gates, on a secrets side that wants every
// member.
func testStage(gates ...secretGate) *secretStage {
	return &secretStage{gates: gates, wantsAllMembers: true, files: map[string]*stagedFile{}, archives: map[string]*stagedFile{}}
}

// docxXML is a minimal word/document.xml with one paragraph per text.
func docxXML(paragraphs ...string) string {
	var body strings.Builder
	for _, p := range paragraphs {
		body.WriteString("<w:p><w:r><w:t>" + p + "</w:t></w:r></w:p>")
	}
	return `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` + body.String() + `</w:body></w:document>`
}
