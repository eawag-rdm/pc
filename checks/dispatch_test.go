package checks

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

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

// TestCompileSynthesizesDefaultRules is the guard against silently deleting a
// check no rule names: the shipped configs leave ReadMeContainsTOC (and, in
// testdata, three name checks) undeclared. It asserts the BOUND PARAMETERS,
// not just that a rule exists - a default rule bound to nothing would pass an
// existence check and check nothing.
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
	msgs := applyChecksFilteredByRepository(context.Background(), &diagSink{}, plan.scope(ScopeRepository), repo.Files)
	toc := 0
	for _, m := range msgs {
		if m.TestName == "ReadMeContainsTOC" {
			toc++
			if !strings.Contains(m.Content, "data.csv") {
				t.Errorf("the TOC rule must report the file missing from the readme: %q", m.Content)
			}
		}
		if m.TestName == "HasReadme" {
			t.Errorf("myreadme.md is the configured readme, so HasReadme must stay silent: %q", m.Content)
		}
	}
	if toc != 1 {
		t.Fatalf("expected exactly one ReadMeContainsTOC message, got %d: %v", toc, msgs)
	}
}

// TestMemberRulesUnionScansEachMemberOnce is the union's behaviour test over a
// real archive: two member rules, admission = the union of their literals, and
// each rule still sees ONLY the members its own gate admits. A member one gate
// admits is reported by that rule alone; a member both admit is scanned ONCE
// and carries ONE finding naming both, the two having bound the same parameters
// and therefore one unit.
func TestMemberRulesUnionScansEachMemberOnce(t *testing.T) {
	zipPath := testkit.WriteZip(t, filepath.Join(t.TempDir(), "bundle.zip"),
		testkit.Member{"data/one.csv", "a password here"},
		testkit.Member{"raw/two.csv", "a password here too"},
		testkit.Member{"docs/three.csv", "a password everywhere"},
		testkit.Member{"data/raw/four.csv", "a password both gates admit"},
	)

	cfg := planConfig(nil)
	// One parameter set over two gates, which the loader refuses where the two
	// read the same string - and both have to stay case-SENSITIVE, or their
	// literals contribute nothing and there is no union to test. Reading one
	// gate against the member PATH and the other against its BASE NAME is that
	// difference: the union takes both rules' literals over the path either way,
	// so it over-admits for the second one and its own gate decides.
	byName := testkit.MemberRule("name-members", []string{`two\.csv`, `four\.csv`}, false)
	byName.Subject = "name"
	cfg.Rules = []config.RuleSpec{
		testkit.MemberRule("data-members", []string{"data/"}, false),
		byName,
	}
	plan := compilePlan(t, cfg)

	archive := model.ToFile(zipPath, "bundle.zip", -1, "")
	messages := applyChecksFilteredByFileOnArchive(context.Background(), &diagSink{}, limitsOf(cfg), nil, plan.scope(ScopeArchiveMember), []model.File{archive})

	found := map[string][][]string{} // member -> the rules each of its findings names
	for _, m := range messages {
		if m.Skipped {
			continue
		}
		src, ok := m.Source.(model.File)
		if !ok {
			t.Fatalf("finding without a file source: %+v", m)
		}
		found[src.Name] = append(found[src.Name], m.Rules)
	}
	want := map[string][]string{
		"data/one.csv":      {"data-members"},
		"raw/two.csv":       {"name-members"},
		"data/raw/four.csv": {"data-members", "name-members"},
	}
	for member, rules := range want {
		reported := found[member]
		if len(reported) != 1 {
			t.Errorf("member %q: %d findings, want the one its single scan produces: %v", member, len(reported), reported)
			continue
		}
		if !slices.Equal(reported[0], rules) {
			t.Errorf("member %q: reported by %v, want %v", member, reported[0], rules)
		}
	}
	if rules, scanned := found["docs/three.csv"]; scanned {
		t.Errorf("docs/three.csv matches no rule and must not be scanned, got findings from %v", rules)
	}
}

// TestRepositoryRuleNarrowsFileSet pins the contract the previously-inert
// HasReadme lists now have (plan §3.1): a repository rule's selector narrows
// the file set the check sees, for HasReadme AND for ReadMeContainsTOC, which
// shares that rule.
func TestRepositoryRuleNarrowsFileSet(t *testing.T) {
	dir := t.TempDir()
	readme := filepath.Join(dir, "readme.md")
	testkit.WriteFile(t, readme, []byte("lists nothing\n"))
	files := []model.File{
		{Path: readme, Name: "readme.md", RelPath: "readme.md"},
		{Path: filepath.Join(dir, "data.csv"), Name: "data.csv", RelPath: "raw/data.csv"},
	}

	// Unnarrowed: the readme is seen, and the excluded file is missing from it.
	wide := compilePlan(t, planConfig([]config.RuleSpec{
		{Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Params: []map[string]interface{}{{"readme_names": []string{"readme.md"}}}},
	}))
	report := func(plan *Plan) map[string]string {
		out := map[string]string{}
		for _, m := range applyChecksFilteredByRepository(context.Background(), &diagSink{}, plan.scope(ScopeRepository), files) {
			out[m.TestName] = m.Content
		}
		return out
	}
	if got := report(wide); got["HasReadme"] != "" || !strings.Contains(got["ReadMeContainsTOC"], "data.csv") {
		t.Fatalf("without a selector both checks must see every file: %v", got)
	}

	// Narrowed to raw/: the readme is no longer in the set, so HasReadme reports
	// it missing and the TOC check has nothing to check.
	narrow := compilePlan(t, planConfig([]config.RuleSpec{
		{
			Name: "HasReadme", Check: "HasReadme", Enabled: true,
			Include: []string{"^raw/"},
			Params:  []map[string]interface{}{{"readme_names": []string{"readme.md"}}},
		},
	}))
	got := report(narrow)
	if got["HasReadme"] == "" {
		t.Error("a selector that excludes the readme must make HasReadme report it missing")
	}
	if _, reported := got["ReadMeContainsTOC"]; reported {
		t.Error("ReadMeContainsTOC shares HasReadme's rule, so it must see the same narrowed set")
	}
}

// multisetFixture is the file set the executed-check multiset is counted over:
// two plain files and two two-member archives, with "b" in exactly the names
// testdata/test_config.toml's keyword-rule include admits.
//
// "BUNDLE.zip" pins the case-SENSITIVITY of the selector: it holds a "b" only
// case-insensitively, so at file scope it is not selected, and at
// archive-member scope it is opened (member rules gate members, not
// containers) but none of its members passes the member gate - neither
// "note two.txt" nor "B_MEMBER.txt" holds a lowercase "b". An engine that
// folded case would scan it at file scope, and this multiset would grow.
func multisetFixture(t *testing.T) []model.File {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) model.File {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte(content))
		return model.ToFile(path, name, -1, "")
	}
	writeZip := func(name string, members ...string) model.File {
		var harmless []testkit.Member
		for _, member := range members {
			harmless = append(harmless, testkit.Member{member, "harmless"})
		}
		return model.ToFile(testkit.WriteZip(t, filepath.Join(dir, name), harmless...), name, -1, "")
	}

	return []model.File{
		write("notes b.txt", "harmless"),
		write("clean.txt", "harmless"),
		writeZip("bundle b.zip", "member one.txt", "b_member.txt"),
		writeZip("BUNDLE.zip", "note two.txt", "B_MEMBER.txt"),
	}
}

// countInvocations wraps every runner in the plan, so a real applyAllChecks run
// records the (check, scope) multiset the dispatch actually produced - rather
// than a second implementation of the selection rules inside the test.
func countInvocations(plan *Plan) map[string]int {
	counts := map[string]int{}
	var mu sync.Mutex
	record := func(key string) {
		mu.Lock()
		counts[key]++
		mu.Unlock()
	}
	for scope := Scope(0); scope < numScopes; scope++ {
		entries := plan.scope(scope)
		for i := range entries {
			entry := &entries[i]
			key := entry.Def.Name + "@" + scope.String()
			if run := entry.Def.RunFile; run != nil {
				entry.Def.RunFile = func(ctx context.Context, file model.File, s Scope, batch *Batch, rules []*BoundRule) []model.Message {
					record(key)
					return run(ctx, file, s, batch, rules)
				}
			}
			if run := entry.Def.RunRepository; run != nil {
				entry.Def.RunRepository = func(ctx context.Context, repo model.Repository, batch *Batch, rules []*BoundRule) []model.Message {
					record(key)
					return run(ctx, repo, batch, rules)
				}
			}
		}
	}
	return counts
}

// TestExecutedCheckMultisetUnchanged is R7's guard: over every shipped config,
// the engine must invoke exactly the (check, scope) pairs the registry
// declares - the pairs the five dispatch tables invoked before the rework plus
// HasFileNameSpecialChars and IsFileNameTooLong over the archive file list,
// where a member's name is checked for special characters and for length like
// any other name, minus HasNoWhiteSpace at file scope, which CKAN's own name
// munging makes moot. That is five file checks, the five name checks over the
// archive file list (once per member), the keyword check over archive members,
// two repository checks, and the leak scan disabled everywhere -
// IsArchiveFreeOfKeywords appearing where it now belongs, as IsFreeOfKeywords
// in the archive-member scope.
//
// The section-less checks are the point: ReadMeContainsTOC has no section in
// pc.toml.example, and HasNoWhiteSpace, HasFileNameSpecialChars and
// IsFileNameTooLong have none in testdata/test_config.toml. A translation
// without default-rule synthesis deletes them silently, and this test is what
// notices.
func TestExecutedCheckMultisetUnchanged(t *testing.T) {
	const files, members, archives = 4, 4, 2
	unfiltered := map[string]int{
		"HasOnlyASCII@file":                         files,
		"IsValidName@file":                          files,
		"HasFileNameSpecialChars@file":              files,
		"IsFileNameTooLong@file":                    files,
		"IsFreeOfKeywords@file":                     files,
		"HasOnlyASCII@archive-file-list":            members,
		"HasNoWhiteSpace@archive-file-list":         members,
		"IsValidName@archive-file-list":             members,
		"HasFileNameSpecialChars@archive-file-list": members,
		"IsFileNameTooLong@archive-file-list":       members,
		"IsFreeOfKeywords@archive-member":           archives,
		"HasReadme@repository":                      1,
		"ReadMeContainsTOC@repository":              1,
	}
	// testdata/test_config.toml carries the only non-empty lists: the keyword
	// rule includes names holding "b" - matched case-sensitively as a regex, so
	// at file scope "notes b.txt" and "bundle b.zip" qualify and "BUNDLE.zip"
	// does not - and the HasOnlyASCII rule excludes "test.txt", which no
	// fixture name matches.
	//
	// AMENDED at R9 (the config migrated to [[rule]]): a member-scope rule's
	// selector addresses MEMBERS under the one selector semantics, so every
	// archive is opened (2 invocations, where the legacy two-readings split
	// gated the container on the same list and opened only "bundle b.zip") and
	// the member gate decides inside - BUNDLE.zip's members hold no
	// case-sensitive "b", so it is opened and nothing in it is scanned.
	testdata := map[string]int{}
	for key, n := range unfiltered {
		testdata[key] = n
	}
	testdata["IsFreeOfKeywords@file"] = 2
	testdata["IsFreeOfKeywords@archive-member"] = 2
	// pc.toml.example declares IsNotPublisherPDF; test_config.toml does not, so
	// there its disabled default rule runs nowhere.
	unfiltered["IsNotPublisherPDF@file"] = files
	unfiltered["IsNotPublisherPDF@archive-file-list"] = members

	cases := map[string]map[string]int{
		"../pc.toml.example":           unfiltered,
		"../testdata/test_config.toml": testdata,
	}
	for path, want := range cases {
		t.Run(path, func(t *testing.T) {
			cfg, err := config.LoadConfig(path)
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			plan := compilePlan(t, *cfg)
			counts := countInvocations(plan)

			applyAllChecks(context.Background(), &model.Logger{}, plan, multisetFixture(t), nil)

			var diffs []string
			for key, n := range want {
				if counts[key] != n {
					diffs = append(diffs, fmt.Sprintf("%s: got %d, want %d", key, counts[key], n))
				}
			}
			for key, n := range counts {
				if _, expected := want[key]; !expected {
					diffs = append(diffs, fmt.Sprintf("%s: got %d, want none", key, n))
				}
			}
			if len(diffs) > 0 {
				sort.Strings(diffs)
				t.Fatalf("executed-check multiset drifted:\n%s", strings.Join(diffs, "\n"))
			}
		})
	}
}

// TestOversizedFileAcknowledgedOnce pins the size gates against the dispatch
// that decides which of them a file meets: the file pass acknowledges an
// over-cap plain file, the package totals an archive - and no gate
// acknowledges a file twice. A zip, tar or 7z over its total is still listed:
// being no valid container, it draws the file-list pass's corrupt-archive ack.
func TestOversizedFileAcknowledgedOnce(t *testing.T) {
	dir := t.TempDir()
	var files []model.File
	for _, name := range []string{"data.zip", "data.tar", "data.7z", "data.tar.gz", "data.gz", "data.txt"} {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, []byte("password"))
		files = append(files, model.ToFile(path, name, -1, ""))
	}

	cfg := planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
	// One-byte caps put every fixture over its gate.
	g := cfg.General
	g.MaxFileSize, g.MaxSizeZip, g.MaxSize7z, g.MaxSizeTar, g.MaxSizeTarGz = 1, 1, 1, 1, 1
	plan := compilePlan(t, cfg)

	messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)

	// The unreadable archives draw unrelated findings and diagnostics; only the
	// skip acknowledgements are this test's business.
	const corruptListAck = "Skipped name checks of archive members: archive is corrupt or not a valid archive."
	acknowledged := map[string][]string{}
	for _, m := range messages {
		if !strings.HasPrefix(m.Content, "Skipped ") {
			continue
		}
		src, ok := m.Source.(model.File)
		if !ok {
			t.Fatalf("skip acknowledgement without a file source: %+v", m)
		}
		if m.Content == corruptListAck && (m.TestName != "ArchiveFileList" || m.Transient) {
			t.Errorf("%s: a corrupt archive's name-list ack is a cached ArchiveFileList skip: %+v", src.Name, m)
		}
		acknowledged[src.Name] = append(acknowledged[src.Name], m.Content)
	}
	want := map[string][]string{
		"data.zip": {"Skipped content scan of archive: the zip archives", corruptListAck},
		"data.tar": {"Skipped content scan of archive: the tar archives", corruptListAck},
		"data.7z":  {"Skipped content scan of archive: the 7z archives", corruptListAck},
		// Listing a tar.gz costs a decompression: it loses its name checks too.
		"data.tar.gz": {"Skipped archive checks (member-name checks and content scan): the tar.gz"},
		// A bare .gz is no format the archive passes take: file scope owns it.
		"data.gz":  {"Skipped content scan of file:"},
		"data.txt": {"Skipped content scan of file:"},
	}
	for name, prefixes := range want {
		got := acknowledged[name]
		if len(got) != len(prefixes) {
			t.Errorf("%s: %d skip acknowledgements, want exactly %d: %v", name, len(got), len(prefixes), got)
			continue
		}
		for _, prefix := range prefixes {
			n := 0
			for _, content := range got {
				if strings.HasPrefix(content, prefix) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: acknowledged as %q, want exactly one %q", name, got, prefix)
			}
		}
	}
}

// tarGzMember is the fixture archive's only member: the whitespace in its NAME
// is a file-list finding and the keyword in its BODY a member-pass one, so a
// pass that opens the archive against the refusal leaves a visible trace.
const tarGzMember = "notes file.txt"

// tarGzFixture writes a VALID one-member .tar.gz. Valid on purpose: an archive
// refused on its SIZE has to be one both archive passes could otherwise walk -
// corrupt bytes would stop each of them for the wrong reason and prove nothing.
func tarGzFixture(t *testing.T) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data.tar.gz")
	testkit.WriteTarGz(t, path, testkit.Member{tarGzMember, "a password inside"})
	return model.ToFile(path, "data.tar.gz", -1, "")
}

// TestOverCapTarGzRefusedByBothArchivePasses pins the refusal end to end: a
// .tar.gz over maxSizeTarGz is opened by NEITHER archive pass - its member
// list costs a decompression - so its member draws no finding and its bytes no
// diagnostic, and one note says so, whether a content scan or only the name
// checks were scheduled.
func TestOverCapTarGzRefusedByBothArchivePasses(t *testing.T) {
	cases := []struct {
		name  string
		scope []string
	}{
		{name: "a member rule admits the container"}, // the keyword check's own scopes: file and archive-member
		{name: "the only keyword rule is file-scoped", scope: []string{"file"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			archive := tarGzFixture(t)
			cfg := planConfig([]config.RuleSpec{{
				Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true, Scope: tc.scope,
				Params: []map[string]interface{}{
					{"keywords": []string{"password"}, "info": "found"},
				},
			}})
			cfg.General.MaxSizeTarGz = 1
			plan := compilePlan(t, cfg)

			messages, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

			var got, opened []model.Message
			for _, m := range messages {
				src, ok := m.Source.(model.File)
				if !ok || src.Path != archive.Path {
					continue
				}
				// A member carries the ARCHIVE's path under its own name, so
				// anything filed under the member name is a walk that happened.
				if src.Name == tarGzMember {
					opened = append(opened, m)
					continue
				}
				got = append(got, m)
			}
			if len(opened) > 0 {
				t.Errorf("neither archive pass may open it, yet its member drew findings: %v", opened)
			}
			for _, d := range diags {
				if strings.Contains(d.Message, archive.Name) {
					t.Errorf("neither archive pass may read it, yet a diagnostic reports on it: %s", d.Message)
				}
			}
			want := []string{"ArchiveTotals: Skipped archive checks (member-name checks and content scan): the tar.gz archives of this package exceed maxSizeTarGz (1 bytes) in total."}
			var notes []string
			for _, m := range got {
				if !m.Skipped {
					t.Errorf("the refusal must be a skip acknowledgement carrying its reason: %+v", m)
				}
				notes = append(notes, m.TestName+": "+m.Content)
			}
			if !slices.Equal(notes, want) {
				t.Errorf("acknowledgements are\n %q\nwant %q", notes, want)
			}
		})
	}
}

// TestArchiveTotals pins the package totals: per type, first fit in RelPath
// order, a stat error counting 0; only archives with content work count, a
// tar.gz also with name checks alone.
func TestArchiveTotals(t *testing.T) {
	dir := t.TempDir()
	file := func(name string, size int) model.File {
		path := filepath.Join(dir, name)
		testkit.WriteFile(t, path, bytes.Repeat([]byte("x"), size))
		return model.ToFile(path, name, -1, "")
	}
	// c.zip is listed first but sorts after a and b; d.zip still fits after it.
	files := []model.File{file("c.zip", 6), file("a.zip", 6), file("b.zip", 3), file("d.zip", 1), file("e.7z", 6),
		file("f.tar.gz", 11), file("g.tar", 4), file("big.txt", 20), model.ToFile(filepath.Join(dir, "gone.zip"), "gone.zip", 0, "")}
	lim := config.Limits{MaxSizeZip: 10, MaxSize7z: 5, MaxSizeTar: 3, MaxSizeTarGz: 10}
	plan := compilePlan(t, fusedWalkConfig())
	list, members := plan.scope(ScopeArchiveFileList), plan.scope(ScopeArchiveMember)
	refusedNotes := func(notes []model.Message, refused map[string]bool) []string {
		var got []string
		for _, n := range notes {
			src := n.Source.(model.File)
			if !refused[src.Path] || n.TestName != "ArchiveTotals" {
				t.Errorf("note %+v does not match the verdicts %v", n, refused)
			}
			got = append(got, src.Name+": "+strings.SplitN(n.Content, " exceed ", 2)[1])
		}
		if len(refused) != len(got) {
			t.Errorf("%d verdicts, %d notes", len(refused), len(got))
		}
		return got
	}

	want := []string{"c.zip: maxSizeZip (10 bytes) in total; member names were checked.", "e.7z: maxSize7z (5 bytes) in total; member names were checked.",
		"f.tar.gz: maxSizeTarGz (10 bytes) in total.", "g.tar: maxSizeTar (3 bytes) in total; member names were checked."}
	if got := refusedNotes(archiveTotals(lim, nil, list, members, files)); !slices.Equal(got, want) {
		t.Errorf("refused %q, want %q", got, want)
	}
	noNames := []string{"c.zip: maxSizeZip (10 bytes) in total.", "e.7z: maxSize7z (5 bytes) in total.", want[2], "g.tar: maxSizeTar (3 bytes) in total."}
	if got := refusedNotes(archiveTotals(lim, nil, nil, members, files)); !slices.Equal(got, noNames) {
		t.Errorf("no name checks: refused %q, want %q", got, noNames)
	}
	if got := refusedNotes(archiveTotals(lim, nil, list, nil, files)); !slices.Equal(got, want[2:3]) {
		t.Errorf("name checks alone: refused %q, want %q", got, want[2:3])
	}
	if got := refusedNotes(archiveTotals(lim, nil, nil, nil, files)); got != nil {
		t.Errorf("nothing scheduled: refused %q, want none", got)
	}
	// Equal RelPaths: the Path decides, whatever the input order.
	dup := func(name string) model.File { f := file(name, 6); f.RelPath = "dup.zip"; return f }
	if _, refused := archiveTotals(lim, nil, nil, members, []model.File{dup("y.zip"), dup("x.zip")}); len(refused) != 1 || !refused[filepath.Join(dir, "y.zip")] {
		t.Errorf("equal RelPaths: refused %v, want only y.zip", refused)
	}
}

// fusedWalkConfig is the one-rule config the fused-walk tests run: a keyword the
// fixture members carry, over the check's own scopes (file and archive-member),
// so a member-scope entry admits the container and the content walk happens.
func fusedWalkConfig() config.Config {
	return planConfig([]config.RuleSpec{{
		Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true,
		Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "found"},
		},
	}})
}

// runPipeline runs the whole pipeline over files and reports its messages
// together with the number of tar.gz streams it decompressed. The counter is
// process-wide, so the DELTA is what one run is worth - and that delta is the
// single-walk contract: an under-cap .tar.gz costs one decompression, whichever
// archive scopes are scheduled over it.
func runPipeline(t *testing.T, cfg config.Config, files []model.File) ([]model.Message, int64) {
	t.Helper()
	plan := compilePlan(t, cfg)

	before := parsers.TarGzStreamOpens()
	messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, files, nil)
	opens := parsers.TarGzStreamOpens() - before
	return messages, opens
}

// TestAtCapTarGzWalkedOnce is the other side of the refusal: at (not over) the
// cap the same .tar.gz is walked for both archive scopes - the name checks see
// its member list, the content scan its member bodies - off ONE decompression of
// its stream, and nothing about it is acknowledged as skipped.
func TestAtCapTarGzWalkedOnce(t *testing.T) {
	archive := tarGzFixture(t)
	info, err := os.Stat(archive.Path)
	if err != nil {
		t.Fatalf("stat fixture: %v", err)
	}

	cfg := fusedWalkConfig()
	// At exactly the package total the archive is still walked; maxFileSize
	// binds its member, not the container.
	cfg.General.MaxSizeTarGz, cfg.General.MaxFileSize = info.Size(), int64(len("a password inside"))

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	found := map[string]int{}
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		if m.Skipped {
			t.Errorf("an archive under the cap must not be acknowledged as skipped: %q", m.Content)
			continue
		}
		if src.Name == tarGzMember {
			found[m.TestName]++
		}
	}
	// The whitespace in the member name is a file-list finding, the keyword in
	// its body a member-scope one - both off the single walk that produced them.
	if found["HasNoWhiteSpace"] != 1 {
		t.Errorf("expected the member name to be checked once, got %d findings: %v", found["HasNoWhiteSpace"], found)
	}
	if found["IsFreeOfKeywords"] != 1 {
		t.Errorf("expected the member body to be scanned once, got %d findings: %v", found["IsFreeOfKeywords"], found)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want exactly 1", opens)
	}
}

// TestUnderCapTarGzWithoutContentScanIsListedOnce is the fused walk's other
// branch: with no member-scope entry admitting the container there is no content
// walk to ride, so the member names come from the plain listing instead - still
// one decompression, and still the file-list findings.
func TestUnderCapTarGzWithoutContentScanIsListedOnce(t *testing.T) {
	cfg := fusedWalkConfig()
	cfg.Rules[0].Scope = []string{"file"}

	messages, opens := runPipeline(t, cfg, []model.File{tarGzFixture(t)})

	names := 0
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok || src.Name != tarGzMember {
			continue
		}
		switch m.TestName {
		case "HasNoWhiteSpace":
			names++
		case "IsFreeOfKeywords":
			t.Errorf("the only keyword rule is file-scoped, so no member body may be scanned: %q", m.Content)
		}
	}
	if names != 1 {
		t.Errorf("expected the member name to be checked once, got %d findings", names)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want exactly 1", opens)
	}
}

// tarGzTree writes a .tar.gz holding dirs directory entries in front of members
// regular members, each carrying the keyword. The two kinds count differently
// against the archive member cap - the name collector counts every HEADER it
// passes, the content walk only the members it would unpack - which is what lets
// a test truncate the member list without stopping the content scan. Every name
// holds a space, so an unbusted list draws one whitespace finding per entry.
func tarGzTree(t *testing.T, dirs, members int) model.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tree.tar.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create tar.gz: %v", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for i := range dirs {
		header := &tar.Header{Name: fmt.Sprintf("dir %d/", i), Mode: 0o700, Typeflag: tar.TypeDir}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write directory header: %v", err)
		}
	}
	body := []byte("a password inside")
	for i := range members {
		header := &tar.Header{Name: fmt.Sprintf("notes %d.txt", i), Mode: 0o600, Size: int64(len(body))}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("write member header: %v", err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatalf("write member: %v", err)
		}
	}
	for _, closer := range []io.Closer{tw, gz, f} {
		if err := closer.Close(); err != nil {
			t.Fatalf("close tar.gz: %v", err)
		}
	}
	return model.ToFile(path, "tree.tar.gz", -1, "")
}

// TestFusedWalkStoppedByUnpackLimitChecksNamesSoFar: a tar.gz walk the unpack
// limit stops part-way has seen the names before that point. They are checked,
// one note says the rest were not, and the archive is decompressed ONCE - no
// listing walk runs to find the names the content walk never reached.
func TestFusedWalkStoppedByUnpackLimitChecksNamesSoFar(t *testing.T) {
	const members = 20
	archive := tarGzTree(t, 0, members)

	cfg := fusedWalkConfig()
	// Each member costs ~1 KiB of tar stream: the 4 KiB limit stops the walk
	// after a few of them.
	cfg.General.MaxUnpackedSize = 4096
	cfg.General.MaxFileSize = 1024

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	names := 0
	var notes []string
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Skipped && src.Name == archive.Name:
			notes = append(notes, m.TestName+": "+m.Content)
		case m.TestName == "HasNoWhiteSpace":
			names++
		}
	}
	if names == 0 || names >= members {
		t.Errorf("the names before the stop must be checked and none after it, got %d of %d", names, members)
	}
	want := []string{
		"IsFreeOfKeywords: Stopped content scan of archive: unpacked data exceeds maxUnpackedSize (4096 bytes); the remaining members were not scanned.",
		"ArchiveFileList: Stopped name checks of archive members: unpacking stopped before the end of the archive; the names after that point were not checked.",
	}
	if !slices.Equal(notes, want) {
		t.Errorf("notes\n %q\nwant %q", notes, want)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want 1", opens)
	}
}

// partialWalk is a member check that fills the fused walk's name collector with
// one member and stops there, as a walk stopped early does, then calls stop.
func partialWalk(stop func(model.File) []model.Message) PlanEntry {
	return mockEntry("partial", func(file model.File) []model.Message {
		if names := file.MemberNames; names != nil && names.BeginFill() {
			names.Note(model.NewMember(model.File{Path: file.Path, Name: file.Name}, "seen member.txt", 1))
		}
		return stop(file)
	})
}

// TestFusedWalkStoppedEarlyNote pins the names a walk stopped early saw: they
// are checked with one note, transient when the walk met a read a retry may
// clear (the result must not be cached), and on a cancelled run neither the
// names nor the note.
func TestFusedWalkStoppedEarlyNote(t *testing.T) {
	archive := model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", IsArchive: true}
	names := mockEntry("names", func(file model.File) []model.Message {
		return []model.Message{{Content: "name checked", Source: file}}
	})
	const stopped = "Stopped name checks of archive members: unpacking stopped before the end of the archive; the names after that point were not checked."
	for _, tc := range []struct {
		name      string
		transient bool
		cancel    bool
	}{{name: "cached"}, {name: "transient", transient: true}, {name: "cancelled", cancel: true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			member := partialWalk(func(file model.File) []model.Message {
				if tc.cancel {
					cancel()
				}
				if tc.transient {
					skip := model.Skip(file, "Skipped content scan of archive: archive could not be read.")
					skip.Transient = true
					return []model.Message{skip}
				}
				return nil
			})
			sink := &diagSink{logger: &model.Logger{}}
			var got []string
			for _, m := range streamListArchiveChecks(ctx, sink, limitsOf(config.Config{}), []PlanEntry{names}, []PlanEntry{member}, archive) {
				if m.TestName == "names" || m.TestName == "ArchiveFileList" {
					got = append(got, fmt.Sprintf("%s: %s (transient %v)", m.TestName, m.Content, m.Transient))
				}
			}
			want := []string{"names: name checked (transient false)", fmt.Sprintf("ArchiveFileList: %s (transient %v)", stopped, tc.transient)}
			if tc.cancel {
				want = nil
			}
			if !slices.Equal(got, want) {
				t.Errorf("got\n %q\nwant %q", got, want)
			}
		})
	}
}

// TestFusedWalkTruncatedMemberListChecksTheFirstNames: the fused walk's member
// list is bounded like the file-list pass's: past the bound it keeps the first
// names. The content scan still delivers - it counts unpack candidates, not
// headers - the first names are checked, one note says the rest were not, and
// the archive is not decompressed a second time to list it.
func TestFusedWalkTruncatedMemberListChecksTheFirstNames(t *testing.T) {
	const memberCap = 4
	// Five headers over the cap, two unpack candidates under it.
	archive := tarGzTree(t, 3, 2)

	cfg := fusedWalkConfig()
	cfg.General.MaxArchiveMemberCount = memberCap

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	content, names := 0, 0
	var skips []model.Message
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		switch {
		case m.Skipped && src.Name == archive.Name:
			skips = append(skips, m)
		case m.TestName == "IsFreeOfKeywords" && src.ArchiveName != "":
			content++
		case m.TestName == "HasNoWhiteSpace":
			names++
		}
	}
	if content != 2 {
		t.Errorf("the content walk counts unpack candidates, so both members must still be scanned, got %d findings", content)
	}
	// The first four headers: three folders and one member, every name with a
	// space in it.
	if names != memberCap {
		t.Errorf("the first %d names must be checked, got %d findings", memberCap, names)
	}
	if len(skips) != 1 {
		t.Fatalf("a partial member list is acknowledged exactly once, got %d: %v", len(skips), skips)
	}
	want := fmt.Sprintf("Stopped name checks of archive members: member count exceeds maximum (%d); the names after that point were not checked.", memberCap)
	if skips[0].Content != want {
		t.Errorf("the acknowledgement is\n %q\nwant %q", skips[0].Content, want)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want 1: no second walk to list it", opens)
	}
}

// TestFusedWalkWithoutFileListRulesIsNeverListed: with the file-list scope empty
// there is nothing to run over a member list, so dispatch collects none and
// falls back to no listing walk either - and an archive whose member list would
// bust the walk bounds draws no acknowledgement for a list nobody asked for. Its
// content scan is untouched by any of that.
func TestFusedWalkWithoutFileListRulesIsNeverListed(t *testing.T) {
	// Five headers past a cap of four: a listing walk taken here would truncate,
	// and so announce itself.
	archive := tarGzTree(t, 3, 2)

	// One member-scope rule; every check that reads an archive's member NAMES is
	// switched off, which is what leaves the file-list scope empty.
	cfg := planConfig([]config.RuleSpec{
		{
			Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true, Scope: []string{"archive-member"},
			Params: []map[string]interface{}{
				{"keywords": []string{"password"}, "info": "found"},
			},
		},
		{Name: "names", Check: "IsValidName", Enabled: false},
		{Name: "ascii", Check: "HasOnlyASCII", Enabled: false},
		{Name: "whitespace", Check: "HasNoWhiteSpace", Enabled: false},
		{Name: "special-chars", Check: "HasFileNameSpecialChars", Enabled: false},
		{Name: "name-length", Check: "IsFileNameTooLong", Enabled: false},
	})
	cfg.General.MaxArchiveMemberCount = 4
	if entries := compilePlan(t, cfg).scope(ScopeArchiveFileList); len(entries) != 0 {
		t.Fatalf("the fixture must leave the file-list scope empty, got %d entries", len(entries))
	}

	messages, opens := runPipeline(t, cfg, []model.File{archive})

	content := 0
	for _, m := range messages {
		if m.TestName == "ArchiveFileList" {
			t.Errorf("nothing was scheduled over the member list, so nothing may be reported about it: %q", m.Content)
		}
		if src, ok := m.Source.(model.File); ok && m.TestName == "IsFreeOfKeywords" && src.ArchiveName != "" {
			content++
		}
	}
	if content != 2 {
		t.Errorf("the content scan is unaffected: %d member findings, want 2", content)
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want exactly 1", opens)
	}
}

// TestFusedWalkKeepsTheArchiveDisplayName: the content walk labels its members
// with the archive File's Name, the file-list reader with its DISPLAY name - two
// different strings for a CKAN resource, and the display name is what every
// finding of an archive member has always carried.
func TestFusedWalkKeepsTheArchiveDisplayName(t *testing.T) {
	const display = "Field notes 2026"
	path := filepath.Join(t.TempDir(), "data.tar.gz")
	testkit.WriteTarGz(t, path, testkit.Member{tarGzMember, "a password inside"})
	archive := model.ToFileWithDisplay(path, "data.tar.gz", display, -1, "", "")

	messages, opens := runPipeline(t, fusedWalkConfig(), []model.File{archive})

	labels := map[string][]string{}
	for _, m := range messages {
		if src, ok := m.Source.(model.File); ok && src.Name == tarGzMember {
			labels[m.TestName] = append(labels[m.TestName], src.ArchiveName)
		}
	}
	for _, testName := range []string{"HasNoWhiteSpace", "IsFreeOfKeywords"} {
		got := labels[testName]
		if len(got) != 1 {
			t.Errorf("%s: %d member findings, want 1: %v", testName, len(got), got)
			continue
		}
		if got[0] != display {
			t.Errorf("%s: the member finding names archive %q, want the display name %q", testName, got[0], display)
		}
	}
	if opens != 1 {
		t.Errorf("the archive's stream was decompressed %d times, want exactly 1", opens)
	}
}

// TestFusedWalkDropsTheNameCollector pins the retention contract where it can
// actually fire: a member-scope check that sources a message at the File it was
// handed - which is how the content gate acknowledges an oversized archive - must
// not carry dispatch's name collector out on it.
func TestFusedWalkDropsTheNameCollector(t *testing.T) {
	echo := mockEntry("echoesItsFile", func(file model.File) []model.Message {
		return []model.Message{{Content: "sourced at the file it was handed", Source: file}}
	})

	// A file-list entry beside it, or dispatch hands out no collector at all and
	// there is nothing for the check to carry away.
	cfg := planConfig(nil)
	plan := compilePlan(t, cfg)
	messages := streamListArchiveChecks(context.Background(), &diagSink{}, limitsOf(cfg),
		plan.scope(ScopeArchiveFileList), []PlanEntry{echo}, tarGzFixture(t))

	echoed := 0
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok || m.TestName != "echoesItsFile" {
			continue
		}
		echoed++
		if src.MemberNames != nil {
			t.Errorf("the member-name collector left dispatch on a finding: %+v", m)
		}
	}
	if echoed != 1 {
		t.Fatalf("expected the mock check's one message, got %d: %v", echoed, messages)
	}
}

// TestFusedWalkSecondMemberCheckListsSeparately: the collector rides ONE content
// walk, so a second member-scope check means no collector at all. Both checks
// then scan the archive exactly as they did before the fusion, the member names
// come from the listing walk beside them - two decompressions, correct output -
// and nothing is acknowledged as unlistable.
func TestFusedWalkSecondMemberCheckListsSeparately(t *testing.T) {
	cfg := fusedWalkConfig()
	plan := compilePlan(t, cfg)
	keywords := planEntry(t, plan, "IsFreeOfKeywords", ScopeArchiveMember)
	echo := mockEntry("echoesItsFile", func(model.File) []model.Message {
		return []model.Message{{Content: "the second member check ran"}}
	})

	before := parsers.TarGzStreamOpens()
	messages := streamListArchiveChecks(context.Background(), &diagSink{}, limitsOf(cfg),
		plan.scope(ScopeArchiveFileList), []PlanEntry{keywords, echo}, tarGzFixture(t))
	opens := parsers.TarGzStreamOpens() - before

	found := map[string]int{}
	for _, m := range messages {
		if m.Skipped {
			t.Errorf("a listable archive must not be acknowledged as skipped: %q", m.Content)
		}
		found[m.TestName]++
	}
	for _, testName := range []string{"IsFreeOfKeywords", "echoesItsFile", "HasNoWhiteSpace"} {
		if found[testName] != 1 {
			t.Errorf("%s: %d findings, want 1: %v", testName, found[testName], found)
		}
	}
	if opens != 2 {
		t.Errorf("the archive's stream was decompressed %d times, want 2 (the content walk and the listing walk)", opens)
	}
}

// TestFusedWalkUnopenedArchiveStillGetsListed: a .tar.gz the content check never
// got into - garbage where its gzip stream should be - leaves the collector
// unclaimed, which says nothing about the archive's members. The listing attempt
// the file-list pass would have made is still owed, and it fails on the same
// bytes: a diagnostic.
func TestFusedWalkUnopenedArchiveStillGetsListed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.tar.gz")
	testkit.WriteFile(t, path, []byte("not a gzip stream at all"))
	archive := model.ToFile(path, "data.tar.gz", -1, "")

	cfg := fusedWalkConfig()
	plan := compilePlan(t, cfg)
	messages, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok {
			continue
		}
		if src.ArchiveName != "" {
			t.Errorf("an unreadable archive has no members to report on: %+v", m)
		}
	}
	reported := false
	for _, d := range diags {
		if strings.Contains(d.Message, archive.Name) {
			reported = true
		}
	}
	if !reported {
		t.Errorf("the failed listing must be reported as a diagnostic, got %v", diags)
	}
}

// TestUnreadableArchiveAcknowledgedOncePerPass: an archive whose file cannot be
// read is acknowledged once by the content scan and once by the name checks,
// both uncached - through the plain zip passes and the fused tar.gz walk alike.
// One the parsers cannot parse - a zip, a tar.gz with a broken gzip header, a
// 7z - is acknowledged the same way, cached and worded as corrupt.
func TestUnreadableArchiveAcknowledgedOncePerPass(t *testing.T) {
	tests := []struct {
		name     string
		corrupt  bool // readable garbage instead of a locked fixture
		wantAcks int
	}{
		{"test.zip", false, 1},
		{"test.tar.gz", false, 1},
		{"test.zip", true, 1},
		{"test.tar.gz", true, 1},
		{"test.7z", true, 1},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s corrupt=%v", tt.name, tt.corrupt), func(t *testing.T) {
			if !tt.corrupt && os.Geteuid() == 0 {
				t.Skip("chmod 0 does not block root")
			}
			path := filepath.Join(t.TempDir(), tt.name)
			data := []byte("not an archive")
			if !tt.corrupt {
				fixture, err := os.ReadFile(filepath.Join("../testdata/archives", tt.name))
				if err != nil {
					t.Fatal(err)
				}
				data = fixture
			}
			testkit.WriteFile(t, path, data)
			if !tt.corrupt {
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}
			archive := model.ToFile(path, tt.name, -1, "")

			cfg := fusedWalkConfig()
			plan := compilePlan(t, cfg)
			messages, _, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

			reason := "archive could not be read."
			if tt.corrupt {
				reason = "archive is corrupt or not a valid archive."
			}
			wantContent := map[string]string{
				"IsFreeOfKeywords": "Skipped content scan of archive: " + reason,
				"ArchiveFileList":  "Skipped name checks of archive members: " + reason,
			}
			acks := map[string]int{}
			for _, m := range messages {
				if !m.Skipped {
					continue
				}
				if m.Transient == tt.corrupt {
					t.Errorf("Transient = %v, want %v (only a read failure stays uncached): %+v", m.Transient, !tt.corrupt, m)
				}
				if m.Content != wantContent[m.TestName] {
					t.Errorf("%s ack = %q, want %q", m.TestName, m.Content, wantContent[m.TestName])
				}
				acks[m.TestName]++
			}
			if acks["IsFreeOfKeywords"] != tt.wantAcks || acks["ArchiveFileList"] != tt.wantAcks || len(acks) > 2 {
				t.Errorf("want %d content and %d name-list ack, got %v", tt.wantAcks, tt.wantAcks, acks)
			}
		})
	}
}

// TestMissingBareGzipAcknowledgedOnce: a .gz the archive pass does not handle is
// acknowledged by the file-scope content scan alone, not once per pass.
func TestMissingBareGzipAcknowledgedOnce(t *testing.T) {
	archive := model.ToFile(filepath.Join(t.TempDir(), "data.csv.gz"), "data.csv.gz", -1, "")

	messages, _ := runPipeline(t, fusedWalkConfig(), []model.File{archive})

	var acks []model.Message
	for _, m := range messages {
		if m.Skipped {
			acks = append(acks, m)
		}
	}
	if len(acks) != 1 || !acks[0].Transient || acks[0].Content != "Skipped content scan of file: file could not be read." {
		t.Errorf("want one transient file read skip ack, got %+v", acks)
	}
}

// TestBareGzipIsNoArchiveForTheArchivePasses: a readable .gz that is not a
// tar.gz is no format the archive walk opens, so neither archive pass nor the
// secrets scan walks it and no "Unsupported archive type" warning is raised.
func TestBareGzipIsNoArchiveForTheArchivePasses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.csv.gz")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte("a,b\n1,2\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := withSecretsRule(t, fusedWalkConfig())
	cfg.Rules = append(cfg.Rules, config.RuleSpec{Name: "member-names", Check: "HasOnlyASCII", Scope: []string{"archive-file-list"}, Enabled: true})
	plan := compilePlan(t, cfg)

	_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{model.ToFile(path, "data.csv.gz", -1, "")}, nil)

	for _, d := range diags {
		if strings.Contains(d.Message, "archive") {
			t.Errorf("unexpected archive diagnostic for a bare .gz: %+v", d)
		}
	}
}

// TestFusedWalkRunsSeveralArchivesOnThePool: two stream-list archives are two
// items of the archive-member pool, which is the phase's parallel branch. Each
// archive keeps its own member-name finding, its own member-body finding and its
// own single decompression - a walk that ran on the wrong archive, or an item
// the pool never picked up, shows up as a missing finding or a missing open.
func TestFusedWalkRunsSeveralArchivesOnThePool(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		t.Skip("the phase takes its sequential branch on one processor, so the pool is never reached")
	}
	dir := t.TempDir()
	names := []string{"one.tar.gz", "two.tar.gz"}
	var files []model.File
	for _, name := range names {
		path := filepath.Join(dir, name)
		testkit.WriteTarGz(t, path, testkit.Member{tarGzMember, "a password inside"})
		files = append(files, model.ToFile(path, name, -1, ""))
	}

	messages, opens := runPipeline(t, fusedWalkConfig(), files)

	found := map[string]map[string]int{}
	for _, m := range messages {
		src, ok := m.Source.(model.File)
		if !ok || src.Name != tarGzMember {
			continue
		}
		if found[src.ArchiveName] == nil {
			found[src.ArchiveName] = map[string]int{}
		}
		found[src.ArchiveName][m.TestName]++
	}
	for _, name := range names {
		if found[name]["HasNoWhiteSpace"] != 1 {
			t.Errorf("%s: %d member-name findings, want 1: %v", name, found[name]["HasNoWhiteSpace"], found[name])
		}
		if found[name]["IsFreeOfKeywords"] != 1 {
			t.Errorf("%s: %d member-body findings, want 1: %v", name, found[name]["IsFreeOfKeywords"], found[name])
		}
	}
	if opens != 2 {
		t.Errorf("the two archives' streams were decompressed %d times, want exactly 2", opens)
	}
}

// TestOverCapTarGzJudgesNoFileListRule pins the bookkeeping half of the
// refusal: a member list that was never walked proves nothing about the rules
// that would have selected over it, so none of them may be marked alive or
// dead. The rule matches no member of anything, so the run that DOES walk an
// archive is the control - without it, a silent scope and a silent rule name
// look the same. The bookkeeping is per scope, not per archive: a walked
// archive beside a refused one still marks the scope exercised, so a rule whose
// only match sat inside the refused archive can still be reported dead - that
// is accepted, the report is advisory.
func TestOverCapTarGzJudgesNoFileListRule(t *testing.T) {
	cfg := planConfig(nil)
	cfg.Rules = []config.RuleSpec{asciiRule("list-dead", []string{"archive-file-list"}, "zzz-no-such-member")}
	cfg.General.MaxSizeTarGz, cfg.General.MaxSizeZip = 1, 1
	plan := compilePlan(t, cfg)

	run := func(file model.File) []model.Diagnostic {
		_, diags, _ := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{file}, nil)
		return diags
	}

	// The refused archive leaves the scope unexercised: no verdict on its rules.
	assertRuleDiags(t, run(tarGzFixture(t)), model.DiagWarning, 0, "list-dead")
	// A zip over its total is still listed - and the very same rule is then reported dead.
	zip := model.ToFile(buildNamedZip(t, []string{"alpha.txt"}), "data.zip", -1, "")
	assertRuleDiags(t, run(zip), model.DiagWarning, 1, "list-dead")
}

// TestCheapListArchiveFeedsPDFFilesOnlyForFileListEntries: the cheap listing of
// a zip has one observable outside its own findings, the pdf_files report - an
// archive's PDF members reach it from that walk alone. With one file-list entry
// the member row is there, with none it is not.
func TestCheapListArchiveFeedsPDFFilesOnlyForFileListEntries(t *testing.T) {
	// The PDF list classifies by name, so the member only has to be NAMED like a
	// PDF - buildNamedZip's one-byte bodies are what it holds.
	const member = "inner.pdf"
	archive := model.ToFile(buildNamedZip(t, []string{member}), "bundle.zip", -1, "")

	// The checks that read an archive's member NAMES: switching all of them off
	// is what empties the file-list scope, one of them back on is what fills it.
	fileListChecks := []string{"IsValidName", "HasOnlyASCII", "HasNoWhiteSpace", "HasFileNameSpecialChars", "IsFileNameTooLong"}

	// The loop variable is the one name check left on, empty for none.
	for _, enabled := range []string{"", "HasNoWhiteSpace"} {
		name, wantEntries := "no list entries", 0
		if enabled != "" {
			name, wantEntries = "one list entry", 1
		}
		wantTracked := enabled != ""
		t.Run(name, func(t *testing.T) {
			// The keyword check is declared off, so nothing content-scans the
			// archive either and the listing walk is the only way to its members.
			cfg := planConfig([]config.RuleSpec{{Name: "keywords", Check: "IsFreeOfKeywords", Enabled: false}})
			for _, check := range fileListChecks {
				cfg.Rules = append(cfg.Rules, config.RuleSpec{Name: check, Check: check, Enabled: check == enabled})
			}
			plan := compilePlan(t, cfg)
			if got := len(plan.scope(ScopeArchiveFileList)); got != wantEntries {
				t.Fatalf("the fixture must leave %d file-list entries, got %d", wantEntries, got)
			}

			_, _, tracked := applyAllChecks(context.Background(), &model.Logger{}, plan, []model.File{archive}, nil)

			got := slices.ContainsFunc(tracked, func(f model.File) bool {
				return f.ArchiveName == archive.Name && f.Name == member
			})
			if got != wantTracked {
				t.Errorf("pdf_files holds %s > %s: %v, want %v (report: %+v)", archive.Name, member, got, wantTracked, tracked)
			}
		})
	}
}

// TestBenchFixturesCompile keeps the benchmark fixtures in the normal suite's
// reach: nothing else runs them, so a fixture Compile refuses would surface
// only on the day someone takes a measurement - and the measurements rest on
// exactly these configs. It pins that each still compiles, nothing about the
// plan they compile to.
func TestBenchFixturesCompile(t *testing.T) {
	fixtures := map[string]func() config.Config{
		"benchFilterConfig":         benchFilterConfig,
		"benchUnfilteredConfig":     benchUnfilteredConfig,
		"benchPipelineConfig":       benchPipelineConfig,
		"benchPipelineNoListConfig": benchPipelineNoListConfig,
	}
	for name, fixture := range fixtures {
		t.Run(name, func(t *testing.T) {
			compilePlan(t, fixture())
		})
	}
}
