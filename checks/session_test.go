package checks_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// The lifetime tests run whole analyses through checks.Run with the
// in-process fake scanner and $TMPDIR in the test's own directory, and assert
// that no pc-secrets-* directory is left behind, whatever ended the run.

// lifetimeRun is one analysis set up for a lifetime test.
type lifetimeRun struct {
	tmp   string // $TMPDIR for the run
	cfg   config.Config
	plan  *checks.Plan
	files []model.File
}

// newLifetimeRun compiles secretsRules (none: the secrets check off) with the
// fake scanner, whose runs call onScan, over a plain file and a zip whose
// member the secrets scan copies to its temp directory.
func newLifetimeRun(t *testing.T, secretsRules int, onScan func(ctx context.Context, dir string)) lifetimeRun {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	data := t.TempDir()
	plain := filepath.Join(data, "plain.txt")
	testkit.WriteFile(t, plain, []byte("token = abc\n"))
	archive := filepath.Join(data, "data.zip")
	testkit.WriteZip(t, archive, testkit.Member{"inner.txt", "token = abc\n"})

	var rules []config.RuleSpec
	for i := range secretsRules {
		// Each its own maxFileSize, all above the files: Compile refuses
		// two rules that bind the same parameters.
		rules = append(rules, config.RuleSpec{
			Name: "secrets-" + string(rune('a'+i)), Check: "IsFreeOfSecrets", Enabled: true,
			Params: []map[string]interface{}{{"maxFileSize": int64(1<<20 + i)}},
		})
	}
	for _, name := range checks.AnchoredChecks() {
		rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: true})
	}
	cfg := config.Config{
		General: &config.GeneralConfig{
			MaxFileSize:     1 << 20,
			MaxUnpackedSize: 1 << 24,
		},
		Rules: rules,
	}
	plan, err := checks.Compile(&cfg, checks.SecretsRegistryForTest(onScan))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	files := []model.File{
		model.ToFile(plain, "", -1, ""),
		model.ToFile(archive, "", -1, ""),
	}
	return lifetimeRun{tmp: tmp, cfg: cfg, plan: plan, files: files}
}

func (r lifetimeRun) run(ctx context.Context, progress checks.ProgressCallback) []model.Message {
	return checks.Run(ctx, &model.Logger{}, r.plan, r.files, nil, progress).Messages
}

// spoolDirs returns the pc-secrets-* directories under tmp.
func spoolDirs(t *testing.T, tmp string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(tmp, "pc-secrets-*"))
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

// assertNoSpool fails when a pc-secrets-* directory is left under tmp.
func assertNoSpool(t *testing.T, tmp string) {
	t.Helper()
	if dirs := spoolDirs(t, tmp); len(dirs) != 0 {
		t.Errorf("temp copies left behind: %v", dirs)
	}
}

// copiesIn counts the copies in the one pc-secrets-* directory under tmp -
// its files; the scanner runs' folders are not counted - or returns -1 when
// there is not exactly one.
func copiesIn(t *testing.T, tmp string) int {
	t.Helper()
	dirs := spoolDirs(t, tmp)
	if len(dirs) != 1 {
		return -1
	}
	entries, err := os.ReadDir(dirs[0])
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			n++
		}
	}
	return n
}

// secretFindings counts the secrets scan's findings among messages.
func secretFindings(messages []model.Message) int {
	n := 0
	for _, m := range messages {
		if strings.HasPrefix(m.Content, "Possible secret") {
			n++
		}
	}
	return n
}

// TestSessionLifetimeNormalRun pins the normal end: the scanner sees the
// member's copy in the run's one directory, and the directory is gone when
// applyAllChecks returns.
func TestSessionLifetimeNormalRun(t *testing.T) {
	var copies []int
	var r lifetimeRun
	r = newLifetimeRun(t, 2, func(context.Context, string) {
		copies = append(copies, copiesIn(t, r.tmp))
	})
	messages := r.run(context.Background(), nil)
	if len(copies) != 2 || copies[0] != 1 || copies[1] != 1 {
		t.Errorf("want both rules' runs in one directory, holding the one copy; got %v", copies)
	}
	if got := secretFindings(messages); got != 4 {
		t.Errorf("want 2 findings per rule, got %d in %v", got, messages)
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionLifetimeCancelled pins a run cancelled mid-phase, with copies on
// disk: the directory goes with the run.
func TestSessionLifetimeCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	copies := -1
	var r lifetimeRun
	r = newLifetimeRun(t, 1, func(context.Context, string) {
		copies = copiesIn(t, r.tmp)
		cancel()
	})
	r.run(ctx, nil)
	if copies != 1 {
		t.Fatalf("the fixture must have a copy on disk when it cancels, got %d", copies)
	}
	assertNoSpool(t, r.tmp)
}

// TestSessionSecretsOffCreatesNothing pins that with no secrets rule a run
// creates no directory at any point.
func TestSessionSecretsOffCreatesNothing(t *testing.T) {
	r := newLifetimeRun(t, 0, nil)
	sess := r.plan.Begin(nil)
	assertNoSpool(t, r.tmp)
	sess.End()

	seen := false
	r.run(context.Background(), func(p model.Progress) {
		if p.Phase == model.PhaseFinalizing {
			seen = true
			assertNoSpool(t, r.tmp)
		}
	})
	if !seen {
		t.Fatal("no finalizing report")
	}
	assertNoSpool(t, r.tmp)
}

// countedRun runs secretsRules secrets rules and the anchored checks over one
// docx and one zip, and returns the run's counters: the extractions of
// top-level containers and the archive walks of all its checks.
func countedRun(t *testing.T, secretsRules int) (extractions, walks int64) {
	t.Helper()
	r := newLifetimeRun(t, secretsRules, nil)
	docx := filepath.Join(t.TempDir(), "notes.docx")
	testkit.WriteZip(t, docx, testkit.Member{"word/document.xml", `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>token = abc</w:t></w:r></w:p></w:body></w:document>`})
	r.files = []model.File{model.ToFile(docx, "", -1, ""), r.files[1]}
	var sess *checks.Session
	checks.OnBeginForTest(r.plan, func(s *checks.Session) { sess = s })
	r.run(context.Background(), nil)
	if sess == nil {
		t.Fatal("the run began no session")
	}
	return sess.CountsForTest()
}

// TestSessionCountsExtractions pins what the counters count: the keyword
// check extracts the docx and walks the zip once, for both secrets rules.
func TestSessionCountsExtractions(t *testing.T) {
	if e, w := countedRun(t, 2); e != 1 || w != 1 {
		t.Errorf("want 1 extraction and 1 walk, got %d and %d", e, w)
	}
}

// The shared-extraction tests run whole analyses through checks.Run with the
// in-process fake scanner, and compare the keyword and secrets checks with and
// without sharing the extraction.

const sharedDocument = `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>token = abc</w:t></w:r></w:p></w:body></w:document>`

// sharedFiles writes the package both content checks read: top-level containers,
// a plain file, a zip and a tar.gz with text, docx and oversized members. The
// keyword "token" is in each text.
func sharedFiles(t *testing.T) []model.File {
	t.Helper()
	dir := t.TempDir()
	docx := testkit.Zip(t, testkit.Member{"word/document.xml", sharedDocument})
	big := strings.Repeat("token ", 10000) // over sharedGeneral's maxFileSize
	var files []model.File
	write := func(name string, data []byte) {
		p := filepath.Join(dir, name)
		testkit.WriteFile(t, p, data)
		files = append(files, model.ToFile(p, "", -1, ""))
	}
	write("notes.docx", docx)
	write("broken.docx", testkit.Zip(t, testkit.Member{"word/document.xml", sharedDocument}, testkit.Member{"word/document.xml", sharedDocument}))
	write("scan.pdf", testkit.PDF("token = abc", "page two"))
	write("blank.pdf", testkit.PDF(""))
	write("plain.txt", []byte("token = abc\n"))
	write("data.zip", testkit.Zip(t, testkit.Member{"inner.txt", "token = abc\n"}, testkit.Member{"memo.docx", string(docx)}, testkit.Member{"big.txt", big}, testkit.Member{"last.txt", "token\n"}))
	write("tree.tar.gz", testkit.TarGz(t, testkit.Member{"a/inner.txt", "token = abc\n"}, testkit.Member{"a/memo.docx", string(docx)}, testkit.Member{"a/big.txt", big}))
	return files
}

// sharedGeneral bounds the run: a file or member over 32 KiB is skipped.
func sharedGeneral() *config.GeneralConfig {
	return &config.GeneralConfig{
		MaxFileSize:     32 << 10,
		MaxUnpackedSize: 1 << 20,
		MaxPDFFileSize:  1 << 20,
		MaxPDFPages:     10,
	}
}

// sharedOpts is one configuration of the two content checks.
type sharedOpts struct {
	keywords       bool     // the keyword rules are enabled (they are always declared)
	keywordInclude []string // the keyword rule's own selector, at file scope
	keywordMember  []string // when set, a second keyword rule at archive-member scope with this selector
	secrets        bool
	secretsExclude []string
	maxFileSize    int64 // the secrets rule's own size cap; 0 = none
	maxSizeZip     int64 // [general] maxSizeZip; 0 = default
}

func (o sharedOpts) String() string {
	return fmt.Sprintf("keywords=%v/%v/%v secrets=%v/%v/%d", o.keywords, o.keywordInclude, o.keywordMember, o.secrets, o.secretsExclude, o.maxFileSize)
}

func sharedConfig(o sharedOpts) config.Config {
	keywordParams := []map[string]interface{}{{"keywords": []string{"token"}, "info": "found"}}
	rules := []config.RuleSpec{{Name: "keywords", Check: "IsFreeOfKeywords", Enabled: o.keywords, Include: o.keywordInclude, Params: keywordParams}}
	if o.keywordMember != nil {
		rules[0].Scope = []string{"file"}
		rules = append(rules, config.RuleSpec{Name: "member-keywords", Check: "IsFreeOfKeywords", Enabled: o.keywords, Scope: []string{"archive-member"}, Include: o.keywordMember, Params: keywordParams})
	}
	if o.secrets {
		params := map[string]interface{}{}
		if o.maxFileSize > 0 {
			params["maxFileSize"] = o.maxFileSize
		}
		rules = append(rules, config.RuleSpec{Name: "secrets", Check: "IsFreeOfSecrets", Enabled: true, Exclude: o.secretsExclude, Params: []map[string]interface{}{params}})
	}
	rules = append(rules,
		config.RuleSpec{Name: "IsValidName", Check: "IsValidName", Enabled: true},
		config.RuleSpec{Name: "HasReadme", Check: "HasReadme", Enabled: true})
	general := sharedGeneral()
	general.MaxSizeZip = o.maxSizeZip
	return config.Config{General: general, Rules: rules}
}

// sharedResult is what one run reported, per check, and its counters.
type sharedResult struct {
	keywords, secrets, totals []string
	extractions, walks        int64
}

// render is one message as a comparable line: content, source, flags.
func render(m model.Message) string {
	src := "?"
	switch s := m.Source.(type) {
	case model.File:
		src = s.ArchiveName + ">" + s.Name
	case model.Repository:
		src = "repository"
	}
	return fmt.Sprintf("%s | %s | skipped=%v transient=%v rules=%v", m.Content, src, m.Kind != model.Finding, m.Transient, m.Rules)
}

// runShared runs the analysis of o over files.
func runShared(t *testing.T, o sharedOpts, files []model.File) sharedResult {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir())
	cfg := sharedConfig(o)
	plan, err := checks.Compile(&cfg, checks.SecretsRegistryForTest(nil))
	if err != nil {
		t.Fatalf("compile %v: %v", o, err)
	}
	var res sharedResult
	var sess *checks.Session
	checks.OnBeginForTest(plan, func(s *checks.Session) { sess = s })
	messages := checks.Run(context.Background(), &model.Logger{}, plan, files, nil, nil).Messages
	if sess == nil {
		t.Fatal("the run began no session")
	}
	res.extractions, res.walks = sess.CountsForTest()
	for _, m := range messages {
		switch m.TestName {
		case "IsFreeOfKeywords":
			res.keywords = append(res.keywords, render(m))
		case "IsFreeOfSecrets":
			res.secrets = append(res.secrets, render(m))
		case "":
			res.totals = append(res.totals, render(m))
		}
	}
	slices.Sort(res.keywords) // the file phase reports in completion order
	return res
}

// TestSharedArchiveWalks pins the archive half of the sharing: with the keyword check
// walking every member, each archive is walked once for both checks, and the
// secrets scan reports what it reports when it walks them itself.
func TestSharedArchiveWalks(t *testing.T) {
	files := sharedFiles(t)
	shared := runShared(t, sharedOpts{keywords: true, secrets: true}, files)
	alone := runShared(t, sharedOpts{secrets: true}, files)
	if !slices.Equal(shared.secrets, alone.secrets) {
		t.Errorf("secrets messages differ:\nshared: %q\nalone:  %q", shared.secrets, alone.secrets)
	}
	// data.zip, tree.tar.gz.
	if shared.walks != 2 || alone.walks != 2 {
		t.Errorf("want 2 walks with and without the keyword check, got %d and %d", shared.walks, alone.walks)
	}
	// A keyword member filter leaves the secrets scan its own walks.
	filtered := runShared(t, sharedOpts{keywords: true, keywordMember: []string{"inner"}, secrets: true}, files)
	if filtered.walks != 4 {
		t.Errorf("want 4 walks with a keyword member filter, got %d", filtered.walks)
	}
}

// TestSharedPackageTotals: a zip over maxSizeZip is walked by neither content
// check, with the keyword check or without, and one note says so.
func TestSharedPackageTotals(t *testing.T) {
	files := sharedFiles(t)
	for _, o := range []sharedOpts{{secrets: true, maxSizeZip: 1}, {keywords: true, secrets: true, maxSizeZip: 1}} {
		res := runShared(t, o, files)
		if res.walks != 1 || len(res.totals) != 1 || !strings.Contains(res.totals[0], "| >data.zip |") {
			t.Errorf("%v: want only tree.tar.gz walked and one note on data.zip, got %d walks, notes %q", o, res.walks, res.totals)
		}
		for _, line := range append(res.secrets, res.keywords...) {
			if strings.Contains(line, "data.zip>") || strings.Contains(line, "| repository | skipped=true") {
				t.Errorf("%v: the refused zip was scanned or got a note of its own: %s", o, line)
			}
		}
	}
}

// TestSharedSecretsFollowInputOrder pins the order of the secrets scan's findings:
// repository order, and an archive's members in walk order, however the keyword
// check's workers wrote the copies.
func TestSharedSecretsFollowInputOrder(t *testing.T) {
	files := sharedFiles(t)
	want := []string{">notes.docx", ">scan.pdf", ">plain.txt", "data.zip>inner.txt", "data.zip>memo.docx", "data.zip>last.txt", "tree.tar.gz>a/inner.txt", "tree.tar.gz>a/memo.docx"}
	for range 5 {
		var got []string
		for _, line := range runShared(t, sharedOpts{keywords: true, secrets: true}, files).secrets {
			if strings.HasPrefix(line, "Possible secret") {
				got = append(got, strings.Split(line, " | ")[1])
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("findings out of input order:\ngot  %q\nwant %q", got, want)
		}
	}
}

// TestSharedTopLevelText pins the top-level half of the sharing: with the
// keyword check on, it extracts each container once for both checks, and
// the secrets scan reports what it reports when it extracts them itself.
func TestSharedTopLevelText(t *testing.T) {
	files := sharedFiles(t)
	shared := runShared(t, sharedOpts{keywords: true, secrets: true}, files)
	alone := runShared(t, sharedOpts{secrets: true}, files)
	if !slices.Equal(shared.secrets, alone.secrets) {
		t.Errorf("secrets messages differ:\nshared: %q\nalone:  %q", shared.secrets, alone.secrets)
	}
	if len(shared.secrets) == 0 {
		t.Fatal("the fixture must give secrets messages")
	}
	// notes.docx, broken.docx, scan.pdf, blank.pdf.
	if shared.extractions != 4 || alone.extractions != 4 {
		t.Errorf("want 4 extractions with and without the keyword check, got %d and %d", shared.extractions, alone.extractions)
	}
}

// TestSharedInvariantMatrix runs every combination of the keyword check and the secrets
// scan, off, on or narrowed. Each check reports the same whatever the other does, and
// each container is extracted once per check that needs it, once in all when shared.
func TestSharedInvariantMatrix(t *testing.T) {
	files := sharedFiles(t)
	keywordVariants := []sharedOpts{
		{},
		{keywords: true},
		{keywords: true, keywordInclude: []string{`\.docx$`}}, // both of its scopes: no shared walk
		{keywords: true, keywordMember: []string{"inner"}},    // its member walk only: no shared walk
	}
	// scan.pdf (847 bytes) is over the cap; an archive container has none.
	secretsVariants := []sharedOpts{
		{},
		{secrets: true},
		{secrets: true, maxFileSize: 600},
		{secrets: true, secretsExclude: []string{"^blank", "^tree"}},
		{secrets: true, secretsExclude: []string{"^blank", "^tree"}, maxFileSize: 600},
	}
	// The containers extracted and the archives walked, per [keyword][secrets]
	// variant: the keyword check's own, and the secrets scan's for what it
	// reads and was not handed.
	wantCounts := [4][5][2]int64{
		{{0, 0}, {4, 2}, {3, 2}, {3, 1}, {2, 1}},
		{{0, 0}, {4, 2}, {4, 2}, {4, 3}, {4, 3}},
		{{0, 0}, {4, 4}, {3, 4}, {3, 3}, {2, 3}},
		{{0, 0}, {4, 4}, {4, 4}, {4, 3}, {4, 3}},
	}
	var results [4][5]sharedResult
	for ki, k := range keywordVariants {
		for si, sv := range secretsVariants {
			o := k
			o.secrets, o.secretsExclude, o.maxFileSize = sv.secrets, sv.secretsExclude, sv.maxFileSize
			res := runShared(t, o, files)
			results[ki][si] = res
			if got := [2]int64{res.extractions, res.walks}; got != wantCounts[ki][si] {
				t.Errorf("%v: want %d extractions and %d walks, got %d and %d", o, wantCounts[ki][si][0], wantCounts[ki][si][1], got[0], got[1])
			}
		}
	}
	for ki, k := range keywordVariants {
		base := results[ki][0].keywords
		if k.keywords && len(base) == 0 {
			t.Fatalf("%v: the fixture must give keyword messages", k)
		}
		for si := 1; si < len(secretsVariants); si++ {
			if got := results[ki][si].keywords; !slices.Equal(got, base) {
				t.Errorf("keyword messages of %v change with the secrets scan %v:\nwith:    %q\nwithout: %q", k, secretsVariants[si], got, base)
			}
		}
	}
	for si := 1; si < len(secretsVariants); si++ {
		base := results[0][si].secrets
		if len(base) == 0 {
			t.Fatalf("%v: the fixture must give secrets messages", secretsVariants[si])
		}
		for ki := 1; ki < len(keywordVariants); ki++ {
			if got := results[ki][si].secrets; !slices.Equal(got, base) {
				t.Errorf("secrets messages of %v change with the keyword check %v:\nshared: %q\nalone:  %q", secretsVariants[si], keywordVariants[ki], got, base)
			}
		}
	}
}

// TestSecretsRulesSeeOnlyTheirOwnFiles pins two secrets rules with selectors of their own:
// each scanner run's folder holds only what its rule selected, so no finding reaches
// a rule that did not select its file.
func TestSecretsRulesSeeOnlyTheirOwnFiles(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir := t.TempDir()
	docx := testkit.Zip(t, testkit.Member{"word/document.xml", sharedDocument})
	var files []model.File
	for _, p := range []string{"a", "b"} {
		write := func(name string, data []byte) {
			path := filepath.Join(dir, name)
			testkit.WriteFile(t, path, data)
			files = append(files, model.ToFile(path, "", -1, ""))
		}
		write(p+".txt", []byte("token = abc\n"))
		write(p+".docx", docx)
		write(p+".zip", testkit.Zip(t, testkit.Member{p + "-member.txt", "token = abc\n"}))
	}
	keywordParams := []map[string]interface{}{{"keywords": []string{"token"}, "info": "found"}}
	cfg := config.Config{General: sharedGeneral(), Rules: []config.RuleSpec{
		// The keyword check stages the docx text for both rules in the run's
		// one temp directory.
		{Name: "keywords", Check: "IsFreeOfKeywords", Enabled: true, Params: keywordParams},
		{Name: "secrets-a", Check: "IsFreeOfSecrets", Enabled: true, Subject: "name", Include: []string{"^a"}, Params: []map[string]interface{}{{"maxFileSize": int64(1 << 20)}}},
		{Name: "secrets-b", Check: "IsFreeOfSecrets", Enabled: true, Subject: "name", Include: []string{"^b"}, Params: []map[string]interface{}{{"maxFileSize": int64(1<<20 + 1)}}},
	}}
	for _, name := range checks.AnchoredChecks() {
		cfg.Rules = append(cfg.Rules, config.RuleSpec{Name: name, Check: name})
	}
	// The files each run's folder holds, by name: a symlink's target's, a
	// copy's without its number.
	var mu sync.Mutex
	var runs [][]string
	plan, err := checks.Compile(&cfg, checks.SecretsRegistryForTest(func(_ context.Context, folder string) {
		var names []string
		err := filepath.WalkDir(folder, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if p, err = filepath.EvalSymlinks(p); err != nil {
				return err
			}
			name := filepath.Base(p)
			if filepath.Dir(p) == folder {
				_, name, _ = strings.Cut(name, "_")
			}
			names = append(names, name)
			return nil
		})
		if err != nil {
			t.Error(err)
		}
		slices.Sort(names)
		mu.Lock()
		defer mu.Unlock()
		runs = append(runs, names)
	}))
	if err != nil {
		t.Fatal(err)
	}
	messages := checks.Run(context.Background(), &model.Logger{}, plan, files, nil, nil).Messages

	slices.SortFunc(runs, slices.Compare)
	wantRuns := [][]string{{"a-member.txt", "a.docx.txt", "a.txt"}, {"b-member.txt", "b.docx.txt", "b.txt"}}
	if !slices.EqualFunc(runs, wantRuns, slices.Equal) {
		t.Errorf("want one run per rule over its own files, got %v", runs)
	}
	got := map[string][]string{}
	for _, m := range messages {
		if m.TestName != "IsFreeOfSecrets" {
			continue
		}
		src := "repository"
		if f, ok := m.Source.(model.File); ok {
			src = f.ArchiveName + ">" + f.Name
		}
		key := strings.Join(m.Rules, ",")
		got[key] = append(got[key], src)
	}
	want := map[string][]string{
		"secrets-a": {">a.txt", ">a.docx", "a.zip>a-member.txt"},
		"secrets-b": {">b.txt", ">b.docx", "b.zip>b-member.txt"},
	}
	for rule, w := range want {
		if !slices.Equal(got[rule], w) {
			t.Errorf("%s reported on %v, want %v", rule, got[rule], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("secrets messages of other rules: %v", got)
	}
}
