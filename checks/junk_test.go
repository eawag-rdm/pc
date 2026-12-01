package checks

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
)

// junkPackage writes the package the junk-folder tests scan and collects it
// as the local collector does (folders listed, RelPath slash-separated, in
// walk order). Every file holds a keyword; the ones below a junk folder say
// JUNK, so the secrets scanner's input shows whether they were read.
//
//	venv/                    junk at the top level, with its nested
//	venv/__pycache__/        junk folder
//	data/venv                a FILE named like junk
//	data/notes.txt
//	junkdir/                 junk ("junkdir"), holding an archive that is
//	junkdir/inner.zip        then never opened
//	pkg.zip, pkg.tar, pkg.tar.gz   venv/ (with its entry), src/__pycache__/
//	                         (without), src/main.py
//	pkg.7z                   complex_archive.7z: its folder entries come after
//	                         their contents; nested/ is junk ("nested")
func junkPackage(t *testing.T) []model.File {
	t.Helper()
	root := t.TempDir()
	put := func(rel string, data []byte) {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		testkit.WriteFile(t, path, data)
	}
	put("venv/lib/site.py", []byte("password JUNK"))
	put("venv/__pycache__/m.pyc", []byte("password JUNK"))
	put("data/venv", []byte("password KEEP"))
	put("data/notes.txt", []byte("password KEEP"))
	put("junkdir/inner.zip", testkit.Zip(t, testkit.Member{"x.txt", "password JUNK"}))
	members := []testkit.Member{
		{"venv/", ""},
		{"venv/lib/site.py", "password JUNK"},
		{"src/__pycache__/n.pyc", "password JUNK"},
		{"src/main.py", "password KEEP"},
	}
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		put("pkg."+format, testkit.Archive(t, format, members...))
	}
	sevenZip, err := os.ReadFile("../testdata/archives/complex_archive.7z")
	if err != nil {
		t.Fatal(err)
	}
	put("pkg.7z", sevenZip)

	var files []model.File
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		var size int64 = -1
		if !d.IsDir() {
			info, err := d.Info()
			if err != nil {
				return err
			}
			size = info.Size()
		}
		f := model.ToFile(path, d.Name(), size, "")
		f.RelPath, f.IsDir = filepath.ToSlash(rel), d.IsDir()
		files = append(files, f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// junkProbes are the folders of junkPackage the junk test may drop, each with
// a file below it whose keyword finding shows it was read. The key is
// "archive:path", the archive empty at the top level.
var junkProbes = map[string]string{
	":venv":                          ":venv/lib/site.py",
	":venv/__pycache__":              ":venv/__pycache__/m.pyc",
	":junkdir":                       "inner.zip:x.txt", // a member of junkdir/inner.zip
	"pkg.zip:venv/":                  "pkg.zip:venv/lib/site.py",
	"pkg.zip:src/__pycache__/":       "pkg.zip:src/__pycache__/n.pyc",
	"pkg.tar:venv/":                  "pkg.tar:venv/lib/site.py",
	"pkg.tar:src/__pycache__/":       "pkg.tar:src/__pycache__/n.pyc",
	"pkg.tar.gz:venv/":               "pkg.tar.gz:venv/lib/site.py",
	"pkg.tar.gz:src/__pycache__/":    "pkg.tar.gz:src/__pycache__/n.pyc",
	"pkg.7z:complex_archive/nested/": "pkg.7z:complex_archive/nested/hasKeywords.md",
}

// junkKey names a message's subject as junkProbes does.
func junkKey(f model.File) string {
	if f.ArchiveName != "" {
		return f.ArchiveName + ":" + f.RelPath
	}
	return ":" + f.RelPath
}

// junkBelow reports whether key is folder itself or lies below it.
func junkBelow(key, folder string) bool {
	return key == folder || strings.HasPrefix(key, strings.TrimSuffix(folder, "/")+"/")
}

// runJunk runs the engine over files with rules, the keyword rule and a
// secrets rule whose scanner is the returned fake.
func runJunk(t *testing.T, files []model.File, rules ...config.RuleSpec) (Result, *goScanner) {
	t.Helper()
	return runJunkUnder(t, config.GeneralConfig{}, files, rules...)
}

// runJunkUnder is runJunk under the [general] limits general.
func runJunkUnder(t *testing.T, general config.GeneralConfig, files []model.File, rules ...config.RuleSpec) (Result, *goScanner) {
	t.Helper()
	fake := &goScanner{}
	if !slices.ContainsFunc(rules, func(r config.RuleSpec) bool { return r.Check == "IsFreeOfSecrets" }) {
		rules = append(rules, junkSecretsRule)
	}
	cfg := withRequiredAnchors(config.Config{General: &general, Rules: rules})
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake))
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), &model.Logger{}, plan, files, nil, nil), fake
}

// junkSecretsRule is the secrets rule of the junk runs; its scanner is the
// run's fake.
var junkSecretsRule = config.RuleSpec{Name: "secrets", Check: "IsFreeOfSecrets", Enabled: true, Params: []map[string]interface{}{{"binary": "fake"}}}

// junkKeywordRule finds a keyword in every file of junkPackage.
var junkKeywordRule = config.RuleSpec{Name: "kw", Check: "IsFreeOfKeywords", Enabled: true, IgnoreCase: true,
	Params: []map[string]interface{}{{"keywords": []string{"password", "Abteilungsprojekte"}, "info": "kw"}}}

// junkReadByScanner reports whether the secrets scanner read a file from below
// a junk folder.
func junkReadByScanner(fake *goScanner) bool {
	for _, content := range fake.contents {
		if strings.Contains(content, "JUNK") {
			return true
		}
	}
	return false
}

// TestJunkFolders runs the engine over junkPackage under one configuration
// per row of the design's table (design-limits.md 7.3) and checks, for every
// folder, that it is reported exactly when what lies below it is left out of
// every check: the keyword scan, the other name checks, the secrets scan.
func TestJunkFolders(t *testing.T) {
	names := []string{"venv", "__pycache__", "junkdir", "nested", "__MACOSX"}
	junkRule := func(mod func(*config.RuleSpec)) config.RuleSpec {
		r := config.RuleSpec{Name: "junk", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{{"disallowed_names": names}}}
		if mod != nil {
			mod(&r)
		}
		return r
	}
	top := []string{":venv", ":junkdir"}
	inArchives := []string{"pkg.zip:venv/", "pkg.zip:src/__pycache__/", "pkg.tar:venv/", "pkg.tar:src/__pycache__/",
		"pkg.tar.gz:venv/", "pkg.tar.gz:src/__pycache__/", "pkg.7z:complex_archive/nested/", "pkg.7z:__MACOSX/"}
	tests := []struct {
		name     string
		rules    []config.RuleSpec
		reported []string // the folders reported, and so dropped
		rule     string   // the rule their findings name
	}{
		{"enabled", []config.RuleSpec{junkRule(nil)}, append(slices.Clone(top), inArchives...), "junk"},
		{"disabled", []config.RuleSpec{junkRule(func(r *config.RuleSpec) { r.Enabled = false })}, nil, ""},
		{"folder excluded", []config.RuleSpec{junkRule(func(r *config.RuleSpec) { r.Exclude = []string{"^venv$"} })},
			[]string{":venv/__pycache__", ":junkdir", "pkg.zip:src/__pycache__/", "pkg.tar:src/__pycache__/",
				"pkg.tar.gz:src/__pycache__/", "pkg.7z:complex_archive/nested/", "pkg.7z:__MACOSX/"}, "junk"},
		{"scope file", []config.RuleSpec{junkRule(func(r *config.RuleSpec) { r.Scope = []string{"file"} })}, top, "junk"},
		{"scope archive-file-list", []config.RuleSpec{junkRule(func(r *config.RuleSpec) { r.Scope = []string{"archive-file-list"} })}, inArchives, "junk"},
		{"two rules, one matches", []config.RuleSpec{
			junkRule(func(r *config.RuleSpec) {
				r.Name = "other"
				r.Params = []map[string]interface{}{{"disallowed_names": []string{"nothing-here"}}}
			}),
			junkRule(func(r *config.RuleSpec) {
				r.Name = "envs"
				r.Params = []map[string]interface{}{{"disallowed_names": []string{"VENV"}}}
			}),
		}, []string{":venv", "pkg.zip:venv/", "pkg.tar:venv/", "pkg.tar.gz:venv/"}, "envs"},
		{"include written for files", []config.RuleSpec{junkRule(func(r *config.RuleSpec) { r.Include = []string{`\.py$`} })}, nil, ""},
	}
	files := junkPackage(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, fake := runJunk(t, files, append(slices.Clone(tt.rules), junkKeywordRule)...)

			seen := map[string]bool{} // every subject some check reported on
			var got []string          // the folders reported
			for _, m := range res.Messages {
				f, ok := m.Source.(model.File)
				if !ok {
					continue
				}
				key := junkKey(f)
				seen[key] = true
				if m.TestName == "IsValidName" && strings.HasPrefix(m.Content, "Folder has an invalid name: ") {
					got = append(got, key)
					if want := "Folder has an invalid name: " + f.Name + ". Its contents were not checked."; m.Content != want {
						t.Errorf("%s: %q, want %q", key, m.Content, want)
					}
					if !slices.Equal(m.Rules, []string{tt.rule}) {
						t.Errorf("%s: reported by %v, want [%s]", key, m.Rules, tt.rule)
					}
				}
			}
			slices.Sort(got)
			if want := slices.Sorted(slices.Values(tt.reported)); !slices.Equal(got, want) {
				t.Errorf("folders reported\n got %q\nwant %q", got, want)
			}

			// Dropped exactly when reported: nothing below a reported folder
			// reaches any check, and below every other one the probe is read.
			for key := range seen {
				for _, r := range tt.reported {
					if key != r && junkBelow(key, r) {
						t.Errorf("%s reported on, below the junk folder %s", key, r)
					}
				}
			}
			for folder, probe := range junkProbes {
				dropped := slices.ContainsFunc(tt.reported, func(r string) bool { return junkBelow(folder, r) })
				if seen[probe] == dropped {
					t.Errorf("%s: dropped %v, but its file %s read %v", folder, dropped, probe, seen[probe])
				}
			}
			// The secrets scanner reads what the keyword scan reads.
			if want := tt.name != "enabled"; junkReadByScanner(fake) != want {
				t.Errorf("secrets scanner read a file below a junk folder: %v, want %v", !want, want)
			}
			// A file named like junk is a file: reported, nothing dropped.
			if tt.name == "enabled" && !seen[":data/venv"] {
				t.Error("data/venv, a file, was not reported")
			}
		})
	}

	// A secrets rule with a selector of its own walks the archives itself,
	// the tar.gz one after the keyword walk listed it.
	t.Run("secrets scan with its own selector", func(t *testing.T) {
		secrets := junkSecretsRule
		secrets.Exclude = []string{"^nothing$"}
		_, fake := runJunk(t, files, junkRule(nil), junkKeywordRule, secrets)
		if junkReadByScanner(fake) {
			t.Error("secrets scanner read a file below a junk folder")
		}
	})

	// Without a keyword rule the secrets scan walks the archives itself, with
	// the same junk test, and reads the top-level files itself.
	t.Run("secrets scan alone", func(t *testing.T) {
		_, fake := runJunk(t, files, junkRule(nil), config.RuleSpec{Name: "kw", Check: "IsFreeOfKeywords", Enabled: false})
		if junkReadByScanner(fake) {
			t.Error("secrets scanner read a file below a junk folder")
		}
		if !slices.ContainsFunc(slices.Collect(maps.Values(fake.contents)), func(c string) bool { return strings.Contains(c, "KEEP") }) {
			t.Error("secrets scanner read nothing")
		}
	})
}

// TestJunkNotDroppedWhenListingRefused: a folder is dropped only where its
// archive's name listing reports it. Here the listing busts the member limit
// even without the junk (empty members count for names, not for the content
// scan), so venv/ is not reported - and the content walk and the secrets
// scan, which would fit, read what lies below it.
func TestJunkNotDroppedWhenListingRefused(t *testing.T) {
	members := []testkit.Member{{"venv/", ""}, {"venv/secret.py", "password JUNK"}, {"data.txt", "password KEEP"}}
	for i := range 4 {
		members = append(members, testkit.Member{"empty" + strconv.Itoa(i), ""})
	}
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "x.zip"), testkit.Zip(t, members...))
	files := []model.File{model.ToFile(path, "x.zip", -1, "")}
	junk := config.RuleSpec{Name: "junk", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{{"disallowed_names": []string{"venv"}}}}

	res, fake := runJunkUnder(t, config.GeneralConfig{MaxArchiveMemberCount: 5}, files, junk, junkKeywordRule)
	seen := map[string]bool{}
	refused := false
	for _, m := range res.Messages {
		f, _ := m.Source.(model.File)
		seen[junkKey(f)] = true
		if strings.HasPrefix(m.Content, "Folder has an invalid name") {
			t.Errorf("%s: %q, but the listing was refused", junkKey(f), m.Content)
		}
		refused = refused || strings.Contains(m.Content, "Skipped name checks of archive members: member count exceeds maximum (5)")
	}
	if !refused {
		t.Fatal("the listing was not refused: the test measures nothing")
	}
	if !seen["x.zip:venv/secret.py"] {
		t.Error("venv/secret.py was not scanned: its folder was dropped without being reported")
	}
	if !junkReadByScanner(fake) {
		t.Error("the secrets scan did not read venv/secret.py")
	}
}

// junkDeepArchive writes a tar.gz of n members, each depth folders deep, the
// folders separated by "\", by "/" and "\" in turn, or by "/".
func junkDeepArchive(t testing.TB, sep string, depth, n int) model.File {
	t.Helper()
	var elems strings.Builder
	for i := range depth {
		elems.WriteString("a")
		switch sep {
		case "mixed":
			elems.WriteString([]string{"/", `\`}[i%2])
		default:
			elems.WriteString(sep)
		}
	}
	var members []testkit.Member
	for i := range n {
		members = append(members, testkit.Member{"X" + strconv.Itoa(i) + "/" + elems.String() + "f", "x"})
	}
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "deep.tar.gz"), testkit.TarGz(t, members...))
	return model.ToFile(path, "deep.tar.gz", -1, "")
}

// junkDeepTest is the archive junk test of the shipped kind of rule.
func junkDeepTest(t testing.TB) func(string) bool {
	t.Helper()
	cfg := withRequiredAnchors(planConfig([]config.RuleSpec{{Name: "junk", Check: "IsValidName", Enabled: true,
		Params: []map[string]interface{}{{"disallowed_names": []string{"venv", ".git", "__pycache__"}}}}}))
	plan, err := Compile(&cfg, NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return plan.junkMembers.member
}

// TestJunkTestDeepPaths: listing members thousands of folders deep under the
// real junk test costs time linear in the path, whatever separates the
// folders. Building the folder entry for every folder read the whole path
// each time where "\" separates: 4 members 32,000 folders deep took 5.5 s.
func TestJunkTestDeepPaths(t *testing.T) {
	junk := junkDeepTest(t)
	lim := newPlan(&config.GeneralConfig{}).limits
	for _, sep := range []string{`\`, "mixed", "/"} {
		archive := junkDeepArchive(t, sep, 32000, 4)
		start := time.Now()
		list, stop, err := parsers.ReadArchiveFileList(archive, lim, junk)
		took := time.Since(start)
		t.Logf("separator %q: %v", sep, took)
		if err != nil || stop != 0 || len(list) != 4 {
			t.Fatalf("separator %q: %d members, stop %v, err %v", sep, len(list), stop, err)
		}
		if took > time.Second {
			t.Errorf("separator %q: 4 members 32,000 folders deep took %v: not linear", sep, took)
		}
	}
}

// BenchmarkJunkTestDeepBackslashPath lists 4 members 32,000 folders deep,
// separated by "\", under the real junk test.
func BenchmarkJunkTestDeepBackslashPath(b *testing.B) {
	junk := junkDeepTest(b)
	lim := newPlan(&config.GeneralConfig{}).limits
	archive := junkDeepArchive(b, `\`, 32000, 4)
	for b.Loop() {
		if _, stop, err := parsers.ReadArchiveFileList(archive, lim, junk); err != nil || stop != 0 {
			b.Fatalf("stop %v, err %v", stop, err)
		}
	}
}

// TestJunkNotDroppedAfterPanickedNameCheck: a name check that panics on one
// member of an archive loses its findings there, the junk folder's among
// them, so no walk may drop that folder's contents.
func TestJunkNotDroppedAfterPanickedNameCheck(t *testing.T) {
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "x.zip"), testkit.Zip(t,
		testkit.Member{"venv/", ""}, testkit.Member{"venv/secret.py", "password JUNK"}, testkit.Member{"data.txt", "password KEEP"}))
	registry := NewRegistry()
	def := &registry.defs[registry.index["IsValidName"]]
	run := def.RunFile
	def.RunFile = func(ctx context.Context, file model.File, scope Scope, batch *Batch, rules []*BoundRule) []model.Message {
		if file.Name == "data.txt" {
			panic("boom: simulated name check bug")
		}
		return run(ctx, file, scope, batch, rules)
	}
	cfg := withRequiredAnchors(planConfig([]config.RuleSpec{junkKeywordRule, {Name: "junk", Check: "IsValidName", Enabled: true,
		Params: []map[string]interface{}{{"disallowed_names": []string{"venv"}}}}}))
	plan, err := Compile(&cfg, registry)
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), &model.Logger{}, plan, []model.File{model.ToFile(path, "x.zip", -1, "")}, nil, nil)
	scanned := false
	for _, m := range res.Messages {
		f, _ := m.Source.(model.File)
		if strings.HasPrefix(m.Content, "Folder has an invalid name") {
			t.Errorf("%s: %q, but the name check panicked", junkKey(f), m.Content)
		}
		scanned = scanned || junkKey(f) == "x.zip:venv/secret.py"
	}
	if !scanned {
		t.Error("venv/secret.py was not scanned: its folder was dropped without being reported")
	}
}
