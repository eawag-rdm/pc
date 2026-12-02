package checks

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// junkPackage writes the package the junk-folder tests scan and collects it
// as the local collector does (folders listed, RelPath slash-separated, in
// walk order).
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

// TestJunkFolders pins, per folder and per configuration, that a folder is reported
// exactly when everything below it is left out of every check.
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
// archive's name listing reports it.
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
		refused = refused || strings.Contains(m.Content, "Member-name checks skipped: more members than maxArchiveMemberCount (5).")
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

// longFolder is the folder of testdata/archives/long_folder.7z: too long a
// name, and one ending in "~".
var longFolder = strings.Repeat("f", 80) + "~"

// TestNameChecksSeeFolderNames pins that name checks read a folder's name without its
// trailing separator, and that a finding names the folder as the archive stores it.
func TestNameChecksSeeFolderNames(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) model.File {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return model.ToFile(path, name, -1, "")
	}
	zipOf := func(folder zip.FileHeader) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, h := range []zip.FileHeader{folder, {Name: longFolder + "/a.txt"}} {
			if _, err := zw.CreateHeader(&h); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	tarOf := func(folder string) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, h := range []*tar.Header{
			{Name: folder, Typeflag: tar.TypeDir, Mode: 0o700},
			{Name: longFolder + "/a.txt", Typeflag: tar.TypeReg, Mode: 0o600},
		} {
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	gz := func(data []byte) []byte {
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	sevenZip, err := os.ReadFile("../testdata/archives/long_folder.7z")
	if err != nil {
		t.Fatal(err)
	}
	archives := []model.File{
		write("slash.zip", zipOf(zip.FileHeader{Name: longFolder + "/"})),
		write("flag.zip", zipOf(zip.FileHeader{Name: longFolder, ExternalAttrs: 0x10})),
		write("backslash.zip", zipOf(zip.FileHeader{Name: longFolder + "\\", ExternalAttrs: 0x10})), // made on Windows
		write("slash.tar", tarOf(longFolder+"/")),
		write("bare.tar", tarOf(longFolder)),
		write("slash.tar.gz", gz(tarOf(longFolder+"/"))),
		write("bare.tar.gz", gz(tarOf(longFolder))),
		write("folder.7z", sevenZip),
	}

	plan := compilePlan(t, planConfig([]config.RuleSpec{
		{Name: "length", Check: "IsFileNameTooLong", Enabled: true},
		{Name: "names", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{{"disallowed_names": []string{"~"}}}},
	}))
	res := Run(context.Background(), &model.Logger{}, plan, archives, nil, nil)
	got := map[string][]string{} // archive -> "check member: message"
	for _, m := range res.Messages {
		f, ok := m.Source.(model.File)
		if !ok || f.ArchiveName == "" || (m.TestName != "IsFileNameTooLong" && m.TestName != "IsValidName") {
			continue
		}
		got[f.ArchiveName] = append(got[f.ArchiveName], m.TestName+" "+f.RelPath+": "+m.Content)
	}
	for _, a := range archives {
		// A folder stored without its separator is listed with "/".
		folder := longFolder + "/"
		if strings.HasPrefix(a.Name, "backslash.") {
			folder = longFolder + "\\"
		}
		want := []string{
			"IsFileNameTooLong " + folder + ": File name is too long.",
			"IsValidName " + folder + ": Folder has an invalid name: " + folder + ". Its contents were not checked.",
		}
		slices.Sort(got[a.Name])
		if !slices.Equal(got[a.Name], want) {
			t.Errorf("%s:\n got %q\nwant %q", a.Name, got[a.Name], want)
		}
	}
}
