package checks

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/sources"
	"github.com/eawag-rdm/pc/testkit"
)

// junkPackage writes the package the junk-folder tests scan and returns its
// folder.
func junkPackage(t *testing.T) string {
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
	return root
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

// runJunk collects root as the CLI does and runs the engine over it with
// rules, the keyword rule and a secrets rule whose scanner is the returned fake.
func runJunk(t *testing.T, root string, rules ...config.RuleSpec) (Result, *goScanner) {
	t.Helper()
	return runJunkUnder(t, config.GeneralConfig{}, root, rules...)
}

// runJunkUnder is runJunk under the [general] limits general.
func runJunkUnder(t *testing.T, general config.GeneralConfig, root string, rules ...config.RuleSpec) (Result, *goScanner) {
	t.Helper()
	fake := &goScanner{}
	if !slices.ContainsFunc(rules, func(r config.RuleSpec) bool { return r.Check == "IsFreeOfSecrets" }) {
		rules = append(rules, junkSecretsRule)
	}
	cfg := withRequiredAnchors(config.Config{General: &general, Rules: rules})
	plan, err := Compile(&cfg, fakeSecretsRegistry(fake.factory))
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := sources.CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1}, plan.JunkFolder)
	if err != nil {
		t.Fatal(err)
	}
	return Run(context.Background(), &model.Logger{}, plan, files, nil, nil, nil), fake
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
	root := junkPackage(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, fake := runJunk(t, root, append(slices.Clone(tt.rules), junkKeywordRule)...)

			seen := map[string]bool{} // every subject some check reported on
			var got []string          // the folders reported
			for _, m := range res.Messages {
				f, ok := m.Source.(model.File)
				if !ok {
					continue
				}
				key := junkKey(f)
				seen[key] = true
				if m.Check == "IsValidName" && strings.HasPrefix(m.Content, "Folder has an invalid name: ") {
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

			// Dropped exactly when reported: nothing below a reported folder reaches any check.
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
			if want := tt.name != "enabled"; junkReadByScanner(fake) != want {
				t.Errorf("secrets scanner read a file below a junk folder: %v, want %v", !want, want)
			}
			// A file named like junk is a file: reported, nothing dropped.
			if tt.name == "enabled" && !seen[":data/venv"] {
				t.Error("data/venv, a file, was not reported")
			}
		})
	}

	t.Run("secrets scan with its own selector", func(t *testing.T) {
		secrets := junkSecretsRule
		secrets.Exclude = []string{"^nothing$"}
		_, fake := runJunk(t, root, junkRule(nil), junkKeywordRule, secrets)
		if junkReadByScanner(fake) {
			t.Error("secrets scanner read a file below a junk folder")
		}
	})

	t.Run("secrets scan alone", func(t *testing.T) {
		_, fake := runJunk(t, root, junkRule(nil), config.RuleSpec{Name: "kw", Check: "IsFreeOfKeywords", Enabled: false})
		if junkReadByScanner(fake) {
			t.Error("secrets scanner read a file below a junk folder")
		}
		if !slices.ContainsFunc(slices.Collect(maps.Values(fake.contents)), func(c string) bool { return strings.Contains(c, "KEEP") }) {
			t.Error("secrets scanner read nothing")
		}
	})
}

func TestJunkFolderReportedOnlyBeforeTheListStops(t *testing.T) {
	members := []testkit.Member{{"early/venv/", ""}, {"early/venv/a.py", "password EARLY"}, {"data.txt", "password KEEP"}}
	for i := range 3 {
		members = append(members, testkit.Member{"empty" + strconv.Itoa(i), ""})
	}
	members = append(members, testkit.Member{"venv/", ""}, testkit.Member{"venv/secret.py", "password JUNK"}, testkit.Member{"early/venv/late.py", "password EARLY"}, testkit.Member{`early\venv\other.py`, "password EARLY"})
	junk := config.RuleSpec{Name: "junk", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{{"disallowed_names": []string{"venv"}}}}
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			root := t.TempDir()
			testkit.WriteFile(t, filepath.Join(root, "x."+format), testkit.Archive(t, format, members...))
			res, fake := runJunkUnder(t, config.GeneralConfig{MaxArchiveMemberCount: 5}, root, junk, junkKeywordRule)
			stopped := false
			var reported, scanned []string
			for _, m := range res.Messages {
				f, _ := m.Source.(model.File)
				switch {
				case strings.HasPrefix(m.Content, "Folder has an invalid name"):
					reported = append(reported, f.Name)
				case m.Check == "IsFreeOfKeywords" && f.ArchiveName != "":
					scanned = append(scanned, f.Name)
				}
				stopped = stopped || strings.HasPrefix(m.Content, "Member-name checks incomplete: more members than maxArchiveMemberCount (5)")
			}
			if !stopped {
				t.Fatal("the list did not stop: the test measures nothing")
			}
			slices.Sort(scanned)
			if want := []string{"early/venv/"}; !slices.Equal(reported, want) {
				t.Errorf("junk folders reported: %q, want only the one before the stop %q", reported, want)
			}
			if want := []string{"data.txt", "venv/secret.py"}; !slices.Equal(scanned, want) {
				t.Errorf("keyword scan read %q, want %q", scanned, want)
			}
			if !junkReadByScanner(fake) || slices.ContainsFunc(slices.Collect(maps.Values(fake.contents)), func(c string) bool { return strings.Contains(c, "EARLY") }) {
				t.Errorf("the secrets scan must read venv/secret.py and nothing below early/venv/: %q", slices.Collect(maps.Values(fake.contents)))
			}
		})
	}
}
