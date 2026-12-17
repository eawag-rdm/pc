package checks

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
)

func contents(msgs []model.Message) []string {
	var got []string
	for _, m := range msgs {
		got = append(got, m.Content)
	}
	return got
}

func TestHasReadme(t *testing.T) {
	const missing = "No README.md, README.txt or README.html at the top level."
	top := func(name string) model.File { return model.File{Name: name, RelPath: name} }
	tests := []struct {
		name  string
		files []model.File
		want  string
	}{
		{"valid name", []model.File{top("data.csv"), top("README.html")}, ""},
		{"valid name next to a readme-like one", []model.File{top("readme_old.md"), top("README.md")}, ""},
		{"only the case differs", []model.File{top("readme.md"), top("data.csv")},
			missing + " Found 'readme.md'; rename it or add a new file."},
		{"several readme-like, in file order", []model.File{top("_README.txt"), top("data.csv"), top("readme_old.md")},
			missing + " Found '_README.txt', 'readme_old.md'; rename one or add a new file."},
		{"nothing readme-like", []model.File{top("data.csv")}, missing + " Please add one."},
		{"folder with a readme name", []model.File{{Name: "README.md", RelPath: "README.md", IsDir: true}},
			missing + " Please add one."},
		{"readme in a subfolder", []model.File{{Name: "README.md", RelPath: "lib/README.md"}},
			missing + " Please add one."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var want []string
			if tt.want != "" {
				want = []string{tt.want}
			}
			assert.Equal(t, want, contents(runRepoRule(t, "HasReadme", readmeTestConfig(), model.Repository{Files: tt.files})))
		})
	}
}

func TestHasReadmeLookalikes(t *testing.T) {
	for name, lookalike := range map[string]bool{
		"_README.txt": true, "readme.md": true, "Read_Me (1).docx": true,
		"read-me-old.md": true, "ReadMe.pdf": true, "README": true,
		"data.csv": false, "notes.txt": false,
	} {
		msgs := runRepoRule(t, "HasReadme", readmeTestConfig(), model.Repository{Files: []model.File{{Name: name}}})
		if got := len(msgs) == 1 && strings.Contains(msgs[0].Content, "Found '"+name+"'"); got != lookalike {
			t.Errorf("%q: readme-like %v, want %v; got %+v", name, got, lookalike, msgs)
		}
	}
}

func TestHasReadmeConfiguredNames(t *testing.T) {
	cfg := config.Config{Rules: []config.RuleSpec{{
		Name: "HasReadme", Check: "HasReadme", Enabled: true,
		Params: []map[string]interface{}{{"readme_names": []string{"Manual.txt"}}},
	}}}
	if msgs := runRepoRule(t, "HasReadme", cfg, model.Repository{Files: []model.File{{Name: "Manual.txt"}}}); msgs != nil {
		t.Errorf("the configured name must pass, got %+v", msgs)
	}
	msgs := runRepoRule(t, "HasReadme", cfg, model.Repository{Files: []model.File{{Name: "manual.txt"}}})
	assert.Equal(t, []string{"No Manual.txt at the top level. Please add one."}, contents(msgs))
}

func TestReadMeContainsTOC(t *testing.T) {
	const missing = "The ReadMe's table of contents is incomplete; 1 file or folder is not listed: "
	tests := []struct {
		name   string
		readme string // "" for a repository without a readme
		want   []string
	}{
		{"Test with complete TOC", "# Table of Contents\n\n- file1.txt\n- file2.txt\n", nil},
		{"Test incomplete missing TOC", "# Table of Contents\n\n- file1.txt\n", []string{missing + "'file2.txt'."}},
		{"Test with no readme file", "", nil},
		{"Test TOC with files without suffix", "# Table of Contents\n\n- file1\n", []string{missing + "'file2.txt'."}},
		{"Test UTF-16 readme with complete TOC", string(testkit.UTF16(binary.BigEndian, "# Table of Contents\n\n- file1.txt\n- file2.txt\n")), nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := []model.File{{Name: "file1.txt"}, {Name: "file2.txt"}}
			if tt.readme != "" {
				files = append([]model.File{{Name: "README.md", Path: tempFile(t, []byte(tt.readme))}}, files...)
			}

			assert.Equal(t, tt.want, contents(runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), model.Repository{Files: files})))
		})
	}
}

func TestReadMeContainsTOCMissingList(t *testing.T) {
	tests := []struct {
		name  string
		files []string
		want  string
	}{
		{
			"more missing files than the cap lists",
			[]string{
				"missing01.txt", "missing02.txt", "missing03.txt", "missing04.txt",
				"missing05.txt", "missing06.txt", "missing07.txt", "missing08.txt",
				"missing09.txt", "missing10.txt", "missing11.txt", "missing12.txt",
				"missing13.txt",
			},
			"The ReadMe's table of contents is incomplete; 13 files and folders are not listed: " +
				"'missing01.txt', 'missing02.txt', 'missing03.txt', 'missing04.txt', 'missing05.txt', " +
				"'missing06.txt', 'missing07.txt', 'missing08.txt', 'missing09.txt', 'missing10.txt' and 3 more.",
		},
		{
			"a remainder of zero prints nothing",
			[]string{
				"missing01.txt", "missing02.txt", "missing03.txt", "missing04.txt",
				"missing05.txt", "missing06.txt", "missing07.txt", "missing08.txt",
				"missing09.txt", "missing10.txt",
			},
			"The ReadMe's table of contents is incomplete; 10 files and folders are not listed: " +
				"'missing01.txt', 'missing02.txt', 'missing03.txt', 'missing04.txt', 'missing05.txt', " +
				"'missing06.txt', 'missing07.txt', 'missing08.txt', 'missing09.txt', 'missing10.txt'.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The readme names no file, so every one of them is missing.
			readmePath := filepath.Join(t.TempDir(), "README.md")
			testkit.WriteFile(t, readmePath, []byte("# Table of Contents\n"))
			files := []model.File{{Name: "README.md", Path: readmePath}}
			for _, name := range tt.files {
				files = append(files, model.File{Name: name})
			}

			result := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), model.Repository{Files: files})

			if len(result) != 1 {
				t.Fatalf("expected exactly 1 message, got %d: %+v", len(result), result)
			}
			if result[0].Content != tt.want {
				t.Errorf("got %q want %q", result[0].Content, tt.want)
			}
		})
	}
}

func TestReadMeContainsTOCDotfile(t *testing.T) {
	for _, tt := range []struct {
		name, readme string
		want         []string
	}{
		{"not listed", "# Table of Contents\n", []string{"The ReadMe's table of contents is incomplete; 1 file or folder is not listed: '.gitignore'."}},
		{"listed", "# Table of Contents\n- .gitignore\n", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			readmePath := filepath.Join(t.TempDir(), "README.md")
			testkit.WriteFile(t, readmePath, []byte(tt.readme))
			files := []model.File{{Name: "README.md", Path: readmePath}, {Name: ".gitignore"}}

			assert.Equal(t, tt.want, contents(runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), model.Repository{Files: files})))
		})
	}
}

func TestReadMeContainsTOCReadmeOverPool(t *testing.T) {
	readmePath := filepath.Join(t.TempDir(), "README.md")
	testkit.WriteFile(t, readmePath, []byte("file1.txt is described here"))
	repository := model.Repository{Files: []model.File{
		{Name: "README.md", Path: readmePath},
		{Name: "file1.txt"},
	}}
	cfg := readmeTestConfig()
	cfg.General = &config.GeneralConfig{MaxMemory: 10}

	result := runRepoRule(t, "ReadMeContainsTOC", cfg, repository)

	want := "Table-of-contents check skipped: needs more memory than maxMemory allows (10 bytes)."
	if len(result) != 1 || result[0].Kind == model.Finding || result[0].Content != want {
		t.Fatalf("want one skip %q, got %+v", want, result)
	}
}

func TestReadMeContainsTOCUnreadableReadme(t *testing.T) {
	readmePath := filepath.Join(t.TempDir(), "README.md")
	if err := os.Mkdir(readmePath, 0o755); err != nil {
		t.Fatalf("Failed to create directory at readme path: %v", err)
	}

	repository := model.Repository{Files: []model.File{
		{Name: "README.md", Path: readmePath},
		{Name: "file1.txt"},
	}}

	result := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repository)

	if len(result) != 1 {
		t.Fatalf("expected exactly 1 note, got %d: %+v", len(result), result)
	}
	if result[0].Kind == model.Finding {
		t.Errorf("expected a note, got %+v", result[0])
	}
	if result[0].Transient {
		t.Errorf("a directory fails every read alike, so its note stays cacheable: %+v", result[0])
	}
	if result[0].Content != "Table-of-contents check failed: the ReadMe could not be read." {
		t.Errorf("unexpected note: %q", result[0].Content)
	}
	if src, ok := result[0].Source.(model.File); !ok || src.Path != readmePath {
		t.Errorf("expected File source with path %q, got %+v; a Repository source would leave the note anonymous downstream", readmePath, result[0].Source)
	}
}

func TestPackageReadme(t *testing.T) {
	dir := t.TempDir()
	topPath := filepath.Join(dir, "README.md")
	otherTopPath := filepath.Join(dir, "README.txt")
	nestedPath := filepath.Join(dir, "lib", "README.md")
	wrongPath := filepath.Join(dir, "wrong.md")
	if err := os.MkdirAll(filepath.Dir(nestedPath), 0o755); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		topPath:      "- data.csv\n- lib\n",
		otherTopPath: "- data.csv\n",
		nestedPath:   "vendored library\n",
		wrongPath:    "lists nothing\n",
	} {
		testkit.WriteFile(t, path, []byte(content))
	}
	// The readmes list different files, so which files ReadMeContainsTOC reports
	// missing shows which readme was read.
	data := model.File{Name: "data.csv", RelPath: "data.csv"}
	for _, tt := range []struct {
		name  string
		files []model.File
		want  string // "" when no readme is read or it lists every file
	}{
		{"wrongly named readme only", []model.File{{Name: "readme.md", RelPath: "readme.md", Path: wrongPath}, data}, ""},
		{"top-level readme wins over a later nested one", []model.File{
			{Name: "README.md", RelPath: "README.md", Path: topPath}, data,
			{Name: "lib", RelPath: "lib", IsDir: true}, {Name: "README.md", RelPath: "lib/README.md", Path: nestedPath},
		}, ""},
		{"last of several top-level readmes wins", []model.File{
			{Name: "README.md", RelPath: "README.md", Path: topPath}, {Name: "README.txt", RelPath: "README.txt", Path: otherTopPath},
			{Name: "lib", RelPath: "lib", IsDir: true}, data,
		}, "'lib'"},
		{"directory named readme with a readme inside", []model.File{
			{Name: "README.md", RelPath: "README.md", Path: dir, IsDir: true},
			{Name: "README.md", RelPath: "README.md/README.md", Path: nestedPath}, data,
		}, ""},
		{"CKAN resource is top level", []model.File{
			model.NewNamedFile(otherTopPath, "README.txt", "README.txt", 0, "", ""),
			model.NewNamedFile(filepath.Join(dir, "data.csv"), "data.csv", "data.csv", 0, "", ""),
		}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			msgs := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), model.Repository{Files: tt.files})
			if tt.want == "" && msgs != nil || tt.want != "" && (len(msgs) != 1 || !strings.Contains(msgs[0].Content, tt.want)) {
				t.Errorf("want a TOC finding naming %q (none if empty), got %+v", tt.want, msgs)
			}
		})
	}
}

func TestReadmeRulesRefused(t *testing.T) {
	names := func(key, name string) []map[string]interface{} {
		return []map[string]interface{}{{key: []string{name}}}
	}
	for _, tt := range []struct {
		name  string
		rules []config.RuleSpec
		want  []string
	}{
		{"TOC rules take no parameters", []config.RuleSpec{
			{Name: "toc-one", Check: "ReadMeContainsTOC", Enabled: true, Params: names("readme_names", "a.md")},
			{Name: "toc-two", Check: "ReadMeContainsTOC", Enabled: true, Params: names("readme_names", "b.md")},
		}, []string{`rule "toc-one": ReadMeContainsTOC takes no parameters`, `rule "toc-two": ReadMeContainsTOC takes no parameters`}},
		{"two readme rules blame only themselves", []config.RuleSpec{
			{Name: "readme-one", Check: "HasReadme", Enabled: true, Params: names("readme_nmaes", "manual.rst")},
			{Name: "readme-two", Check: "HasReadme", Enabled: true, Params: names("raedme_names", "handbook.rst")},
		}, []string{`check "HasReadme" allows exactly one rule`, `rule "readme-one": params: unknown key "readme_nmaes"`, `rule "readme-two": params: unknown key "raedme_names"`}},
		{"a disabled second readme rule counts too", []config.RuleSpec{
			{Name: "readme-one", Check: "HasReadme", Enabled: true, Params: names("readme_nmaes", "manual.rst")},
			{Name: "readme-two", Check: "HasReadme", Params: names("raedme_names", "handbook.rst")},
		}, []string{`check "HasReadme" allows exactly one rule`, `rule "readme-one": params: unknown key "readme_nmaes"`, `rule "readme-two": params: unknown key "raedme_names"`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := anchoredConfig(tt.rules)
			_, err := Compile(&cfg, NewRegistry())
			if err == nil {
				t.Fatal("expected a load error")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error must name %q: %v", want, err)
				}
			}
			if phantom := config.DefaultRulePrefix + "ReadMeContainsTOC"; strings.Contains(err.Error(), phantom) {
				t.Errorf("no fault may be reported against %q, which no config declares: %v", phantom, err)
			}
		})
	}
}

func TestReadmeTOCRuleSelectorAndNames(t *testing.T) {
	dir := t.TempDir()
	readme := testkit.WriteFile(t, filepath.Join(dir, "README.md"), []byte("lists nothing\n"))
	manual := testkit.WriteFile(t, filepath.Join(dir, "MANUAL.md"), []byte("README, data\n"))
	files := []model.File{
		{Path: readme, Name: "README.md", RelPath: "README.md"},
		{Path: manual, Name: "MANUAL.md", RelPath: "MANUAL.md"},
		{Path: filepath.Join(dir, "data.csv"), Name: "data.csv", RelPath: "raw/data.csv"},
	}
	narrowed := config.RuleSpec{Name: "readme", Check: "HasReadme", Enabled: true, Include: []string{"^raw/"}}
	for _, tt := range []struct {
		name  string
		rules []config.RuleSpec
		want  int
	}{
		{"a synthesized TOC rule takes the readme rule's selector", []config.RuleSpec{narrowed}, 0},
		{"a declared TOC rule keeps its own selector", []config.RuleSpec{narrowed, {Name: "toc", Check: "ReadMeContainsTOC", Enabled: true}}, 1},
		{"a synthesized TOC rule reads the readme rule's names", []config.RuleSpec{
			{Name: "manual", Check: "HasReadme", Enabled: true, Params: []map[string]interface{}{{"readme_names": []string{"MANUAL.md"}}}},
		}, 0},
		{"a disabled readme rule leaves the TOC rule the default names", []config.RuleSpec{
			{Name: "readme-off", Check: "HasReadme", Params: []map[string]interface{}{{"readme_names": []string{"manual.rst"}}}},
		}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := Run(context.Background(), &model.Logger{}, compilePlan(t, planConfig(tt.rules)), files, nil, nil, nil)
			if got := countFindings(res.Messages, "ReadMeContainsTOC"); got != tt.want {
				t.Errorf("%d TOC findings, want %d: %v", got, tt.want, res.Messages)
			}
		})
	}
}
