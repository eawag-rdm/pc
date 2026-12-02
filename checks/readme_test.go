package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
)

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

func TestIsReadme(t *testing.T) {
	names := []string{"readme.md", "readme.txt"}
	tests := []struct {
		name     string
		file     model.File
		expected bool
	}{
		{"Test with readme.md", model.File{Name: "readme.md"}, true},
		{"Test with readme.txt", model.File{Name: "readme.txt"}, true},
		{"Test with README.MD", model.File{Name: "README.MD"}, true},
		{"Test with README.TXT", model.File{Name: "README.TXT"}, true},
		{"Test with other file", model.File{Name: "otherfile.txt"}, false},
		{"Test with empty file name", model.File{Name: ""}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isReadMe(tt.file, names)
			if result != tt.expected {
				t.Errorf("isReadme(%v) = %v; expected %v", tt.file, result, tt.expected)
			}
		})
	}
}

// TestReadMeContainsTOC pins which files a readme's table of contents covers:
// a file counts as listed by its name with or without its suffix.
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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := []model.File{{Name: "file1.txt"}, {Name: "file2.txt"}}
			if tt.readme != "" {
				files = append([]model.File{{Name: "readme.md", Path: tempFile(t, []byte(tt.readme))}}, files...)
			}

			var got []string
			for _, m := range runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), model.Repository{Files: files}) {
				got = append(got, m.Content)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestReadMeContainsTOCMissingList pins the message a repository of
// undocumented files produces: the list is capped and the names beyond the cap
// are reported as a count, so the message cannot grow without bound.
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
			readmePath := filepath.Join(t.TempDir(), "readme.md")
			testkit.WriteFile(t, readmePath, []byte("# Table of Contents\n"))
			files := []model.File{{Name: "readme.md", Path: readmePath}}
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

// TestReadMeContainsTOCDotfile pins that a top-level dotfile is searched for
// by its full name: stripping its extension leaves an empty string, which
// every readme contains.
func TestReadMeContainsTOCDotfile(t *testing.T) {
	for _, tt := range []struct {
		name, readme string
		want         []string
	}{
		{"not listed", "# Table of Contents\n", []string{"The ReadMe's table of contents is incomplete; 1 file or folder is not listed: '.gitignore'."}},
		{"listed", "# Table of Contents\n- .gitignore\n", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			readmePath := filepath.Join(t.TempDir(), "readme.md")
			testkit.WriteFile(t, readmePath, []byte(tt.readme))
			files := []model.File{{Name: "readme.md", Path: readmePath}, {Name: ".gitignore"}}

			result := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), model.Repository{Files: files})

			var got []string
			for _, m := range result {
				got = append(got, m.Content)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestReadMeContainsTOCOversizedReadme: a ReadMe over maxFileSize
// is not read, as no other content is; the check says so instead.
func TestReadMeContainsTOCOversizedReadme(t *testing.T) {
	readmePath := filepath.Join(t.TempDir(), "readme.md")
	testkit.WriteFile(t, readmePath, []byte("file1.txt is described here"))
	repository := model.Repository{Files: []model.File{
		{Name: "readme.md", Path: readmePath},
		{Name: "file1.txt"},
		{Name: "file2.txt"},
	}}
	cfg := readmeTestConfig()
	cfg.General = &config.GeneralConfig{MaxFileSize: 10}

	result := runRepoRule(t, "ReadMeContainsTOC", cfg, repository)

	want := "Table-of-contents check skipped: the ReadMe is larger than maxFileSize (10 bytes)."
	if len(result) != 1 || result[0].Kind == model.Finding || result[0].Transient || result[0].Content != want {
		t.Fatalf("want one cached skip %q, got %+v", want, result)
	}
	if src, ok := result[0].Source.(model.File); !ok || src.Path != readmePath {
		t.Errorf("expected File source with path %q, got %+v", readmePath, result[0].Source)
	}
}

func TestReadMeContainsTOCReadmeOverPool(t *testing.T) {
	readmePath := filepath.Join(t.TempDir(), "readme.md")
	testkit.WriteFile(t, readmePath, []byte("file1.txt is described here"))
	repository := model.Repository{Files: []model.File{
		{Name: "readme.md", Path: readmePath},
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

// TestReadMeContainsTOCUnreadableReadme pins the unreadable-readme path: a
// directory at the readme's path fails os.ReadFile for every user, root
// included, where a mode-0 file would not.
func TestReadMeContainsTOCUnreadableReadme(t *testing.T) {
	readmePath := filepath.Join(t.TempDir(), "readme.md")
	if err := os.Mkdir(readmePath, 0o755); err != nil {
		t.Fatalf("Failed to create directory at readme path: %v", err)
	}

	repository := model.Repository{Files: []model.File{
		{Name: "readme.md", Path: readmePath},
		{Name: "file1.txt"},
	}}

	result := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repository)

	if len(result) != 1 {
		t.Fatalf("expected exactly 1 skip message, got %d: %+v", len(result), result)
	}
	if result[0].Kind == model.Finding {
		t.Errorf("expected Skipped=true, got %+v", result[0])
	}
	if result[0].Transient {
		t.Errorf("a directory fails every read alike, so its skip stays cacheable: %+v", result[0])
	}
	if result[0].Content != "Table-of-contents check skipped: the ReadMe could not be read." {
		t.Errorf("unexpected skip reason: %q", result[0].Content)
	}
	if src, ok := result[0].Source.(model.File); !ok || src.Path != readmePath {
		t.Errorf("expected File source with path %q, got %+v; a Repository source would leave the skip anonymous downstream", readmePath, result[0].Source)
	}
}

// TestReadMeContainsTOCReadFailureIsTransient: a ReadMe whose read fails is
// acknowledged the same way, but not cached - the next read may succeed.
func TestReadMeContainsTOCReadFailureIsTransient(t *testing.T) {
	repository := model.Repository{Files: []model.File{
		{Name: "readme.md", Path: failingReadPath(t)},
		{Name: "file1.txt"},
	}}

	result := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repository)

	if len(result) != 1 || result[0].Kind == model.Finding || !result[0].Transient {
		t.Errorf("want one transient skip ack, got %+v", result)
	}
}

// TestPackageReadme: only a top-level readme file is the package readme, the
// last one in list order among several; a nested readme or a directory never
// counts.
func TestPackageReadme(t *testing.T) {
	dir := t.TempDir()
	topPath := filepath.Join(dir, "README.md")
	otherTopPath := filepath.Join(dir, "readme.txt")
	nestedPath := filepath.Join(dir, "lib", "README.md")
	if err := os.MkdirAll(filepath.Dir(nestedPath), 0o755); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		topPath:      "- data.csv\n- lib\n",
		otherTopPath: "- data.csv\n",
		nestedPath:   "vendored library\n",
	} {
		testkit.WriteFile(t, path, []byte(content))
	}
	// The readmes list different files, so which files ReadMeContainsTOC reports
	// missing shows which readme was read.

	const noReadme = "No ReadMe file at the top level of the repository."

	t.Run("nested readme only", func(t *testing.T) {
		repo := model.Repository{Files: []model.File{
			{Name: "data.csv", RelPath: "data.csv"},
			{Name: "README.md", RelPath: "lib/README.md", Path: nestedPath},
		}}
		if msgs := runRepoRule(t, "HasReadme", readmeTestConfig(), repo); len(msgs) != 1 || msgs[0].Content != noReadme {
			t.Errorf("a nested readme must not satisfy HasReadme, got %+v", msgs)
		}
		if msgs := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repo); msgs != nil {
			t.Errorf("a nested readme must not be read, got %+v", msgs)
		}
	})

	t.Run("top-level readme wins over a later nested one", func(t *testing.T) {
		repo := model.Repository{Files: []model.File{
			{Name: "README.md", RelPath: "README.md", Path: topPath},
			{Name: "data.csv", RelPath: "data.csv"},
			{Name: "lib", RelPath: "lib", IsDir: true},
			{Name: "README.md", RelPath: "lib/README.md", Path: nestedPath},
		}}
		if msgs := runRepoRule(t, "HasReadme", readmeTestConfig(), repo); msgs != nil {
			t.Errorf("a top-level readme satisfies HasReadme, got %+v", msgs)
		}
		if msgs := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repo); msgs != nil {
			t.Errorf("expected the top-level readme to be read, got %+v", msgs)
		}
	})

	t.Run("last of several top-level readmes wins", func(t *testing.T) {
		repo := model.Repository{Files: []model.File{
			{Name: "README.md", RelPath: "README.md", Path: topPath},
			{Name: "readme.txt", RelPath: "readme.txt", Path: otherTopPath},
			{Name: "lib", RelPath: "lib", IsDir: true},
			{Name: "data.csv", RelPath: "data.csv"},
		}}
		msgs := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repo)
		if len(msgs) != 1 || !strings.Contains(msgs[0].Content, "'lib'") || strings.Contains(msgs[0].Content, "data.csv") {
			t.Errorf("expected readme.txt to be read (lib missing, data.csv listed), got %+v", msgs)
		}
	})

	t.Run("directory named readme", func(t *testing.T) {
		repo := model.Repository{Files: []model.File{
			{Name: "readme.md", RelPath: "readme.md", Path: dir, IsDir: true},
			{Name: "data.csv", RelPath: "data.csv"},
		}}
		if msgs := runRepoRule(t, "HasReadme", readmeTestConfig(), repo); len(msgs) != 1 {
			t.Errorf("expected the missing-readme message, got %+v", msgs)
		}
		if msgs := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repo); msgs != nil {
			t.Errorf("expected no message without a readme file, got %+v", msgs)
		}
	})

	t.Run("directory named readme with a readme inside", func(t *testing.T) {
		repo := model.Repository{Files: []model.File{
			{Name: "readme.md", RelPath: "readme.md", Path: dir, IsDir: true},
			{Name: "README.md", RelPath: "readme.md/README.md", Path: nestedPath},
			{Name: "data.csv", RelPath: "data.csv"},
		}}
		if msgs := runRepoRule(t, "HasReadme", readmeTestConfig(), repo); len(msgs) != 1 || msgs[0].Content != noReadme {
			t.Errorf("expected the missing-readme message, got %+v", msgs)
		}
		if msgs := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repo); msgs != nil {
			t.Errorf("expected no message without a top-level readme, got %+v", msgs)
		}
	})

	t.Run("CKAN resource is top level", func(t *testing.T) {
		// A file built by NewNamedFile, as the CKAN collector does, has the
		// resource name as RelPath and so counts as top level.
		readme := model.NewNamedFile(otherTopPath, "readme.txt", "readme.txt", 0, "", "")
		data := model.NewNamedFile(filepath.Join(dir, "data.csv"), "data.csv", "data.csv", 0, "", "")
		repo := model.Repository{Files: []model.File{readme, data}}
		if msgs := runRepoRule(t, "HasReadme", readmeTestConfig(), repo); msgs != nil {
			t.Errorf("a CKAN readme resource satisfies HasReadme, got %+v", msgs)
		}
		if msgs := runRepoRule(t, "ReadMeContainsTOC", readmeTestConfig(), repo); msgs != nil {
			t.Errorf("expected the CKAN readme to be read (data.csv listed), got %+v", msgs)
		}
	})
}
