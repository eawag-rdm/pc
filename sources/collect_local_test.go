package sources

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func depthTestTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "d1", "d2"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"f0.txt", "d1/f1.txt", "d1/d2/f2.txt"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(p)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func entries(t *testing.T, files []model.File) []string {
	t.Helper()
	var got []string
	for _, f := range files {
		if f.Name != path.Base(f.RelPath) || !f.IsDir && f.Size != 1 {
			t.Errorf("entry %q: Name %q, Size %d", f.RelPath, f.Name, f.Size)
		}
		if f.IsDir {
			got = append(got, f.RelPath+"/")
		} else {
			got = append(got, f.RelPath)
		}
	}
	return got
}

func TestCollectLocalFolderDepth(t *testing.T) {
	root := depthTestTree(t)
	for _, tc := range []struct {
		depth int
		files []string
		notes []string
	}{
		{-1, []string{"d1/", "d1/d2/", "d1/d2/f2.txt", "d1/f1.txt", "f0.txt"}, nil},
		{0, []string{"f0.txt"}, []string{"d1: Folder contents skipped: deeper than maxFolderDepth (0)."}},
		{1, []string{"d1/", "d1/d2/", "d1/f1.txt", "f0.txt"}, []string{"d1/d2: Folder contents skipped: deeper than maxFolderDepth (1)."}},
	} {
		files, notes, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: tc.depth}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := entries(t, files); !slices.Equal(got, tc.files) {
			t.Errorf("depth %d: collected %q, want %q", tc.depth, got, tc.files)
		}
		var got []string
		for _, n := range notes {
			got = append(got, n.Source.(model.File).RelPath+": "+n.Content)
		}
		if !slices.Equal(got, tc.notes) || len(notes) > 0 && (notes[0].Kind != model.Warning || notes[0].Partial || !notes[0].Source.(model.File).IsDir) {
			t.Errorf("depth %d: notes %q, want folder skips %q", tc.depth, got, tc.notes)
		}
	}
}

func TestCollectLocalRelativeRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".hidden"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	files, _, err := CollectLocal(".", config.LocalConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := entries(t, files); !slices.Equal(got, []string{".hidden"}) {
		t.Errorf("collected %q, want [.hidden]: the root prefix must not eat a dotfile's dot", got)
	}
}

func TestCollectLocalMaxFileCount(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "z"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a.txt", "b.txt", "z/c.txt"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(p)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		depth       int
		limit       int64
		collected   int
		leftSomeOut bool
	}{
		{-1, 4, 4, false}, // exactly at the limit
		{-1, 3, 3, true},  // one over
		{0, 2, 2, false},  // the folder after the limit is not listed at depth 0
	} {
		files, notes, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: tc.depth, MaxFileCount: tc.limit}, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("All checks incomplete: more files than maxFileCount (%d); the remaining files were not checked.", tc.limit)
		noted := slices.ContainsFunc(notes, func(m model.Message) bool {
			_, onPackage := m.Source.(model.Repository)
			return m.Content == want && onPackage
		})
		if len(files) != tc.collected || noted != tc.leftSomeOut {
			t.Errorf("depth %d, limit %d: collected %q, notes %v; want %d entries, package note %v", tc.depth, tc.limit, entries(t, files), notes, tc.collected, tc.leftSomeOut)
		}
	}
}

func TestCollectLocalUnreadableFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any folder")
	}
	root := depthTestTree(t)
	for _, tc := range []struct{ dir, on string }{{"d1/d2", "d1/d2"}, {".", ""}} {
		dir := filepath.Join(root, filepath.FromSlash(tc.dir))
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		_, notes, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1}, nil)
		os.Chmod(dir, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		on := ""
		if len(notes) == 1 {
			if f, ok := notes[0].Source.(model.File); ok {
				on = f.RelPath
			}
		}
		if len(notes) != 1 || on != tc.on || notes[0].Content != "Folder contents failed: the folder could not be read." || notes[0].Detail == "" {
			t.Errorf("%s: notes %+v, want one failed note on %q with the error as detail", tc.dir, notes, tc.on)
		}
	}
}

func TestCollectLocalJunk(t *testing.T) {
	root := depthTestTree(t)
	junk := func(f model.File) bool { return f.IsDir && f.Name == "d1" && f.RelPath == "d1" }
	files, notes, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1, MaxFileCount: 2}, junk)
	if err != nil {
		t.Fatal(err)
	}
	if got := entries(t, files); !slices.Equal(got, []string{"d1/", "f0.txt"}) {
		t.Errorf("collected %v, want [d1/ f0.txt]: a junk folder is listed, not entered, and its files do not count", got)
	}
	if len(notes) != 0 {
		t.Errorf("notes %v, want none", notes)
	}
}
