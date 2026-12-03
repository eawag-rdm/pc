package sources

import (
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
		files, notes, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: tc.depth}, nil, nil)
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
		if !slices.Equal(got, tc.notes) || len(notes) > 0 && (notes[0].Kind != model.Skip || !notes[0].Source.(model.File).IsDir) {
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
	files, _, err := CollectLocal(".", config.LocalConfig{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := entries(t, files); !slices.Equal(got, []string{".hidden"}) {
		t.Errorf("collected %q, want [.hidden]: the root prefix must not eat a dotfile's dot", got)
	}
}

func TestCollectLocalMaxFileCount(t *testing.T) {
	root := depthTestTree(t)
	files, _, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1, MaxFileCount: 2}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Errorf("expected exactly 2 collected entries, got %q", entries(t, files))
	}
}

func TestCollectLocalJunk(t *testing.T) {
	root := depthTestTree(t)
	junk := func(f model.File) bool { return f.IsDir && f.Name == "d1" && f.RelPath == "d1" }
	logger := &model.Logger{}
	files, _, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1, MaxFileCount: 2}, junk, logger)
	if err != nil {
		t.Fatal(err)
	}
	if got := entries(t, files); !slices.Equal(got, []string{"d1/", "f0.txt"}) {
		t.Errorf("collected %v, want [d1/ f0.txt]: a junk folder is listed, not entered, and its files do not count", got)
	}
	if d := logger.Drain(); len(d) != 0 {
		t.Errorf("diagnostics %v, want none", d)
	}
}
