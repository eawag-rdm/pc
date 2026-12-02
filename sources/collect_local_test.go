package sources

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

func TestCollectLocal(t *testing.T) {
	tempDir := t.TempDir()

	// Create some temporary files
	files := []struct {
		name string
		size int64
	}{
		{"file1.txt", 100},
		{"file2.txt", 200},
	}

	for _, file := range files {
		path := filepath.Join(tempDir, file.name)
		err := os.WriteFile(path, make([]byte, file.size), 0644)
		if err != nil {
			t.Fatalf("Failed to create temp file: %v", err)
		}
	}

	// Call CollectLocal
	collectedFiles, _, err := CollectLocal(tempDir, config.LocalConfig{}, nil, nil)
	if err != nil {
		t.Fatalf("CollectLocal returned an error: %v", err)
	}

	// Check the number of collected files
	if len(collectedFiles) != len(files) {
		t.Fatalf("Expected %d files, got %d", len(files), len(collectedFiles))
	}

	// Check the details of the collected files
	for i, file := range files {
		if collectedFiles[i].Name != file.name {
			t.Errorf("Expected file name %s, got %s", file.name, collectedFiles[i].Name)
		}
		if collectedFiles[i].Size != file.size {
			t.Errorf("Expected file size %d, got %d", file.size, collectedFiles[i].Size)
		}
	}
}

// depthTestTree creates root/f0.txt, root/d1/f1.txt, root/d1/d2/f2.txt.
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

func collectedNames(files []model.File) []string {
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.Name)
	}
	return names
}

func TestCollectLocalFolderDepth(t *testing.T) {
	root := depthTestTree(t)
	files, _, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: 0}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := collectedNames(files); !slices.Equal(got, []string{"f0.txt"}) {
		t.Errorf("collected %v, want [f0.txt]", got)
	}
	for depth, want := range map[int][]string{
		0:  {"d1: Folder contents skipped: deeper than maxFolderDepth (0)."},
		1:  {"d1/d2: Folder contents skipped: deeper than maxFolderDepth (1)."},
		-1: nil,
	} {
		_, notes, _ := CollectLocal(root, config.LocalConfig{MaxFolderDepth: depth}, nil, nil)
		var got []string
		for _, n := range notes {
			got = append(got, n.Source.(model.File).RelPath+": "+n.Content)
		}
		if !slices.Equal(got, want) || len(notes) > 0 && (notes[0].Kind != model.Skip || !notes[0].Source.(model.File).IsDir) {
			t.Errorf("depth %d: notes %q, want folder skips %q", depth, got, want)
		}
	}
}

// TestCollectLocalRelPath asserts RelPath carries the slash-separated path
// relative to the scanned root, for the unlimited and the depth-limited walk
// alike; a top-level entry's RelPath equals its Name.
func TestCollectLocalRelPath(t *testing.T) {
	root := depthTestTree(t)

	// Keyed by RelPath, which is unique within a scan (Name is not); the value
	// pins the basename that goes with it.
	assertRelPaths := func(t *testing.T, files []model.File, want map[string]string) {
		t.Helper()
		got := make(map[string]string, len(files))
		for _, f := range files {
			if prev, dup := got[f.RelPath]; dup {
				t.Fatalf("RelPath %q collected twice (names %q and %q)", f.RelPath, prev, f.Name)
			}
			got[f.RelPath] = f.Name
		}
		if len(got) != len(want) {
			t.Fatalf("expected %d entries, got %v", len(want), got)
		}
		for rel, name := range want {
			if got[rel] != name {
				t.Errorf("entry %q: Name = %q, want %q", rel, got[rel], name)
			}
		}
	}

	t.Run("unlimited walk", func(t *testing.T) {
		files, _, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		assertRelPaths(t, files, map[string]string{
			"f0.txt":       "f0.txt",
			"d1":           "d1",
			"d1/f1.txt":    "f1.txt",
			"d1/d2":        "d2",
			"d1/d2/f2.txt": "f2.txt",
		})
		for _, f := range files {
			if wantDir := f.Name == "d1" || f.Name == "d2"; f.IsDir != wantDir {
				t.Errorf("entry %q: IsDir = %v, want %v", f.RelPath, f.IsDir, wantDir)
			}
		}
	})

	t.Run("depth-limited walk", func(t *testing.T) {
		files, _, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: 1}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		assertRelPaths(t, files, map[string]string{
			"f0.txt":    "f0.txt",
			"d1":        "d1",
			"d1/f1.txt": "f1.txt",
			"d1/d2":     "d2",
		})
	})

	// The root prefix is cut at a separator boundary only, so scanning "." does
	// not eat the leading dot of a dotfile.
	t.Run("dotfile under a relative root", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".hidden"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Chdir(dir)
		files, _, err := CollectLocal(".", config.LocalConfig{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		assertRelPaths(t, files, map[string]string{".hidden": ".hidden"})
	})
}

func TestCollectLocalMaxFileCount(t *testing.T) {
	root := depthTestTree(t)
	files, _, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1, MaxFileCount: 2}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Errorf("expected exactly 2 collected entries, got %v", collectedNames(files))
	}
}

// TestCollectLocalJunk: a junk folder is collected but not entered, so its
// files do not use up maxFileCount.
func TestCollectLocalJunk(t *testing.T) {
	root := depthTestTree(t)
	junk := func(f model.File) bool { return f.IsDir && f.Name == "d1" && f.RelPath == "d1" }
	logger := &model.Logger{}
	files, _, err := CollectLocal(root, config.LocalConfig{MaxFolderDepth: -1, MaxFileCount: 2}, junk, logger)
	if err != nil {
		t.Fatal(err)
	}
	if got := collectedNames(files); !slices.Equal(got, []string{"d1", "f0.txt"}) {
		t.Errorf("collected %v, want [d1 f0.txt]", got)
	}
	if d := logger.Drain(); len(d) != 0 {
		t.Errorf("diagnostics %v, want none", d)
	}
}
