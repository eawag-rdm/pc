package collectors

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/structs"
)

func TestLocalCollector(t *testing.T) {
	// Create a temporary directory
	tempDir, err := os.MkdirTemp("", "localcollector_test")
	if err != nil {
		t.Fatalf("Failed to create temp directory: %v", err)
	}
	defer os.RemoveAll(tempDir)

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

	// Call the LocalCollector function
	collectedFiles, err := LocalCollector(tempDir, config.LocalConfig{}, nil)
	if err != nil {
		t.Fatalf("LocalCollector returned an error: %v", err)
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

func collectedNames(files []structs.File) []string {
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.Name)
	}
	return names
}

func TestLocalCollectorFolderDepth(t *testing.T) {
	root := depthTestTree(t)

	t.Run("depth 0 is top-level only", func(t *testing.T) {
		files, err := LocalCollector(root, config.LocalConfig{MaxFolderDepth: 0}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := collectedNames(files); len(got) != 1 || got[0] != "f0.txt" {
			t.Errorf("expected [f0.txt], got %v", got)
		}
	})

	t.Run("depth 1 lists boundary dir but does not descend", func(t *testing.T) {
		files, err := LocalCollector(root, config.LocalConfig{MaxFolderDepth: 1}, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := collectedNames(files)
		want := []string{"d1", "f1.txt", "d2", "f0.txt"}
		for _, w := range want {
			found := false
			for _, g := range got {
				if g == w {
					found = true
				}
			}
			if !found {
				t.Errorf("expected %q in %v", w, got)
			}
		}
		for _, g := range got {
			if g == "f2.txt" {
				t.Errorf("f2.txt is below the depth limit, got %v", got)
			}
		}
	})

	t.Run("depth -1 is unlimited", func(t *testing.T) {
		files, err := LocalCollector(root, config.LocalConfig{MaxFolderDepth: -1}, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := collectedNames(files)
		found := false
		for _, g := range got {
			if g == "f2.txt" {
				found = true
			}
		}
		if !found {
			t.Errorf("depth -1 must recurse without limit, got %v", got)
		}
	})
}

// TestLocalCollectorRelPath asserts RelPath carries the slash-separated path
// relative to the scanned root, for the unlimited and the depth-limited walk
// alike; a top-level entry's RelPath equals its Name.
func TestLocalCollectorRelPath(t *testing.T) {
	root := depthTestTree(t)

	// Keyed by RelPath, which is unique within a scan (Name is not); the value
	// pins the basename that goes with it.
	assertRelPaths := func(t *testing.T, files []structs.File, want map[string]string) {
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
		files, err := LocalCollector(root, config.LocalConfig{MaxFolderDepth: -1}, nil)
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
		files, err := LocalCollector(root, config.LocalConfig{MaxFolderDepth: 1}, nil)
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
		files, err := LocalCollector(".", config.LocalConfig{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		assertRelPaths(t, files, map[string]string{".hidden": ".hidden"})
	})
}

func TestLocalCollectorMaxFileCount(t *testing.T) {
	root := depthTestTree(t)
	files, err := LocalCollector(root, config.LocalConfig{MaxFolderDepth: -1, MaxFileCount: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Errorf("expected exactly 2 collected entries, got %v", collectedNames(files))
	}
}
