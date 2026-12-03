package sources

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// CollectLocal reads all files from a local directory; what it cannot read
// gets a note. A folder junk reports is collected but not entered; a nil junk
// enters every folder. A folder below maxFolderDepth is listed with a note, not entered.
func CollectLocal(path string, attrs config.LocalConfig, junk func(model.File) bool) ([]model.File, []model.Message, error) {
	cleanPath := filepath.Clean(path)

	// Check if the path exists before attempting to walk it
	if _, err := os.Stat(cleanPath); err != nil {
		if os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("path does not exist: %s", cleanPath)
		}
		return nil, nil, fmt.Errorf("cannot access path %s: %w", cleanPath, err)
	}

	foundFiles := []model.File{}
	var notes []model.Message
	// Walk paths are built as root + separator + entry, so cutting this prefix
	// yields the repo-relative path as a slice of the walk path - no allocation
	// per entry, and never filepath.Rel (which allocates and canonicalizes).
	sep := string(os.PathSeparator)
	rootPrefix := ""
	if cleanPath != "." {
		rootPrefix = cleanPath
		if !strings.HasSuffix(rootPrefix, sep) {
			rootPrefix += sep
		}
	}

	folder := func(currentPath, name, rel string) model.File {
		dir := model.NewFile(currentPath, name, -1, "")
		dir.RelPath, dir.IsDir = rel, true
		return dir
	}
	// full notes that an entry is left out at maxFileCount; SkipAll then bounds the walk's I/O.
	full := func() bool {
		if attrs.MaxFileCount <= 0 || int64(len(foundFiles)) < attrs.MaxFileCount {
			return false
		}
		notes = append(notes, model.NewNote(model.Repository{}, model.AllChecks, model.Cause{Reason: model.ReasonFileCount, Limit: attrs.MaxFileCount}))
		return true
	}
	err := filepath.WalkDir(cleanPath, func(currentPath string, d os.DirEntry, err error) error {
		rel := filepath.ToSlash(strings.TrimPrefix(currentPath, rootPrefix))
		if err != nil {
			var src model.Source = model.Repository{}
			if currentPath != cleanPath {
				src = folder(currentPath, d.Name(), rel)
			}
			notes = append(notes, model.NewNote(src, model.FolderContents, model.Cause{Reason: model.ReasonFolderUnreadable, Err: err}))
			return nil // Continue walking despite errors
		}

		// Skip the root directory itself
		if currentPath == cleanPath {
			return nil
		}

		if d.IsDir() {
			dir := folder(currentPath, d.Name(), rel)
			if attrs.MaxFolderDepth != 0 {
				// Top-level-only mode (depth 0) lists no directory.
				if full() {
					return filepath.SkipAll
				}
				foundFiles = append(foundFiles, dir)
			}
			if junk != nil && junk(dir) {
				return filepath.SkipDir // listed but not descended
			}
			if attrs.MaxFolderDepth >= 0 && strings.Count(rel, "/") >= attrs.MaxFolderDepth {
				notes = append(notes, model.NewNote(dir, model.FolderContents, model.Cause{Reason: model.ReasonFolderDepth, Limit: int64(attrs.MaxFolderDepth)}))
				return filepath.SkipDir
			}
		} else {
			if full() {
				return filepath.SkipAll
			}
			info, err := d.Info()
			if err != nil {
				file := model.NewFile(currentPath, d.Name(), 0, "")
				file.RelPath = rel
				notes = append(notes, model.NewNote(file, model.AllChecks, model.Cause{Reason: model.ReasonUnreadable, Err: err}))
				return nil
			}
			file := model.NewFile(currentPath, d.Name(), info.Size(), "")
			file.RelPath = rel
			foundFiles = append(foundFiles, file)
		}

		return nil
	})

	if err != nil {
		return nil, nil, fmt.Errorf("failed to walk directory %s: %w", cleanPath, err)
	}

	return foundFiles, notes, nil
}
