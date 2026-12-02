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
// it reports to logger. A folder junk reports is collected but not entered;
// a nil junk enters every folder. A folder below maxFolderDepth is listed with a note, not entered.
func CollectLocal(path string, attrs config.LocalConfig, junk func(model.File) bool, logger *model.Logger) ([]model.File, []model.Message, error) {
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

	err := filepath.WalkDir(cleanPath, func(currentPath string, d os.DirEntry, err error) error {
		if err != nil {
			logger.Warn("Warning: error accessing %s: %v", currentPath, err)
			return nil // Continue walking despite errors
		}

		// Skip the root directory itself
		if currentPath == cleanPath {
			return nil
		}

		// SkipAll (not a no-op continue) so the cap bounds worst-case I/O.
		if attrs.MaxFileCount > 0 && int64(len(foundFiles)) >= attrs.MaxFileCount {
			logger.Warn("LocalCollector: maxFileCount (%d) reached; remaining entries under '%s' are not collected", attrs.MaxFileCount, cleanPath)
			return filepath.SkipAll
		}

		rel := filepath.ToSlash(strings.TrimPrefix(currentPath, rootPrefix))

		if d.IsDir() {
			dir := model.NewFile(currentPath, d.Name(), -1, "")
			dir.RelPath = rel
			dir.IsDir = true
			if attrs.MaxFolderDepth != 0 {
				// Top-level-only mode (depth 0) lists no directory.
				foundFiles = append(foundFiles, dir)
			}
			if junk != nil && junk(dir) {
				return filepath.SkipDir // listed but not descended
			}
			if attrs.MaxFolderDepth >= 0 && strings.Count(rel, "/") >= attrs.MaxFolderDepth {
				notes = append(notes, model.NewSkip(dir, model.FolderContents, model.Cause{Reason: model.ReasonFolderDepth, Limit: int64(attrs.MaxFolderDepth)}))
				return filepath.SkipDir
			}
		} else {
			info, err := d.Info()
			if err != nil {
				logger.Warn("Warning: could not get info for file %s: %v", currentPath, err)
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
