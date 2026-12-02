package sources

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// LocalCollector reads all files from a local directory; what it cannot read
// it reports to logger. A folder junk reports is collected but not entered;
// a nil junk enters every folder.
func LocalCollector(path string, attrs config.LocalConfig, junk func(model.File) bool, logger *model.Logger) ([]model.File, error) {
	cleanPath := filepath.Clean(path)

	// Check if the path exists before attempting to walk it
	if _, err := os.Stat(cleanPath); err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("path does not exist: %s", cleanPath)
		}
		return nil, fmt.Errorf("cannot access path %s: %w", cleanPath, err)
	}

	foundFiles := []model.File{}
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
			logger.Warning("Warning: error accessing %s: %v", currentPath, err)
			return nil // Continue walking despite errors
		}

		// Skip the root directory itself
		if currentPath == cleanPath {
			return nil
		}

		// SkipAll (not a no-op continue) so the cap bounds worst-case I/O.
		if attrs.MaxFileCount > 0 && int64(len(foundFiles)) >= attrs.MaxFileCount {
			logger.Warning("LocalCollector: maxFileCount (%d) reached; remaining entries under '%s' are not collected", attrs.MaxFileCount, cleanPath)
			return filepath.SkipAll
		}

		rel := filepath.ToSlash(strings.TrimPrefix(currentPath, rootPrefix))

		if d.IsDir() {
			if attrs.MaxFolderDepth == 0 {
				// Top-level-only mode: directories are neither listed nor entered.
				return filepath.SkipDir
			}
			dir := model.ToFile(currentPath, d.Name(), -1, "")
			dir.RelPath = rel
			dir.IsDir = true
			foundFiles = append(foundFiles, dir)
			if (attrs.MaxFolderDepth > 0 && strings.Count(rel, "/") >= attrs.MaxFolderDepth) || (junk != nil && junk(dir)) {
				// Boundary-depth or junk directory: listed but not descended.
				return filepath.SkipDir
			}
		} else {
			info, err := d.Info()
			if err != nil {
				logger.Warning("Warning: could not get info for file %s: %v", currentPath, err)
				return nil
			}
			file := model.ToFile(currentPath, d.Name(), info.Size(), "")
			file.RelPath = rel
			foundFiles = append(foundFiles, file)
		}

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to walk directory %s: %w", cleanPath, err)
	}

	return foundFiles, nil
}
