package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/selector"
	"github.com/eawag-rdm/pc/pkg/structs"
)

/*
This file contains tests that need a collection of files. Eg: Checking if a repository has a readme file.
*/

// tocMaxMissingShown caps the file names listed in one TOC message.
const tocMaxMissingShown = 10

// defaultReadmeNames is the readme filename list a rule that configures none is
// bound to. The check's defaults live in its own Bind - default-rule synthesis
// relies on exactly that - and a readme check with NO names would be incoherent
// (it could never find a readme).
var defaultReadmeNames = []string{
	"readme.md", "readme.txt", "readme",
	"read me", "read me.txt", "read me.md",
	"read-me", "read-me.txt", "read-me.md",
	"read_me", "read_me.txt", "read_me.md",
}

// bindReadmeNames type-checks the readme filename list of a rule's parameter
// sets (readme_names), once, at load. HasReadme and ReadMeContainsTOC bind the
// SAME list: "what counts as the readme" must have exactly one definition, so
// ruleSpecs feeds both from one declaration (shareReadmeNames).
func bindReadmeNames(spec config.RuleSpec) ([]string, error) {
	sets, err := ruleSets(spec, "readme_names")
	if err != nil {
		return nil, err
	}
	var names []string
	for i, set := range sets {
		configured, err := stringList(set, "readme_names", i)
		if err != nil {
			return nil, err
		}
		if len(configured) == 0 {
			return nil, fmt.Errorf("parameter set %d: %q must be a non-empty list", i+1, "readme_names")
		}
		names = append(names, configured...)
	}
	if len(names) == 0 {
		return defaultReadmeNames, nil
	}
	return names, nil
}

func bindHasReadme(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	names, err := bindReadmeNames(spec)
	if err != nil {
		return nil, err
	}
	return &BoundRule{
		Rule:  spec.Name,
		Rules: []string{spec.Name},
		applyRepo: func(_ context.Context, repository structs.Repository, _ *Batch, _ *selector.Selector) []structs.Message {
			return hasReadme(repository, names)
		},
	}, nil
}

func bindReadMeContainsTOC(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	names, err := bindReadmeNames(spec)
	if err != nil {
		return nil, err
	}
	return &BoundRule{
		Rule:  spec.Name,
		Rules: []string{spec.Name},
		applyRepo: func(_ context.Context, repository structs.Repository, batch *Batch, _ *selector.Selector) []structs.Message {
			return readMeContainsTOC(repository, names, batch.maxContentScan, batch.logger)
		},
	}, nil
}

// isReadMe reports whether file's name matches one of the readme names
// (case-insensitive, full-filename match).
func isReadMe(file structs.File, names []string) bool {
	lower := strings.ToLower(file.Name)
	for _, name := range names {
		if lower == strings.ToLower(name) {
			return true
		}
	}
	return false
}

// packageReadme returns the readme file at the top level of the package (no
// "/" in its RelPath), the last in list order if there are several; a readme
// in a subfolder or a directory never counts.
func packageReadme(files []structs.File, names []string) (structs.File, bool) {
	var readme structs.File
	found := false
	for _, file := range files {
		if file.IsDir || strings.Contains(file.RelPath, "/") || !isReadMe(file, names) {
			continue
		}
		readme, found = file, true
	}
	return readme, found
}

// Readme File is part of the package
func hasReadme(repository structs.Repository, names []string) []structs.Message {
	if _, ok := packageReadme(repository.Files, names); ok {
		return nil
	}
	return []structs.Message{{Content: "No ReadMe file at the top level of the repository.", Source: repository}}
}

// readMeContainsTOC reports the package files whose names the top-level readme
// does not mention; a readme it cannot read is reported to logger. A readme
// over maxContentScan bytes is not read, like any other content.
func readMeContainsTOC(repository structs.Repository, names []string, maxContentScan int64, logger *output.Logger) []structs.Message {
	// if no readme, the check is not applicable
	readmeFile, ok := packageReadme(repository.Files, names)
	if !ok {
		return nil
	}

	// A stat error is left to the read below, which reports it.
	if info, err := os.Stat(readmeFile.Path); err == nil && info.Size() > maxContentScan {
		reason := fmt.Sprintf("Skipped table-of-contents check: ReadMe file size (%d bytes) exceeds maximum (%d bytes).", info.Size(), maxContentScan)
		return []structs.Message{structs.Skip(readmeFile, reason)}
	}

	// read the content of the readme file
	content, err := os.ReadFile(readmeFile.Path)

	if err != nil {
		logger.FileWarningOf(readmeFile, "Error reading ReadMe file '%s': %v", readmeFile.Path, err)
		reason := "Skipped table-of-contents check: the ReadMe could not be read."
		skip := structs.Skip(readmeFile, reason)
		skip.Transient = readers.IsTransientReadError(err)
		return []structs.Message{skip}
	}

	missing_files := []string{}
	for _, file := range repository.Files {
		if !isReadMe(file, names) {
			nameWithoutSuffix := strings.TrimSuffix(file.Name, filepath.Ext(file.Name))
			if nameWithoutSuffix == "" {
				// A dotfile (.gitignore) is all suffix: an empty search
				// string would always be found, so look for the full name.
				nameWithoutSuffix = file.Name
			}
			if !bytes.Contains(content, []byte(nameWithoutSuffix)) {
				missing_files = append(missing_files, file.Name)
			}
		}
	}
	if len(missing_files) > 0 {
		shown := missing_files
		extra := 0
		if len(missing_files) > tocMaxMissingShown {
			shown = missing_files[:tocMaxMissingShown]
			extra = len(missing_files) - tocMaxMissingShown
		}
		message := "ReadMe file is missing a complete table of contents for this repository. Missing files are: '" + strings.Join(shown, "', '") + "'"
		if extra > 0 {
			message += fmt.Sprintf(" +%d more", extra)
		}
		return []structs.Message{{Content: message, Source: repository}}
	}
	return nil
}
