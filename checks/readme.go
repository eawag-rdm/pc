package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// defaultReadmeNames is the readme filename list a rule that configures none is
// bound to.
var defaultReadmeNames = []string{"README.md", "README.txt", "README.html"}

// bindReadmeNames type-checks the readme filename list of a rule's parameter
// sets (readme_names), once, at load.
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
		Rules: []string{spec.Name},
		applyRepo: func(_ context.Context, repository model.Repository, _ *Batch, _ *config.Selector) []model.Message {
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
		Rules: []string{spec.Name},
		applyRepo: func(ctx context.Context, repository model.Repository, batch *Batch, _ *config.Selector) []model.Message {
			return readMeContainsTOC(ctx, repository, names, batch)
		},
	}, nil
}

// isReadMe reports whether file's whole name equals one of the readme names,
// upper and lower case included.
func isReadMe(file model.File, names []string) bool {
	return slices.Contains(names, file.Name)
}

func isTopLevelFile(file model.File) bool {
	return !file.IsDir && !strings.Contains(file.RelPath, "/")
}

var readmeSeparators = strings.NewReplacer(" ", "", "_", "", "-", "", ".", "")

func looksLikeReadme(name string) bool {
	return strings.Contains(readmeSeparators.Replace(strings.ToLower(name)), "readme")
}

// packageReadme returns the readme file at the top level of the package, the
// last in list order if there are several.
func packageReadme(files []model.File, names []string) (model.File, bool) {
	var readme model.File
	found := false
	for _, file := range files {
		if isTopLevelFile(file) && isReadMe(file, names) {
			readme, found = file, true
		}
	}
	return readme, found
}

// hasReadme reports a package without a valid readme at its top level and
// names the top-level files that look like a readme under another name.
func hasReadme(repository model.Repository, names []string) []model.Message {
	if _, ok := packageReadme(repository.Files, names); ok {
		return nil
	}
	var lookalikes []string
	for _, file := range repository.Files {
		if isTopLevelFile(file) && looksLikeReadme(file.Name) {
			lookalikes = append(lookalikes, file.Name)
		}
	}
	missing := "No " + oneOf(names) + " at the top level."
	var content string
	switch len(lookalikes) {
	case 0:
		content = missing + " Please add one."
	case 1:
		content = fmt.Sprintf("%s Found '%s'; rename it or add a new file.", missing, lookalikes[0])
	default:
		content = fmt.Sprintf("%s Found '%s'; rename one or add a new file.", missing, strings.Join(lookalikes, "', '"))
	}
	return []model.Message{model.NewFinding(repository, content)}
}

// oneOf words names as "A, B or C".
func oneOf(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// readMeContainsTOC reports files the top-level readme does not mention; an unreadable readme gets a note.
// Over maxFileSize or the memory pool, the readme is not read.
func readMeContainsTOC(ctx context.Context, repository model.Repository, names []string, batch *Batch) []model.Message {
	readmeFile, ok := packageReadme(repository.Files, names)
	if !ok {
		return nil
	}

	var size int64
	if info, err := os.Stat(readmeFile.Path); err == nil {
		if maxFileSize := batch.limits.MaxFileSize; info.Size() > maxFileSize {
			return []model.Message{model.NewNote(readmeFile, model.TOCCheck, model.Cause{Reason: model.ReasonReadmeSize, Limit: maxFileSize})}
		}
		size = info.Size()
	}
	held, causes, ok := parsers.ReserveFile(ctx, batch.pool, size)
	if !ok {
		return model.CauseNotes(model.TOCCheck, readmeFile, causes)
	}
	defer held.Release()

	content, err := os.ReadFile(readmeFile.Path)

	if err != nil {
		return []model.Message{model.NewNote(readmeFile, model.TOCCheck, model.Cause{Reason: model.ReasonReadmeUnreadable, Transient: model.IsTransientRead(err), Err: err})}
	}

	missing_files := []string{}
	for _, file := range repository.Files {
		if !isReadMe(file, names) {
			nameWithoutSuffix := strings.TrimSuffix(file.Name, filepath.Ext(file.Name))
			if nameWithoutSuffix == "" {
				// A dotfile is all suffix: an empty search string would always match, so search the full name.
				nameWithoutSuffix = file.Name
			}
			if !bytes.Contains(content, []byte(nameWithoutSuffix)) {
				missing_files = append(missing_files, file.Name)
			}
		}
	}
	if len(missing_files) > 0 {
		return []model.Message{model.NewFinding(repository, tocIncomplete(missing_files))}
	}
	return nil
}

// tocIncomplete words the files and folders a readme does not list: their
// count, then at most config.TOCMissingShown of their names and how many more
// there are.
func tocIncomplete(missing []string) string {
	count := "1 file or folder is"
	if len(missing) != 1 {
		count = fmt.Sprintf("%d files and folders are", len(missing))
	}
	shown, more := missing, ""
	if len(missing) > config.TOCMissingShown {
		shown = missing[:config.TOCMissingShown]
		more = fmt.Sprintf(" and %d more", len(missing)-config.TOCMissingShown)
	}
	return fmt.Sprintf("The ReadMe's table of contents is incomplete; %s not listed: '%s'%s.",
		count, strings.Join(shown, "', '"), more)
}

// prepareReadmeRules refuses a second HasReadme rule, switched off or not: it
// would be a second definition of what counts as the readme.
func prepareReadmeRules(specs []config.RuleSpec) []error {
	var errs []error
	readme, declared := electReadme(specs)
	if declared > 1 {
		errs = append(errs, fmt.Errorf("check %q allows exactly one rule (it defines what counts as the readme), got %d", Readme, declared))
		readme = nil
	}
	return append(errs, shareReadmeNames(specs, readme)...)
}

// shareReadmeNames makes every ReadMeContainsTOC spec read the parameters of
// readme, the one enabled HasReadme rule; parameters on a TOC rule are refused.
func shareReadmeNames(specs []config.RuleSpec, readme *config.RuleSpec) []error {
	var errs []error
	for i := range specs {
		spec := &specs[i]
		if spec.Check != ReadmeTOC {
			continue
		}
		if len(spec.Params) > 0 {
			errs = append(errs, fmt.Errorf("rule %q: ReadMeContainsTOC takes no parameters (what counts as the readme is the HasReadme rule's readme_names)", spec.Name))
			continue
		}
		if readme == nil {
			continue
		}
		spec.Params = readme.Params
		if strings.HasPrefix(spec.Name, config.DefaultRulePrefix) {
			spec.Include, spec.Exclude = readme.Include, readme.Exclude
			spec.Subject, spec.IgnoreCase = readme.Subject, readme.IgnoreCase
		}
	}
	return errs
}

// electReadme returns the last enabled HasReadme spec, nil when none is
// enabled, and how many HasReadme specs there are.
func electReadme(specs []config.RuleSpec) (readme *config.RuleSpec, declared int) {
	for i := range specs {
		if specs[i].Check != Readme {
			continue
		}
		declared++
		if specs[i].Enabled {
			readme = &specs[i]
		}
	}
	return readme, declared
}
