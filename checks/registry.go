package checks

import (
	"context"

	"github.com/eawag-rdm/pc/model"
)

// Registry holds every registered check.
type Registry struct {
	defs  []CheckType
	index map[string]int
}

func (r Registry) lookup(name string) (CheckType, bool) {
	i, known := r.index[name]
	if !known {
		return CheckType{}, false
	}
	return r.defs[i], true
}

// checkDefs returns the definitions in declared order, as a copy: the order is
// load-bearing, so a caller must not be able to reorder the registry's own
// slice through it.
func (r Registry) checkDefs() []CheckType {
	return append([]CheckType(nil), r.defs...)
}

// len returns the number of registered checks.
func (r Registry) len() int { return len(r.defs) }

// NewRegistry returns the check registry: a constructed value, never an
// init()-populated global, so a caller always knows where it came from.
func NewRegistry() Registry {
	defs := []CheckType{
		{Name: "HasOnlyASCII", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasOnlyASCII), RunFile: runNameRules},
		// Archive members only: CKAN replaces spaces in resource names on download.
		{Name: "HasNoWhiteSpace", Scopes: ScopesOf(ScopeArchiveFileList), Bind: bindNoParams(hasNoWhiteSpace), RunFile: runNameRules},
		{Name: "IsFreeOfKeywords", Scopes: ScopesOf(ScopeFile, ScopeArchiveMember), Bind: bindKeywords, RunFile: runKeywords},
		{Name: "IsValidName", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindValidName, RunFile: runNameRules},
		{Name: "HasFileNameSpecialChars", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasFileNameSpecialChars), RunFile: runNameRules},
		{Name: "IsFileNameTooLong", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindFileNameTooLong, RunFile: runNameRules},
		{Name: "IsFreeOfSecrets", Scopes: ScopesOf(ScopeRepository), Bind: bindSecrets, RunRepository: runRepositoryRules},
		{Name: "HasReadme", Scopes: ScopesOf(ScopeRepository), Bind: bindHasReadme, RunRepository: runRepositoryRules},
		{Name: "ReadMeContainsTOC", Scopes: ScopesOf(ScopeRepository), Bind: bindReadMeContainsTOC, RunRepository: runRepositoryRules},
		// Appended last, so its finding comes last per file.
		{Name: "IsNotPublisherPDF", Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindPublisherPDF, RunFile: runPublisherPDF},
	}
	index := make(map[string]int, len(defs))
	for i, def := range defs {
		index[def.Name] = i
	}
	return Registry{defs: defs, index: index}
}

// runNameRules is RunFile for the checks that read no content. It repeats
// scanUnits' walk instead of calling it: the call frame is measurable here.
func runNameRules(ctx context.Context, file model.File, _ Scope, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message
	merged := batch.merged
	active := merged.active(rules)
	for i := range merged.units {
		u := &merged.units[i]
		hit := u.mask & active
		if hit == 0 {
			continue
		}
		messages = append(messages, tag(u.attribution(hit), u.scan(ctx, file, nil, nil))...)
	}
	return messages
}

// runRepositoryRules is RunRepository for every repository check: each rule
// sees the repository narrowed by its own selector, and is handed that same
// selector plus the batch's scan bounds - it never reads them back off itself.
func runRepositoryRules(ctx context.Context, repository model.Repository, batch *Batch, rules []*BoundRule) []model.Message {
	var messages []model.Message
	for _, rule := range rules {
		messages = append(messages, tag(rule.Rules, rule.applyRepo(ctx, rule.narrow(repository), batch, &rule.sel))...)
	}
	return messages
}
