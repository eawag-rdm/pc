package checks

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// The check names, as configs spell them.
const (
	OnlyASCII       = "HasOnlyASCII"
	NoWhiteSpace    = "HasNoWhiteSpace"
	FreeOfKeywords  = "IsFreeOfKeywords"
	ValidName       = "IsValidName"
	SpecialChars    = "HasFileNameSpecialChars"
	NameTooLong     = "IsFileNameTooLong"
	FreeOfSecrets   = config.SecretsCheck
	Readme          = "HasReadme"
	ReadmeTOC       = "ReadMeContainsTOC"
	NotPublisherPDF = "IsNotPublisherPDF"
	MetadataField   = "MetadataField"
)

// Registry is the list of checks pc knows, in the order their default rules
// and findings come.
type Registry []CheckType

func (r Registry) lookup(name string) (CheckType, bool) {
	i := slices.IndexFunc(r, func(def CheckType) bool { return def.Name == name })
	if i < 0 {
		return CheckType{}, false
	}
	return r[i], true
}

// NewRegistry returns the check registry as a constructed value, not an init()-populated global.
func NewRegistry() Registry {
	return Registry{
		{Name: OnlyASCII, Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasOnlyASCII), RunFile: runNameRules},
		// Archive members only: CKAN replaces spaces in resource names on download.
		{Name: NoWhiteSpace, Scopes: ScopesOf(ScopeArchiveFileList), Bind: bindNoParams(hasNoWhiteSpace), RunFile: runNameRules},
		{Name: FreeOfKeywords, Scopes: ScopesOf(ScopeFile, ScopeArchiveMember), Bind: bindKeywords, RunFile: runKeywords, required: true},
		{Name: ValidName, Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindValidName, RunFile: runNameRules, required: true},
		{Name: SpecialChars, Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindNoParams(hasSpecialChars), RunFile: runNameRules},
		{Name: NameTooLong, Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindFileNameTooLong, RunFile: runNameRules},
		{Name: FreeOfSecrets, Scopes: ScopesOf(ScopeRepository), Bind: bindSecrets, RunRepository: runRepositoryRules, off: true, start: startSecrets},
		{Name: Readme, Scopes: ScopesOf(ScopeRepository), Bind: bindHasReadme, RunRepository: runRepositoryRules, required: true, prepare: prepareReadmeRules},
		{Name: ReadmeTOC, Scopes: ScopesOf(ScopeRepository), Bind: bindReadMeContainsTOC, RunRepository: runRepositoryRules},
		// Appended last, so its finding comes last per file.
		{Name: NotPublisherPDF, Scopes: ScopesOf(ScopeFile, ScopeArchiveFileList), Bind: bindPublisherPDF, RunFile: runPublisherPDF, off: true},
		{Name: MetadataField, Bind: bindMetadataField, noDefault: true},
	}
}

// noParams is the dedup key of a check that reads no parameters: every rule of
// such a check binds the same scan, so all of them are one unit - the zero-size
// key makes any two of them equal.
type noParams struct{}

// bindNoParams binds a check that takes no parameters at all: the rule carries
// nothing but its selector, and the zero RuleSpec is as good as any other.
func bindNoParams(check func(model.File) []model.Message) func(config.RuleSpec, *config.GeneralConfig) (*BoundRule, error) {
	return func(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
		if err := rejectParams(spec); err != nil {
			return nil, err
		}
		return &BoundRule{
			Rules: []string{spec.Name},
			units: []unit{{
				scan: func(_ context.Context, file model.File, _, _ [][]byte) []model.Message {
					return check(file)
				},
				key: unitKeyOf(noParams{}),
			}},
		}, nil
	}
}

// ruleSets returns a rule's parameter sets, the unit the batched runners loop
// over: each [rule.params] table, and each [[rule.params]] entry, is one set.
func ruleSets(spec config.RuleSpec, allowed ...string) ([]map[string]interface{}, error) {
	for _, set := range spec.Params {
		keys := make([]string, 0, len(set))
		for key := range set {
			keys = append(keys, key)
		}
		sort.Strings(keys) // map order is random; the reported key must not be
		for _, key := range keys {
			if !slices.Contains(allowed, key) {
				if len(allowed) == 0 {
					return nil, fmt.Errorf("check %q takes no parameters", spec.Check)
				}
				return nil, fmt.Errorf("params: unknown key %q (check %q takes %s)", key, spec.Check, strings.Join(allowed, ", "))
			}
		}
	}
	return spec.Params, nil
}

// rejectParams refuses parameters on a check that takes none, so a typo in a
// section name is a load error rather than a silently inert setting.
func rejectParams(spec config.RuleSpec) error {
	sets, err := ruleSets(spec)
	if err != nil {
		return err
	}
	if len(sets) > 0 {
		return fmt.Errorf("check %q takes no parameters", spec.Check)
	}
	return nil
}

// stringList type-checks one list parameter of one set, once, at load.
func stringList(set map[string]interface{}, key string, index int) ([]string, error) {
	value, present := set[key]
	if !present {
		return nil, fmt.Errorf("parameter set %d: %q is required", index+1, key)
	}
	list, ok := value.([]string)
	if !ok {
		return nil, fmt.Errorf("parameter set %d: %q must be a list of strings, got %T", index+1, key, value)
	}
	return list, nil
}

// stringParam type-checks one string parameter of one set, once, at load.
func stringParam(set map[string]interface{}, key string, index int) (string, error) {
	value, present := set[key]
	if !present {
		return "", fmt.Errorf("parameter set %d: %q is required", index+1, key)
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("parameter set %d: %q must be a string, got %T", index+1, key, value)
	}
	return text, nil
}
