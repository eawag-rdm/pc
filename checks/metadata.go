package checks

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/checks/metadata"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// metadataConditions are the conditions a MetadataField rule chooses one of.
var metadataConditions = []string{"required", "equals", "one_of", "matches", "first_matches", "date_passed"}

// bindMetadataField binds the rule's level, field and condition.
func bindMetadataField(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	if len(spec.Include) > 0 || len(spec.Exclude) > 0 || spec.Subject != "" {
		return nil, fmt.Errorf("check %q reads no files: remove include, exclude and subject", spec.Check)
	}
	sets, err := ruleSets(spec, append([]string{"level", "field"}, metadataConditions...)...)
	if err != nil {
		return nil, err
	}
	if len(sets) != 1 {
		return nil, fmt.Errorf("check %q takes one parameter set: level, field and one condition", spec.Check)
	}
	set := sets[0]
	level, err := stringParam(set, "level", 0)
	if err != nil {
		return nil, err
	}
	if level != "package" && level != "resource" {
		return nil, fmt.Errorf(`"level" must be "package" or "resource", got %q`, level)
	}
	field, err := stringParam(set, "field", 0)
	if err != nil {
		return nil, err
	}
	if field == "" {
		return nil, fmt.Errorf(`parameter set 1: "field" is empty`)
	}
	var named []string
	for _, key := range metadataConditions {
		if _, present := set[key]; present {
			named = append(named, key)
		}
	}
	if len(named) != 1 {
		return nil, fmt.Errorf("check %q takes exactly one condition of %s, got %d", spec.Check, strings.Join(metadataConditions, ", "), len(named))
	}
	test, err := metadataCondition(spec, set, named[0])
	if err != nil {
		return nil, err
	}
	return &BoundRule{Rules: []string{spec.Name}, field: &metadata.Rule{Level: level, Field: field, Test: test}}, nil
}

// metadataCondition type-checks the condition key of set. ignoreCase folds the
// texts and the patterns.
func metadataCondition(spec config.RuleSpec, set map[string]interface{}, key string) (metadata.Condition, error) {
	switch key {
	case "required", "date_passed":
		if set[key] != true {
			return nil, fmt.Errorf("%q must be true", key)
		}
		if spec.IgnoreCase {
			return nil, fmt.Errorf("ignoreCase does nothing for %q; remove it", key)
		}
		if key == "required" {
			return metadata.Required(), nil
		}
		return metadata.DatePassed(), nil
	case "one_of":
		allowed, err := stringList(set, key, 0)
		if err != nil {
			return nil, err
		}
		if len(allowed) == 0 {
			return nil, fmt.Errorf(`parameter set 1: "one_of" is empty`)
		}
		return metadata.OneOf(allowed, spec.IgnoreCase), nil
	}
	text, err := stringParam(set, key, 0)
	if err != nil {
		return nil, err
	}
	if key == "equals" {
		return metadata.Equals(text, spec.IgnoreCase), nil
	}
	match, err := config.CompilePattern(text, spec.IgnoreCase)
	if err != nil {
		return nil, fmt.Errorf("%q pattern %q: %w", key, text, err)
	}
	if key == "first_matches" {
		return metadata.FirstMatches(match), nil
	}
	return metadata.Matches(match), nil
}

// checkMetadata runs the MetadataField rules over every entity of md, the
// package first; nil md (a local folder) has nothing to check.
func (p *Plan) checkMetadata(md *metadata.Package) []model.Message {
	if md == nil {
		return nil
	}
	var messages []model.Message
	for _, e := range md.Entities {
		for _, rule := range p.metadata {
			if m, failed := rule.field.Check(e); failed {
				m.Check, m.Rules = MetadataField, rule.Rules
				messages = append(messages, m)
			}
		}
	}
	return messages
}
