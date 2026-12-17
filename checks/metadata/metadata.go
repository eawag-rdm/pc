// Package metadata checks a data package's CKAN metadata: each MetadataField
// rule tests one field of the package or of every resource.
package metadata

import (
	"fmt"

	"github.com/eawag-rdm/pc/model"
)

// Package is the metadata of one data package: the package entity, then one
// entity per resource.
type Package struct {
	Entities []*model.Entity
}

// Condition tests a field's values: "" when they pass, else the problem.
type Condition func(values []string) string

// Rule is one condition on one field of an entity of one kind, "package" or
// "resource".
type Rule struct {
	Level string
	Field string
	Test  Condition
}

// Check returns the finding about e when e is of the rule's level and its
// field fails the test.
func (r *Rule) Check(e *model.Entity) (model.Message, bool) {
	if e.Kind != r.Level {
		return model.Message{}, false
	}
	problem := r.Test(e.Fields[r.Field])
	if problem == "" {
		return model.Message{}, false
	}
	return model.NewFinding(e, fmt.Sprintf("%s %q, field %q: %s", e.Kind, e.Name, r.Field, problem)), true
}
