// Package metadata checks a data package's CKAN metadata: each package and
// resource field against the Eawag publication rules.
package metadata

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/model"
)

// Rule is a named, deferred validator. Fn receives a field's value(s) and
// returns "" on success or a human-readable problem on failure.
type Rule struct {
	Name string
	Fn   func(values []string) string
}

// Entity is a model.Entity, the source of its messages, with the checks
// registered against its fields.
type Entity struct {
	*model.Entity
	checks []boundCheck // run against Fields by Check
}

// boundCheck ties a field-agnostic Rule to one of its entity's fields.
type boundCheck struct {
	field string
	rule  Rule
}

// Field records a field's values and registers rules against it. Blank values
// are dropped; "false" and "0" are kept. The rules run later, in Check.
func (e *Entity) Field(name string, values []string, rules ...Rule) {
	var kept []string
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			kept = append(kept, s)
		}
	}
	if len(kept) > 0 {
		e.Fields[name] = kept
	}
	for _, r := range rules {
		e.checks = append(e.checks, boundCheck{field: name, rule: r})
	}
}

// CKANMetadata is the collection of entities for one data package.
type CKANMetadata struct {
	Entities []*Entity
}

// Entity creates an entity of the given kind, registers it on m, and returns
// it so the collector can attach fields and checks.
func (m *CKANMetadata) Entity(kind, name string) *Entity {
	e := &Entity{Entity: &model.Entity{Kind: kind, Name: name, Fields: map[string][]string{}}}
	m.Entities = append(m.Entities, e)
	return e
}

// Check runs every rule registered on every entity of m and returns one
// Message per failure.
func Check(m *CKANMetadata) []model.Message {
	if m == nil {
		return nil
	}
	var messages []model.Message
	for _, e := range m.Entities {
		for _, bc := range e.checks {
			problem := bc.rule.Fn(e.Fields[bc.field])
			if problem == "" {
				continue
			}
			m := model.NewFinding(e.Entity, fmt.Sprintf("%s %q, field %q: %s", e.Kind, e.Name, bc.field, problem))
			m.TestName = bc.rule.Name
			messages = append(messages, m)
		}
	}
	return messages
}
