package checks

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/model"
)

// MetadataPriority is the priority of every metadata finding: each metadata
// check is a condition of publication. The checks are not rules yet, so it is
// fixed here.
const MetadataPriority = model.PriorityMust

// MetaRule is a named, deferred validator. Fn receives a field's value(s) and
// returns "" on success or a human-readable problem on failure.
type MetaRule struct {
	Name string
	Fn   func(values []string) string
}

// MetaEntity is the uniform unit of metadata - a "package" or a "resource" (or a
// future kind). It owns its fields and the checks registered against them.
type MetaEntity struct {
	Kind   string              // "package" | "resource"
	Name   string              // human-readable label
	Fields map[string][]string // field name -> values (blanks dropped)
	checks []boundCheck        // run against Fields by RunMetadataChecks
}

// boundCheck ties a MetaRule to one of its entity's fields. A MetaRule is
// field-agnostic, so the field it targets is recorded alongside it.
type boundCheck struct {
	field string
	rule  MetaRule
}

// Field records a field's values and registers zero or more checks against it
// in one atomic call. Blank/whitespace-only values are dropped; "false" and
// "0" are kept. The checks are stored, not run - see RunMetadataChecks.
func (e *MetaEntity) Field(name string, values []string, rules ...MetaRule) {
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
	Entities []*MetaEntity
}

// Entity creates an entity of the given kind, registers it on m, and returns
// it so the collector can attach fields and checks.
func (m *CKANMetadata) Entity(kind, name string) *MetaEntity {
	e := &MetaEntity{Kind: kind, Name: name, Fields: map[string][]string{}}
	m.Entities = append(m.Entities, e)
	return e
}

// RunMetadataChecks executes every check registered on every entity of m and returns
// one Message per failure. It is the deferred counterpart to the registration
// a collector performs while mapping its source document.
func RunMetadataChecks(m *CKANMetadata) []model.Message {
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
			messages = append(messages, model.Message{
				Content: fmt.Sprintf("%s %q, field %q: %s",
					e.Kind, e.Name, bc.field, problem),
				Source:   e,
				TestName: bc.rule.Name,
			})
		}
	}
	return messages
}
