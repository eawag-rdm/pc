package metadata

import (
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/sources"
)

// FromCKAN reads a CKAN package_show result into one "package" entity plus one
// "resource" entity per resource, each with every top-level field.
func FromCKAN(p *sources.Package) *Package {
	m := &Package{Entities: []*model.Entity{entity("package", p.Name.Text(), p.Fields)}}
	for _, r := range p.Resources {
		if r != nil {
			m.Entities = append(m.Entities, entity("resource", r.Name.Text(), r.Fields))
		}
	}
	return m
}

// entity keeps each field's values trimmed; blank values are dropped, and a
// field left without one is not set.
func entity(kind, name string, fields sources.Fields) *model.Entity {
	e := &model.Entity{Kind: kind, Name: name, Fields: make(map[string][]string, len(fields))}
	for key, value := range fields {
		var kept []string
		for _, text := range value.Texts() {
			if text = strings.TrimSpace(text); text != "" {
				kept = append(kept, text)
			}
		}
		if len(kept) > 0 {
			e.Fields[key] = kept
		}
	}
	return e
}
