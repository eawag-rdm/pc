package checks

import "github.com/eawag-rdm/pc/sources"

// NewCkanMetadata maps a CKAN package_show result into a CkanMetadata: one "package"
// entity plus one "resource" entity per resource, with the Eawag publication
// checks registered against them.
//
// This is the pure mapping step - no IO - so it is fully unit-testable.
// Booleans and numbers are read as their JSON spelling, so the model stays
// uniformly string-typed; a missing or null field reads as "".
func NewCkanMetadata(p *sources.Package) *CkanMetadata {
	m := &CkanMetadata{}

	pkg := m.Entity("package", p.Name.Text())
	pkg.Field("title", one(p.Title.Text()), MetaRequired(), MetaTitleFormat())
	pkg.Field("author", p.Author, MetaRequired(), MetaAuthorFormat())
	pkg.Field("private", one(p.Private.Text()), MetaRequired(), MetaEquals("false"))
	pkg.Field("status", one(p.Status.Text()), MetaRequired(), MetaEquals("complete"))
	pkg.Field("review_level", one(p.ReviewLevel.Text()), MetaRequired())
	pkg.Field("reviewed_by", one(p.ReviewedBy.Text()), MetaRequired())
	pkg.Field("usage_contact", one(p.UsageContact.Text()), MetaRequired())

	// embargo: when set, the date must already have passed. MetaDateExpired passes
	// when the field is absent (nothing to check). The exact CKAN key is
	// assumed to be "embargo" - confirm against a real embargoed package.
	pkg.Field("embargo", one(p.Embargo.Text()), MetaDateExpired())

	for _, r := range p.Resources {
		if r == nil {
			continue
		}
		res := m.Entity("resource", r.Name.Text())
		res.Field("restricted_level", one(r.RestrictedLevel.Text()),
			MetaRequired(), MetaEquals("public"))
	}
	return m
}

// one wraps a single scalar value as a slice for MetaEntity.Field. A blank value
// is dropped by MetaEntity.Field, leaving the field unset.
func one(v string) []string { return []string{v} }
