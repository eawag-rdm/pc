package metadata

import "github.com/eawag-rdm/pc/sources"

// FromCKAN maps a CKAN package_show result to one "package" entity plus one
// "resource" entity per resource, with the Eawag publication checks
// registered against them.
func FromCKAN(p *sources.Package) *CKANMetadata {
	m := &CKANMetadata{}

	pkg := m.Entity("package", p.Name.Text())
	pkg.Field("title", one(p.Title.Text()), Required(), titleFormat())
	pkg.Field("author", p.Author, Required(), authorFormat())
	pkg.Field("private", one(p.Private.Text()), Required(), Equals("false"))
	pkg.Field("status", one(p.Status.Text()), Required(), Equals("complete"))
	pkg.Field("review_level", one(p.ReviewLevel.Text()), Required())
	pkg.Field("reviewed_by", one(p.ReviewedBy.Text()), Required())
	pkg.Field("usage_contact", one(p.UsageContact.Text()), Required())

	// embargo: when set, the date must already have passed. The exact CKAN key
	// is assumed to be "embargo" - confirm against a real embargoed package.
	pkg.Field("embargo", one(p.Embargo.Text()), dateExpired())

	for _, r := range p.Resources {
		if r == nil {
			continue
		}
		res := m.Entity("resource", r.Name.Text())
		res.Field("restricted_level", one(r.RestrictedLevel.Text()),
			Required(), Equals("public"))
	}
	return m
}

// one wraps a single value as a slice for Entity.Field, which drops a blank
// value and leaves the field unset.
func one(v string) []string { return []string{v} }
