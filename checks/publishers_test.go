package checks

import (
	"regexp"
	"testing"
)

// TestPublisherPrefixes pins the table's shape: every key is a DOI prefix, and
// the prefixes of preprint servers, open-access-only publishers and data
// repositories stay out of it.
func TestPublisherPrefixes(t *testing.T) {
	prefix := regexp.MustCompile(`^10\.\d{4,9}$`)
	for p, name := range publishers {
		if !prefix.MatchString(p) {
			t.Errorf("%q is not a DOI prefix", p)
		}
		if name == "" {
			t.Errorf("%s has no publisher name", p)
		}
	}
	for _, p := range []string{
		"10.1101", "10.2139", "10.21203", "10.22541", "10.31223", "10.48550", // preprints
		"10.3390", "10.3389", "10.1371", "10.5194", "10.1186", "10.7554", "10.7717", "10.1155", // open access only
		"10.5281", "10.16904", "10.1594", "10.5061", "10.6084", // data repositories
	} {
		if name, listed := publishers[p]; listed {
			t.Errorf("%s (%s) must not be listed", p, name)
		}
	}
}
