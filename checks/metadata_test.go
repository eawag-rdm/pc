package checks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/sources"
)

func TestRequired(t *testing.T) {
	if MetaRequired().Fn(nil) == "" {
		t.Error("Required should fail on no values")
	}
	if msg := MetaRequired().Fn([]string{"x"}); msg != "" {
		t.Errorf("Required should pass with a value, got %q", msg)
	}
}

func TestEquals(t *testing.T) {
	r := MetaEquals("public")
	if msg := r.Fn([]string{"public"}); msg != "" {
		t.Errorf("expected pass, got %q", msg)
	}
	if r.Fn([]string{"same_organization"}) == "" {
		t.Error("expected fail for a non-matching value")
	}
	if msg := r.Fn(nil); msg != "" {
		t.Errorf("Equals should pass vacuously on an absent field, got %q", msg)
	}
	if r.Fn([]string{"public", "secret"}) == "" {
		t.Error("expected fail when one of several values differs")
	}
}

func TestMetaTitleFormat(t *testing.T) {
	if msg := metaTitleFormat().Fn([]string{"Data for: Explaining Crop Residue Management"}); msg != "" {
		t.Errorf("expected pass, got %q", msg)
	}
	if metaTitleFormat().Fn([]string{"Public perception of microplastics pollution"}) == "" {
		t.Error("expected fail for a title without the 'Data for:' prefix")
	}
}

func TestMetaAuthorFormat(t *testing.T) {
	r := metaAuthorFormat()

	pass := [][]string{
		{"Kollmann, Josianne <josianne.kollmann@eawag.ch>"},
		{"Kollmann, Josianne <j@eawag.ch>", "Reckels, Sophie", "Contzen, Nadja"},
		{"Eawag: Swiss Federal Institute of Aquatic Science"},
		{"Eawag: Swiss Federal Institute", "Reckels, Sophie"},
	}
	for _, in := range pass {
		if msg := r.Fn(in); msg != "" {
			t.Errorf("expected pass for %v, got %q", in, msg)
		}
	}

	fail := [][]string{
		{"Contzen, Nadja"},                       // first author, no email
		{"Nadja Contzen <n@x.ch>"},               // first author, no comma
		{"A, B <a@b.ch>", "Sophie"},              // subsequent author, bare name
		{"A, B <a@b.ch>", "C, D <not-an-email>"}, // subsequent author, malformed email
		{"foo: bar"},                             // colon, but not an institution
	}
	for _, in := range fail {
		if r.Fn(in) == "" {
			t.Errorf("expected fail for %v", in)
		}
	}
}

func TestMetaDateExpired(t *testing.T) {
	if msg := metaDateExpired().Fn([]string{"2000-01-01"}); msg != "" {
		t.Errorf("a past date should pass, got %q", msg)
	}
	if msg := metaDateExpired().Fn(nil); msg != "" {
		t.Errorf("an absent embargo should pass, got %q", msg)
	}

	// Future and unparseable values are distinct problems with distinct messages.
	future := metaDateExpired().Fn([]string{"2999-01-01"})
	if !strings.Contains(future, "not yet expired") {
		t.Errorf("a future date should report 'not yet expired', got %q", future)
	}
	invalid := metaDateExpired().Fn([]string{"not-a-date"})
	if !strings.Contains(invalid, "not a recognized date") {
		t.Errorf("an unparseable date should report 'not a recognized date', got %q", invalid)
	}
	both := metaDateExpired().Fn([]string{"not-a-date", "2999-01-01"})
	if !strings.Contains(both, "not a recognized date") || !strings.Contains(both, "not yet expired") {
		t.Errorf("mixed values should report both problems, got %q", both)
	}
}

func loadResult(t *testing.T, file string) *sources.Package {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../testdata", file))
	if err != nil {
		t.Fatalf("read fixture %s: %v", file, err)
	}
	var doc struct{ Result *sources.Package }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse fixture %s: %v", file, err)
	}
	if doc.Result == nil {
		t.Fatalf("fixture %s missing 'result' object", file)
	}
	return doc.Result
}

func countByTest(msgs []model.Message) map[string]int {
	out := map[string]int{}
	for _, m := range msgs {
		out[m.TestName]++
	}
	return out
}

// package_show.json - a "complete" publication package; all resources public.
func TestCKANComplete(t *testing.T) {
	m := NewCKANMetadata(loadResult(t, "package_show.json"))
	if len(m.Entities) != 21 { // 1 package + 20 resources
		t.Fatalf("expected 21 entities, got %d", len(m.Entities))
	}
	by := countByTest(RunMetadataChecks(m))
	// First author "Contzen, Nadja" has no email.
	if by["AuthorFormat"] != 1 {
		t.Errorf("expected 1 AuthorFormat failure, got %d", by["AuthorFormat"])
	}
	// This package has no usage_contact field.
	if by["Required"] != 1 {
		t.Errorf("expected 1 Required failure (usage_contact), got %d", by["Required"])
	}
	// status "complete" and every resource "public".
	if by["Equals"] != 0 {
		t.Errorf("expected 0 Equals failures, got %d", by["Equals"])
	}
	if by["TitleFormat"] != 0 {
		t.Errorf("expected 0 TitleFormat failures, got %d", by["TitleFormat"])
	}
}

// package_show_incomplete.json - an "incomplete" package with restricted resources.
func TestCKANIncomplete(t *testing.T) {
	m := NewCKANMetadata(loadResult(t, "package_show_incomplete.json"))
	if len(m.Entities) != 8 { // 1 package + 7 resources
		t.Fatalf("expected 8 entities, got %d", len(m.Entities))
	}
	by := countByTest(RunMetadataChecks(m))
	// Title does not start with "Data for: ".
	if by["TitleFormat"] != 1 {
		t.Errorf("expected 1 TitleFormat failure, got %d", by["TitleFormat"])
	}
	// status "incomplete" (1) + 6 resources "same_organization" (6).
	if by["Equals"] != 7 {
		t.Errorf("expected 7 Equals failures, got %d", by["Equals"])
	}
	// reviewed_by is empty.
	if by["Required"] != 1 {
		t.Errorf("expected 1 Required failure (reviewed_by), got %d", by["Required"])
	}
	// First author "Kollmann, Josianne <...>" is well-formed.
	if by["AuthorFormat"] != 0 {
		t.Errorf("expected 0 AuthorFormat failures, got %d", by["AuthorFormat"])
	}
}
