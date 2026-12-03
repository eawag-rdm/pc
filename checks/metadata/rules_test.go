package metadata

import (
	"strings"
	"testing"
)

func TestEqualsAbsentFieldPasses(t *testing.T) {
	if msg := Equals("public").Fn(nil); msg != "" {
		t.Errorf("Equals failed on an absent field: %q", msg)
	}
}

func TestMetaAuthorFormat(t *testing.T) {
	r := authorFormat()
	for _, in := range [][]string{
		{"Eawag: Swiss Federal Institute of Aquatic Science"},
		{"Eawag: Swiss Federal Institute", "Reckels, Sophie"},
	} {
		if msg := r.Fn(in); msg != "" {
			t.Errorf("expected pass for %v, got %q", in, msg)
		}
	}
	for _, in := range [][]string{
		{"Nadja Contzen <n@x.ch>"},
		{"A, B <a@b.ch>", "Sophie"},
		{"A, B <a@b.ch>", "C, D <not-an-email>"},
		{"foo: bar"},
	} {
		if r.Fn(in) == "" {
			t.Errorf("expected fail for %v", in)
		}
	}
}

func TestMetaDateExpired(t *testing.T) {
	if msg := dateExpired().Fn([]string{"2000-01-01"}); msg != "" {
		t.Errorf("a past date should pass, got %q", msg)
	}
	future := dateExpired().Fn([]string{"2999-01-01"})
	if !strings.Contains(future, "not yet expired") {
		t.Errorf("a future date should report 'not yet expired', got %q", future)
	}
	invalid := dateExpired().Fn([]string{"not-a-date"})
	if !strings.Contains(invalid, "not a recognized date") {
		t.Errorf("an unparseable date should report 'not a recognized date', got %q", invalid)
	}
}
