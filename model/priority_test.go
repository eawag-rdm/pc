package model

import (
	"strings"
	"testing"
)

func TestParsePriority(t *testing.T) {
	for _, tt := range []struct {
		p           Priority
		name, label string
	}{
		{PriorityMust, "must", "Must fix"},
		{PriorityShould, "should", "Should fix"},
		{PriorityRecommended, "recommended", "Recommended to fix"},
	} {
		if got := tt.p.String(); got != tt.name {
			t.Errorf("%d.String() = %q, want %q", tt.p, got, tt.name)
		}
		if got := tt.p.Label(); got != tt.label {
			t.Errorf("%d.Label() = %q, want %q", tt.p, got, tt.label)
		}
		got, err := ParsePriority(tt.name)
		if err != nil || got != tt.p {
			t.Errorf("ParsePriority(%q) = %v, %v, want %v", tt.name, got, err, tt.p)
		}
	}
	for _, s := range []string{"", "Must"} {
		got, err := ParsePriority(s)
		if err == nil {
			t.Errorf("ParsePriority(%q) = %v, want an error", s, got)
			continue
		}
		if want := "want one of must, should, recommended"; !strings.Contains(err.Error(), want) {
			t.Errorf("ParsePriority(%q) error %q does not name the levels", s, err)
		}
	}
}
