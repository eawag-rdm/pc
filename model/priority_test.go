package model

import (
	"slices"
	"strings"
	"testing"
)

// TestPriorities pins the levels, most urgent first, and that a lower value
// is more urgent.
func TestPriorities(t *testing.T) {
	got := Priorities()
	want := []Priority{PriorityMust, PriorityShould, PriorityRecommended}
	if !slices.Equal(got, want) {
		t.Fatalf("Priorities() = %v, want %v", got, want)
	}
	if !slices.IsSorted(got) {
		t.Errorf("Priorities() = %v, not most urgent first", got)
	}
	if DefaultPriority != PriorityShould {
		t.Errorf("DefaultPriority = %v, want should", DefaultPriority)
	}
}

// TestParsePriority: each level's name parses back to it; an unknown name,
// "" and a name in other case are errors naming the levels.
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
	for _, s := range []string{"", "high", "Must", "none"} {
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

// TestPriorityNone: the zero value and an out-of-range value print as "".
func TestPriorityNone(t *testing.T) {
	for _, p := range []Priority{PriorityNone, Priority(200)} {
		if p.String() != "" || p.Label() != "" {
			t.Errorf("Priority(%d) = %q / %q, want empty", p, p.String(), p.Label())
		}
	}
}
