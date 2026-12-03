package model

import (
	"fmt"
	"strings"
)

// Priority is how urgent a finding is to fix. A lower value is more urgent.
// The zero value is PriorityNone: warnings and errors have it.
type Priority uint8

// The levels, most urgent first. levels below names them.
const (
	PriorityNone Priority = iota
	PriorityMust
	PriorityShould
	PriorityRecommended
)

// DefaultPriority is the level of a rule that sets none, and of a finding no
// declared rule produced.
const DefaultPriority = PriorityShould

// MetadataPriority is the priority of every metadata finding: each metadata
// check is a condition of publication.
const MetadataPriority = PriorityMust

// levels is the one list of the levels: the name the config and the JSON use,
// and the label the outputs show. Index = Priority.
var levels = [...]struct{ name, label string }{
	PriorityNone:        {"", ""},
	PriorityMust:        {"must", "Must fix"},
	PriorityShould:      {"should", "Should fix"},
	PriorityRecommended: {"recommended", "Recommended to fix"},
}

// Priorities returns every level, most urgent first.
func Priorities() []Priority {
	ps := make([]Priority, 0, len(levels)-1)
	for p := PriorityMust; int(p) < len(levels); p++ {
		ps = append(ps, p)
	}
	return ps
}

// ParsePriority is the level named s. An unknown name, "" included, is an
// error naming the levels.
func ParsePriority(s string) (Priority, error) {
	names := make([]string, 0, len(levels)-1)
	for _, p := range Priorities() {
		if levels[p].name == s {
			return p, nil
		}
		names = append(names, levels[p].name)
	}
	return PriorityNone, fmt.Errorf("unknown priority %q (want one of %s)", s, strings.Join(names, ", "))
}

// String is the level's name in the config and the JSON; "" for none.
func (p Priority) String() string {
	if int(p) < len(levels) {
		return levels[p].name
	}
	return ""
}

// MarshalText writes the level as its name: the JSON's priority.
func (p Priority) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// Label is how the outputs show the level, e.g. "Must fix"; "" for none.
func (p Priority) Label() string {
	if int(p) < len(levels) {
		return levels[p].label
	}
	return ""
}
