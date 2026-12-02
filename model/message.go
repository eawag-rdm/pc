package model

// Source identifies what a Message refers to: a File, a Repository or an
// *Entity.
type Source interface{}

// Entity is a unit of a package's metadata: a "package" or a "resource".
type Entity struct {
	Kind   string              // "package" | "resource"
	Name   string              // human-readable label
	Fields map[string][]string // field name -> values (blanks dropped)
}

// Kind is what a Message is.
type Kind uint8

const (
	Finding Kind = iota // a check failed: counts as an issue
	Skip                // a part of the data was not checked at all
	Warning             // a part was checked only in part
)

// Subtype names what a skip or warning is about; findings have none.
type Subtype uint8

const (
	NoSubtype Subtype = iota
	ContentScan
	SecretsScan
	NameChecks
	ContentAndNameChecks
	TOCCheck
	AllChecks
	SomeChecks
	CheckRun // the check named by Cause.Name, after an internal error
	FolderContents
	Resource
)

var subtypeNames = [...]string{"", "ContentScan", "SecretsScan", "NameChecks", "ContentAndNameChecks", "TOCCheck", "AllChecks", "SomeChecks", "Check", "FolderContents", "Resource"}

// Message is one finding, skip or warning about Source.
type Message struct {
	// Content is the finding's text, or the note's sentence from the text table.
	Content string
	Source  Source
	// Check is the check that produced the message; empty on engine notes.
	Check string
	// Rules names every configured rule a finding came from.
	Rules []string
	// Transient marks a scan that could not read something it should have been
	// able to; the server does not cache a result holding one.
	Transient bool
	Kind      Kind
	Subtype   Subtype
}

// RuleInfo is a declared rule's own data, which the outputs show with its
// findings.
type RuleInfo struct {
	Message  string   // explains the rule's findings; empty: none
	Priority Priority // as configured, else DefaultPriority
}

// NewFinding is a failed check's message about src.
func NewFinding(src Source, text string) Message {
	return Message{Content: text, Source: src}
}

// NewSkip notes that what was not done on src, for c.
func NewSkip(src Source, what Subtype, c Cause) Message {
	return note(Skip, src, what, c)
}

// NewWarning notes that what was done on src only in part, for c.
func NewWarning(src Source, what Subtype, c Cause) Message {
	return note(Warning, src, what, c)
}

// CauseNotes words what a reader could not read of src: a member cause is
// about that member. A reason with a "not done" part is a warning, unless
// nothing was scanned.
func CauseNotes(what Subtype, src File, causes []Cause) []Message {
	if len(causes) == 0 {
		return nil
	}
	out := make([]Message, 0, len(causes))
	for _, c := range causes {
		var subject Source = src
		if c.Level == CauseMember && c.Member != "" {
			subject = NewMember(src, c.Member, c.Size)
		}
		kind := Skip
		if texts[c.Reason].notDone != "" && !c.Unscanned {
			kind = Warning
		}
		out = append(out, note(kind, subject, what, c))
	}
	return out
}

// Type names the kind and subtype of a note, e.g. "SkippedContentScan"; ""
// for a finding.
func (m Message) Type() string {
	switch m.Kind {
	case Skip:
		return "Skipped" + subtypeNames[m.Subtype]
	case Warning:
		return "Incomplete" + subtypeNames[m.Subtype]
	}
	return ""
}

// AnyTransient reports whether any of msgs records something the scan could not read.
func AnyTransient(msgs []Message) bool {
	for _, m := range msgs {
		if m.Transient {
			return true
		}
	}
	return false
}
