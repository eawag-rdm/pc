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
	Finding Kind = iota // the data breaks a rule
	Warning             // pc's own limit or rule left a part of the data unchecked, or checked in part
	Error               // something failed while reading or checking
)

// Subtype names what a note is about; findings have none.
type Subtype uint8

const (
	NoSubtype Subtype = iota
	ContentScan
	SecretsScan
	NameChecks
	ContentAndNameChecks
	TOCCheck
	AllChecks
	CheckRun // the check named by Cause.Name, after an internal error
	FolderContents
	Resource
	PublisherCheck
)

var subtypeNames = [...]string{"", "ContentScan", "SecretsScan", "NameChecks", "ContentAndNameChecks", "TOCCheck", "AllChecks", "Check", "FolderContents", "Resource", "PublisherCheck"}

// Message is one finding or note about Source.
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
	// Partial marks a note about a subject that was checked in part.
	Partial bool
	// Detail is the system's error text behind a note, for the operator only:
	// no report shows it.
	Detail string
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

// NewNote notes that what was not done on src, for c; it was done in part
// when c's reason has a "not done" text and c is not Unscanned. The reason
// decides the kind.
func NewNote(src Source, what Subtype, c Cause) Message {
	t := &texts[c.Reason]
	partial := t.notDone != "" && !c.Unscanned
	m := Message{Kind: t.kind, Subtype: what, Partial: partial, Content: note(what, c, partial), Source: src, Transient: c.Transient}
	if c.Err != nil {
		m.Detail = c.Err.Error()
	}
	return m
}

// CauseNotes words what a reader could not read of src: a member cause is
// about that member.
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
		out = append(out, NewNote(subject, what, c))
	}
	return out
}

// Type names a note by its kind, whether it is partial and its subtype, e.g.
// "SkippedContentScan" or "FailedContentScan"; "" for a finding.
func (m Message) Type() string {
	switch {
	case m.Kind == Finding:
		return ""
	case m.Partial:
		return "Incomplete" + subtypeNames[m.Subtype]
	case m.Kind == Error:
		return "Failed" + subtypeNames[m.Subtype]
	}
	return "Skipped" + subtypeNames[m.Subtype]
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
