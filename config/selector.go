// A Selector matches a subject against unanchored RE2 patterns: exclude wins
// over include, an empty include list admits everything. It is immutable and
// shared by all workers.

package config

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"
)

// errEmptyPattern rejects an empty pattern: as a regex it would match everything,
// as a literal nothing.
var errEmptyPattern = errors.New("empty pattern")

// errUnknownSubject rejects a subject other than "name" or "path".
var errUnknownSubject = errors.New(`unknown subject (want "name" or "path")`)

// Subject names the string a selector matches against. The dispatch site knows
// its own scope and extracts it: file scope passes the file's base name or its
// collection-relative path, archive scopes the member path or its base slice.
type Subject uint8

const (
	SubjectName Subject = iota // base name
	SubjectPath                // collection-relative path
)

func (s Subject) String() string {
	switch s {
	case SubjectName:
		return "name"
	case SubjectPath:
		return "path"
	default:
		return fmt.Sprintf("subject(%d)", uint8(s))
	}
}

// ParseSubject maps the declared subject onto its Subject. The empty string is
// the default, "name".
func ParseSubject(s string) (Subject, error) {
	switch s {
	case "", "name":
		return SubjectName, nil
	case "path":
		return SubjectPath, nil
	default:
		return SubjectName, errUnknownSubject
	}
}

// SelectorSpec is the declarative form of a selector, as it arrives from TOML: strings
// only, validated by Compile.
type SelectorSpec struct {
	Rule       string // rule name, used for error attribution only
	Subject    string // "name" (default) or "path"
	IgnoreCase bool
	Include    []string
	Exclude    []string
}

// SelectorFault is one rejected field of a SelectorSpec. It is itself an error, so errors.As
// pulls it out of a SelectorError and errors.Is reaches the sentinel below it.
type SelectorFault struct {
	Field string // "include", "exclude" or "subject"
	Index int    // position in the list, -1 for "subject"
	Value string
	Err   error
}

func (f SelectorFault) Error() string {
	if f.Index < 0 {
		return fmt.Sprintf("%s %q: %v", f.Field, f.Value, f.Err)
	}
	return fmt.Sprintf("%s[%d] %q: %v", f.Field, f.Index, f.Value, f.Err)
}

func (f SelectorFault) Unwrap() error { return f.Err }

// SelectorError reports every fault of one rule at once, so a config author sees
// all bad patterns from one run instead of one per run.
type SelectorError struct {
	Rule   string
	Faults []SelectorFault
}

func (e *SelectorError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "selector for rule %q: ", e.Rule)
	for i, f := range e.Faults {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(f.Error())
	}
	return b.String()
}

// Unwrap exposes the individual faults to errors.Is and errors.As.
func (e *SelectorError) Unwrap() []error {
	errs := make([]error, len(e.Faults))
	for i, f := range e.Faults {
		errs[i] = f
	}
	return errs
}

// match strategies. The regex is always compiled and always correct; the
// literal modes are the fast path over it.
const (
	modeRegex uint8 = iota
	modeLiteral
	modeLiteralFold
)

type pattern struct {
	re    *regexp.Regexp // the matcher for modeRegex, the fallback for the rest
	lit   string         // literal text, modeLiteral only
	litLo []byte         // ASCII-lowered literal text, modeLiteralFold only
	mode  uint8
}

func (p *pattern) match(sc *Scratch) bool {
	switch p.mode {
	case modeLiteral:
		return strings.Contains(sc.subject, p.lit)
	case modeLiteralFold:
		if lowered, ok := sc.lowered(); ok {
			return bytes.Contains(lowered, p.litLo)
		}
	}
	return p.re.MatchString(sc.subject)
}

// Selector decides whether one subject is admitted. The zero value is the empty
// selector: it admits everything and filters nothing.
type Selector struct {
	include    []pattern
	exclude    []pattern
	unionLits  []string // literals for a union pre-filter, unionOK only
	subject    Subject
	ignoreCase bool
	unionOK    bool
}

// CompileSelector validates and compiles a SelectorSpec once, at load. On error
// it returns the zero value, which admits everything: the error must stop the load.
func CompileSelector(spec SelectorSpec) (Selector, error) {
	var sel Selector
	var faults []SelectorFault

	subject, err := ParseSubject(spec.Subject)
	if err != nil {
		faults = append(faults, SelectorFault{Field: "subject", Index: -1, Value: spec.Subject, Err: err})
	}
	sel.subject = subject
	sel.ignoreCase = spec.IgnoreCase
	sel.include, faults = compileList("include", spec.Include, spec.IgnoreCase, faults)
	sel.exclude, faults = compileList("exclude", spec.Exclude, spec.IgnoreCase, faults)
	if len(faults) > 0 {
		return Selector{}, &SelectorError{Rule: spec.Rule, Faults: faults}
	}
	sel.buildUnion()
	return sel, nil
}

// buildUnion precomputes the union pre-filter contribution: every include
// pattern must be a case-sensitive literal, and there must be at least one.
func (s *Selector) buildUnion() {
	if len(s.include) == 0 || s.ignoreCase {
		return
	}
	lits := make([]string, 0, len(s.include))
	for i := range s.include {
		if s.include[i].mode != modeLiteral {
			return
		}
		lits = append(lits, s.include[i].lit)
	}
	s.unionLits, s.unionOK = lits, true
}

func compileList(field string, patterns []string, ignoreCase bool, faults []SelectorFault) ([]pattern, []SelectorFault) {
	if len(patterns) == 0 {
		return nil, faults
	}
	compiled := make([]pattern, 0, len(patterns))
	for i, src := range patterns {
		p, err := compilePattern(src, ignoreCase)
		if err != nil {
			faults = append(faults, SelectorFault{Field: field, Index: i, Value: src, Err: err})
			continue
		}
		compiled = append(compiled, p)
	}
	return compiled, faults
}

func compilePattern(src string, ignoreCase bool) (pattern, error) {
	if src == "" {
		return pattern{}, errEmptyPattern
	}
	tree, err := syntax.Parse(src, syntax.Perl)
	if err != nil {
		return pattern{}, err
	}
	if isEmptyMatch(tree.Simplify()) {
		return pattern{}, errEmptyPattern
	}
	probe, err := regexp.Compile(src)
	if err != nil {
		return pattern{}, err
	}
	p := pattern{re: probe}
	if ignoreCase {
		// Prefix form, not "(?i:" + src + ")": the group form appends a ")"
		// that an unterminated \Q in src would swallow, failing the load with a
		// parse error about an expression the operator never wrote.
		folded, err := regexp.Compile("(?i)" + src)
		if err != nil {
			return pattern{}, err
		}
		p.re = folded
	}

	// The literal text comes from the unfolded pattern: a FoldCase literal
	// stores its runes case-folded, which is not what the subject contains.
	lit, complete := probe.LiteralPrefix()
	if !complete || lit == "" || !isPlainLiteral(src, ignoreCase) {
		return p, nil
	}
	switch {
	case !ignoreCase:
		p.lit, p.mode = lit, modeLiteral
	case isASCII(lit):
		p.litLo, p.mode = lowerASCII(lit), modeLiteralFold
	default:
		// A non-ASCII literal cannot be found in an ASCII-folded scratch, so
		// the engine keeps this one.
	}
	return p, nil
}

// isPlainLiteral reports whether the expression the engine matches is a plain
// literal. It parses the folded form: under ignoreCase "(?-i:...)" makes a
// literal-looking source case-sensitive again, so the raw source would mislead.
func isPlainLiteral(src string, ignoreCase bool) bool {
	if ignoreCase {
		src = "(?i:" + src + ")"
	}
	re, err := syntax.Parse(src, syntax.Perl)
	if err != nil || re.Op != syntax.OpLiteral {
		return false
	}
	if ignoreCase {
		return re.Flags&syntax.FoldCase != 0
	}
	return re.Flags&syntax.FoldCase == 0
}

// isEmptyMatch reports whether the pattern only spells the empty string.
// Patterns that merely CAN match empty ("a*") are not empty patterns.
func isEmptyMatch(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch:
		return true
	case syntax.OpCapture:
		return len(re.Sub) == 1 && isEmptyMatch(re.Sub[0])
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func lowerASCII(s string) []byte {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return b
}

// MatchScratch reports whether the Scratch's subject (see Scratch.Set) is
// admitted: rejected by any exclude pattern, otherwise admitted by any include
// pattern, and admitted outright when there is no include pattern.
func (s *Selector) MatchScratch(sc *Scratch) bool {
	for i := range s.exclude {
		if s.exclude[i].match(sc) {
			return false
		}
	}
	if len(s.include) == 0 {
		return true
	}
	for i := range s.include {
		if s.include[i].match(sc) {
			return true
		}
	}
	return false
}

// Subject returns the declared subject, so dispatch code extracts the right
// string for the scope it is in.
func (s *Selector) Subject() Subject { return s.subject }

// Unfiltered reports whether the selector holds no pattern at all, i.e. admits
// every subject. Callers that would copy a file set to narrow it skip the copy.
func (s *Selector) Unfiltered() bool { return len(s.include) == 0 && len(s.exclude) == 0 }

// UnionLiterals returns the literals this selector contributes to a union
// pre-filter (as literal text: `\.log` is reported as `.log`), and whether it
// may take part at all - see the package doc.
func (s *Selector) UnionLiterals() (lits []string, ok bool) {
	if !s.unionOK {
		return nil, false
	}
	lits = make([]string, len(s.unionLits))
	copy(lits, s.unionLits)
	return lits, true
}

// Scratch carries one subject through a set of selectors. A Selector is shared
// across worker goroutines and therefore holds no buffer of its own; each
// goroutine keeps its own Scratch. The zero value is ready to use.
type Scratch struct {
	subject string
	lower   []byte
	valid   bool // lower is current for subject
	usable  bool // lower may be scanned, meaningful when valid
}

// Set points the scratch at the next subject. Folding is deferred to the first
// ignoreCase literal pattern that needs it, so a case-sensitive rule set never
// pays for it.
func (sc *Scratch) Set(subject string) {
	sc.subject = subject
	sc.valid = false
}

// lowered folds the subject once per Set. ok is false when the subject holds a
// rune that RE2's Unicode simple folding maps onto ASCII but an ASCII fold does
// not.
func (sc *Scratch) lowered() ([]byte, bool) {
	if sc.valid {
		return sc.lower, sc.usable
	}
	buf := append(sc.lower[:0], sc.subject...)
	usable := true
	for i := range buf {
		c := buf[i]
		if c < utf8.RuneSelf {
			if c >= 'A' && c <= 'Z' {
				buf[i] = c + ('a' - 'A')
			}
			continue
		}
		if (c == 0xC5 && i+1 < len(buf) && buf[i+1] == 0xBF) ||
			(c == 0xE2 && i+2 < len(buf) && buf[i+1] == 0x84 && buf[i+2] == 0xAA) {
			usable = false
			break
		}
	}
	sc.lower, sc.valid, sc.usable = buf, true, usable
	return buf, usable
}
