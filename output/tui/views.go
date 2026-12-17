package tui

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
)

// The tabs with a list come first; App.sel is indexed by them.
const (
	tabFiles = iota
	tabChecks
)

// tabs are the views, in the order of the HTML report: its list of files, then
// its tabs. count is the number in the tab bar; write writes the details pane,
// for the selected row in a tab with a list.
var tabs = [...]struct {
	name  string
	count func(*App) int
	write func(*App, *page)
}{
	tabFiles:  {"Files", (*App).listedFiles, (*App).writeFile},
	tabChecks: {"Checks", func(a *App) int { return len(a.data.Checks) }, (*App).writeCheck},
	{"Rules", func(a *App) int { return len(a.data.Rules) }, (*App).writeRules},
	{"Metadata", func(a *App) int { return len(a.data.Metadata) }, (*App).writeMetadata},
	{"PDFs", func(a *App) int { return len(a.data.PDFFiles) }, (*App).writePDFs},
	{"Warnings", func(a *App) int { return a.notes[0] }, func(a *App, p *page) { a.writeNotes(p, false) }},
	{"Errors", func(a *App) int { return a.notes[1] }, func(a *App, p *page) { a.writeNotes(p, true) }},
}

// page is the details text being written. It counts the entries of the
// view and takes the first max of them.
type page struct {
	strings.Builder
	n, max int
}

// next counts one entry and reports whether it is to be written.
func (p *page) next() bool {
	p.n++
	return p.n <= p.max
}

// listed reports whether the open tab has a list beside the details.
func (a *App) listed() bool {
	return a.tab <= tabChecks
}

// row is the selected row of the open tab's list, -1 without one.
func (a *App) row() int {
	if !a.listed() || a.sel[a.tab] >= (rows{a: a}).GetRowCount() {
		return -1
	}
	return a.sel[a.tab]
}

// repositoryLabel names the repository wherever a subject's label stands.
const repositoryLabel = "Repository"

// subjectLabel is the label of a file.
func subjectLabel(f *report.Subject) string {
	return report.Label(f.Archive, f.Path)
}

// priorityColors colours the levels by position, most urgent first; the
// levels past the list stay plain, so renaming a level changes nothing.
var priorityColors = [...]string{"red", "yellow", "aqua"}

// The colours of the words "warning" and "error": warnings in the yellow of
// "Should fix", like the HTML report's amber; errors in fuchsia, apart from
// the red of "Must fix".
const warningColor, errorColor = "yellow", "fuchsia"

// priorityColor is p's colour, "" for a level without one.
func priorityColor(p model.Priority) string {
	if i := slices.Index(model.Priorities(), p); i >= 0 && i < len(priorityColors) {
		return priorityColors[i]
	}
	return ""
}

// priorityText is text in p's colour.
func priorityText(p model.Priority, text string) string {
	color := priorityColor(p)
	if color == "" {
		return safeText(text)
	}
	return "[" + color + "]" + safeText(text) + "[-]"
}

// badge is text on p's colour, like the HTML report's priority badge.
func badge(p model.Priority, text string) string {
	color := priorityColor(p)
	if color == "" {
		return "[::r] " + safeText(text) + " [::-]"
	}
	return "[black:" + color + "] " + safeText(text) + " [-:-]"
}

// none is the line of a view that has nothing to show.
func none(text string) string {
	return "[::d]" + text + "[::-]"
}

// writeHeading writes a view's heading.
func writeHeading(p *page, text string) {
	p.WriteString("[yellow::b]" + text + "[-::-]\n")
}

// writeFinding writes finding number n under head, which is safe for
// display: the check in a file's details, the file in a check's.
func writeFinding(p *page, n int, head string, f report.Finding) {
	fmt.Fprintf(p, "\n[aqua]%d.[-] %s %s\n   %s\n", n, badge(f.Priority, f.Priority.Label()), head, safeText(f.Message))
}

// ruleMessage is the message of the rule named name, "" when it has none.
func (a *App) ruleMessage(name string) string {
	i, ok := slices.BinarySearchFunc(a.data.Rules, name, func(rc report.RuleCount, name string) int {
		return strings.Compare(rc.Rule, name)
	})
	if !ok {
		return ""
	}
	return a.data.Rules[i].Message
}

// writeRuleMessages writes under a finding the message of each of its rules
// that is not in shown yet, so a message stands under the first finding that
// names its rule.
func (a *App) writeRuleMessages(p *page, f report.Finding, shown map[string]bool) {
	for _, rule := range f.Rules {
		if msg := a.ruleMessage(rule); msg != "" && !shown[rule] {
			shown[rule] = true
			p.WriteString("   [::d]" + safeText(rule+": "+msg) + "[::-]\n")
		}
	}
}

// entityLabel names a metadata entity wherever a subject's label stands.
func entityLabel(e *report.Entity) string {
	return e.Kind + ": " + e.Name
}

// writeCheck writes the selected check's findings over the files, the
// members, the repository and the metadata, in the report's order.
func (a *App) writeCheck(p *page) {
	row := a.row()
	if row < 0 {
		p.WriteString(none("No check reported a finding."))
		return
	}
	check := a.data.Checks[row]
	writeHeading(p, safeText(check.Check))
	fmt.Fprintf(p, "\n[green]Findings (%d)[-]\n", check.Findings)

	write := func(label string, findings []report.Finding) {
		for _, f := range findings {
			if f.Check == check.Check && p.next() {
				writeFinding(p, p.n, "[aqua]"+safeText(label)+"[-]", f)
			}
		}
	}
	for i := range a.data.Files {
		if f := &a.data.Files[i]; len(f.Findings) > 0 {
			write(subjectLabel(f), f.Findings)
		}
	}
	write(repositoryLabel, a.data.Repository.Findings)
	for i := range a.data.Metadata {
		write(entityLabel(&a.data.Metadata[i]), a.data.Metadata[i].Findings)
	}
}

// writeRules writes each rule with its own data and the subjects it flagged.
func (a *App) writeRules(p *page) {
	if len(a.data.Rules) == 0 {
		p.WriteString(none("No rule findings."))
		return
	}

	// hit is a subject a rule flagged and how many findings name the rule.
	type hit struct {
		label string
		n     int
	}
	// A finding of two rules counts once for each, and once in the total.
	hits := make(map[string][]hit, len(a.data.Rules))
	more := make(map[string]int)
	counts := make(map[string]int)
	total := 0
	add := func(label string, findings []report.Finding) {
		clear(counts)
		for _, f := range findings {
			if len(f.Rules) > 0 {
				total++
			}
			for _, rule := range f.Rules {
				counts[rule]++
			}
		}
		for rule, n := range counts {
			if len(hits[rule]) < p.max {
				hits[rule] = append(hits[rule], hit{label, n})
			} else {
				more[rule]++
			}
		}
	}
	for i := range a.data.Files {
		if f := &a.data.Files[i]; len(f.Findings) > 0 {
			add(subjectLabel(f), f.Findings)
		}
	}
	add(repositoryLabel, a.data.Repository.Findings)
	for i := range a.data.Metadata {
		add(entityLabel(&a.data.Metadata[i]), a.data.Metadata[i].Findings)
	}

	writeHeading(p, fmt.Sprintf("Rule findings (%d)", total))
	for _, rule := range a.data.Rules {
		fmt.Fprintf(p, "\n[green]%s (%d)[-] %s\n", safeText(rule.Rule), rule.Findings, badge(rule.Priority, rule.Priority.Label()))
		if rule.Message != "" {
			p.WriteString(safeText(rule.Message) + "\n")
		}
		p.WriteString("[::d]Check: " + safeText(rule.Check) + "[::-]\n")
		for i, h := range hits[rule.Rule] {
			if p.next() {
				fmt.Fprintf(p, "[aqua]%d.[-] %s [::d](%d)[::-]\n", i+1, safeText(h.label), h.n)
			}
		}
		p.n += more[rule.Rule]
	}
}

// writeMetadata writes the metadata entities with their findings.
func (a *App) writeMetadata(p *page) {
	if len(a.data.Metadata) == 0 {
		p.WriteString(none("No metadata findings."))
		return
	}
	writeHeading(p, fmt.Sprintf("Metadata findings (%d)", a.data.Summary.MetadataFindings))
	shown := make(map[string]bool)
	for i := range a.data.Metadata {
		entity := &a.data.Metadata[i]
		p.WriteString("\n[green]" + safeText(entityLabel(entity)) + "[-]\n")
		for j, finding := range entity.Findings {
			if p.next() {
				writeFinding(p, j+1, "[aqua]"+safeText(finding.Check)+"[-]", finding)
				a.writeRuleMessages(p, finding, shown)
			}
		}
	}
}

// eachNote calls do for every error (or every warning) and its subject's label, in the report's order.
func eachNote(r *report.Report, errors bool, do func(label string, n report.Note)) {
	pick := func(warnings, errs []report.Note) []report.Note {
		if errors {
			return errs
		}
		return warnings
	}
	for i := range r.Files {
		for _, n := range pick(r.Files[i].Warnings, r.Files[i].Errors) {
			do(subjectLabel(&r.Files[i]), n)
		}
	}
	for _, n := range pick(r.Repository.Warnings, r.Repository.Errors) {
		do(repositoryLabel, n)
	}
}

// writeNotes writes every warning, or with errors every error.
func (a *App) writeNotes(p *page, errors bool) {
	heading, empty, n := "Warnings", "No warnings.", a.notes[0]
	if errors {
		heading, empty, n = "Errors", "No errors.", a.notes[1]
	}
	if n == 0 {
		p.WriteString(none(empty))
		return
	}
	writeHeading(p, fmt.Sprintf("%s (%d)", heading, n))
	eachNote(a.data, errors, func(label string, note report.Note) {
		if !p.next() {
			return
		}
		fmt.Fprintf(p, "\n[aqua]%d.[-] %s\n", p.n, safeText(label))
		if note.Check != "" {
			p.WriteString("   [::d]Check: " + safeText(note.Check) + "[::-]\n")
		}
		p.WriteString("   [::d]Reason: " + safeText(note.Reason) + "[::-]\n")
	})
}

// writePDFs writes the PDF files the run saw.
func (a *App) writePDFs(p *page) {
	if len(a.data.PDFFiles) == 0 {
		p.WriteString(none("No PDF files found."))
		return
	}
	writeHeading(p, fmt.Sprintf("PDFs (%d)", len(a.data.PDFFiles)))
	p.WriteByte('\n')
	for i, file := range a.data.PDFFiles {
		if p.next() {
			fmt.Fprintf(p, "[aqua]%d.[-] %s\n", i+1, safeText(report.Label(file.Archive, file.Path)))
		}
	}
}

// tagBreak follows every '[' of untrusted text: tview opens a tag only when
// the byte after '[' is a letter, digit, '"', '#', ':' or '-', and U+034F
// (combining grapheme joiner) is invisible, zero-width and no line break.
const tagBreak = "͏"

// safeText prepares untrusted text for a tview widget. tview.Escape is not
// enough: it skips tags whose URL field holds other characters, and those reach
// the terminal as OSC 8 hyperlinks.
func safeText(s string) string {
	s = report.TermSafe(s)
	nonASCIIEnd := s != "" && s[len(s)-1] >= utf8.RuneSelf
	if !nonASCIIEnd && !strings.Contains(s, "[") {
		return s
	}
	s = strings.ReplaceAll(s, "[", "["+tagBreak)
	if nonASCIIEnd {
		s += tagBreak
	}
	return s
}
