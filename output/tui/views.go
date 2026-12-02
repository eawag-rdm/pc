package tui

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output"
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
	{"Skipped", func(a *App) int { return a.data.Summary.FilesSkipped }, func(a *App, p *page) { a.writeNotes(p, false) }},
	{"Scanned in part", func(a *App) int { return a.data.Summary.FilesIncomplete }, func(a *App, p *page) { a.writeNotes(p, true) }},
	{"PDFs", func(a *App) int { return len(a.data.PDFFiles) }, (*App).writePDFs},
	{"Warnings", func(a *App) int { return len(a.data.Warnings) }, func(a *App, p *page) {
		writeNotices(p, "Warnings", "yellow", a.data.Warnings)
	}},
	{"Errors", func(a *App) int { return len(a.data.Errors) }, func(a *App, p *page) {
		writeNotices(p, "Errors", "red", a.data.Errors)
	}},
}

// maxEntries is the number of entries the details list before A is asked
// for, as in the HTML report: a long list costs time at every selection.
const maxEntries = 200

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

// subjectLabel is the label of a file, of the repository for nil.
func subjectLabel(f *report.Subject) string {
	if f == nil {
		return repositoryLabel
	}
	return report.Label(f.Archive, f.Path)
}

// priorityColors colours the levels by position, most urgent first; the
// levels past the list stay plain, so renaming a level changes nothing.
var priorityColors = [...]string{"red", "yellow", "aqua"}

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

// writeCheck writes the selected check's findings over the files, the
// members and the repository, in the report's order.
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
}

// writeRules writes each rule with its own data and the subjects it flagged.
func (a *App) writeRules(p *page) {
	if len(a.data.Rules) == 0 {
		p.WriteString(none("No rule findings."))
		return
	}

	// hit is one subject a rule flagged (nil: the repository) and the number
	// of its findings that name the rule.
	type hit struct {
		subject *report.Subject
		n       int
	}
	// The subjects of each rule, in the report's order, and the number of
	// findings that name a rule (one finding of two rules counts once): one
	// pass over the findings.
	hits := make(map[string][]hit, len(a.data.Rules))
	more := make(map[string]int)
	counts := make(map[string]int)
	total := 0
	add := func(subject *report.Subject, findings []report.Finding) {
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
				hits[rule] = append(hits[rule], hit{subject, n})
			} else {
				more[rule]++
			}
		}
	}
	for i := range a.data.Files {
		if f := &a.data.Files[i]; len(f.Findings) > 0 {
			add(f, f.Findings)
		}
	}
	add(nil, a.data.Repository.Findings)

	writeHeading(p, fmt.Sprintf("Rule findings (%d)", total))
	for _, rule := range a.data.Rules {
		fmt.Fprintf(p, "\n[green]%s (%d)[-] %s\n", safeText(rule.Rule), rule.Findings, badge(rule.Priority, rule.Priority.Label()))
		if rule.Message != "" {
			p.WriteString(safeText(rule.Message) + "\n")
		}
		p.WriteString("[::d]Check: " + safeText(rule.Check) + "[::-]\n")
		for i, h := range hits[rule.Rule] {
			if p.next() {
				fmt.Fprintf(p, "[aqua]%d.[-] %s [::d](%d)[::-]\n", i+1, safeText(subjectLabel(h.subject)), h.n)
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
	for _, entity := range a.data.Metadata {
		p.WriteString("\n[green]" + safeText(entity.Kind+": "+entity.Name) + "[-]\n")
		for i, finding := range entity.Findings {
			if p.next() {
				writeFinding(p, i+1, "[aqua]"+safeText(finding.Check)+"[-]", finding)
			}
		}
	}
}

// writeNotes writes every skip note, or with incomplete every note of a part
// scan, over the files, the members and the repository; the heading counts files.
func (a *App) writeNotes(p *page, incomplete bool) {
	heading, files, empty := "Skipped files", a.data.Summary.FilesSkipped, "No skipped files."
	pick := func(skipped, part []report.Note) []report.Note { return skipped }
	if incomplete {
		heading, files, empty = "Files scanned in part", a.data.Summary.FilesIncomplete, "No file was scanned in part."
		pick = func(skipped, part []report.Note) []report.Note { return part }
	}
	write := func(label string, notes []report.Note) {
		for _, note := range notes {
			if !p.next() {
				continue
			}
			if p.n == 1 {
				writeHeading(p, fmt.Sprintf("%s (%d)", heading, files))
			}
			fmt.Fprintf(p, "\n[aqua]%d.[-] %s\n", p.n, safeText(label))
			if note.Check != "" {
				p.WriteString("   [::d]Check: " + safeText(note.Check) + "[::-]\n")
			}
			p.WriteString("   [::d]Reason: " + safeText(note.Reason) + "[::-]\n")
		}
	}
	for i := range a.data.Files {
		write(subjectLabel(&a.data.Files[i]), pick(a.data.Files[i].Skipped, a.data.Files[i].Incomplete))
	}
	write(repositoryLabel, pick(a.data.Repository.Skipped, a.data.Repository.Incomplete))
	if p.n == 0 {
		p.WriteString(none(empty))
	}
}

// writePDFs writes the PDF files the run saw.
func (a *App) writePDFs(p *page) {
	if len(a.data.PDFFiles) == 0 {
		p.WriteString(none("No PDF files found."))
		return
	}
	writeHeading(p, fmt.Sprintf("PDF files (%d)", len(a.data.PDFFiles)))
	p.WriteByte('\n')
	for i, file := range a.data.PDFFiles {
		if p.next() {
			fmt.Fprintf(p, "[aqua]%d.[-] %s\n", i+1, safeText(report.Label(file.Archive, file.Path)))
		}
	}
}

// writeNotices writes the run's warnings or errors under title: each with
// its timestamp and, when it names one, the file it concerns, as plain and
// HTML show it.
func writeNotices(p *page, title, color string, notices []report.Notice) {
	if len(notices) == 0 {
		p.WriteString(none("No " + strings.ToLower(title) + "."))
		return
	}
	writeHeading(p, fmt.Sprintf("%s (%d)", title, len(notices)))
	p.WriteByte('\n')
	for i, n := range notices {
		if !p.next() {
			continue
		}
		name := n.Name
		if n.Path != "" {
			name = report.Label(n.Archive, n.Path)
		}
		text := n.Message
		if name != "" {
			text = name + ": " + text
		}
		fmt.Fprintf(p, "[%s]%d.[-] [::d]%s[::-] %s\n", color, i+1, safeText(n.Timestamp), safeText(text))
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
	s = output.TermSafe(s)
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
