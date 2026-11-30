package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/rivo/tview"
)

// The tabs with a list come first; App.sel is indexed by them.
const (
	tabFiles = iota
	tabChecks
)

// tabs are the views, in the order of the HTML report: its list of files,
// then its tabs. count is the number in the tab bar; write writes the details
// pane, for the selected row in a tab with a list. Every write asks the page
// for each entry it lists.
var tabs = [...]struct {
	name  string
	count func(*App) int
	write func(*App, *page)
}{
	tabFiles:  {"Files", func(a *App) int { return len(a.files) }, (*App).writeFile},
	tabChecks: {"Checks", func(a *App) int { return len(a.data.Checks) }, (*App).writeCheck},
	{"Rules", func(a *App) int { return len(a.data.Rules) }, (*App).writeRules},
	{"Metadata", func(a *App) int { return len(a.data.Metadata) }, (*App).writeMetadata},
	{"Skipped", func(a *App) int { return a.data.Summary.FilesSkipped }, (*App).writeSkipped},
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

// rows is the list's content: the open tab's rows, read from the report when
// a row is drawn. Nothing is kept per row.
type rows struct {
	tview.TableContentReadOnly
	a *App
}

func (r rows) GetRowCount() int {
	if r.a.tab == tabChecks {
		return len(r.a.data.Checks)
	}
	return len(r.a.files)
}

func (r rows) GetColumnCount() int { return 2 }

// GetCell is a row's number of findings, then its label: a long label is cut
// off, the number never. A file with skips alone says so.
func (r rows) GetCell(row, column int) *tview.TableCell {
	var (
		label    string
		findings int
		priority model.Priority
	)
	if r.a.tab == tabChecks {
		check := r.a.data.Checks[row]
		label, findings = check.Check, check.Findings
	} else {
		f, fs, _ := r.a.file(row)
		label, findings, priority = subjectLabel(f), len(fs), mostUrgent(fs)
	}
	if column == 0 {
		if findings == 0 && r.a.tab == tabFiles {
			return tview.NewTableCell(none("skip")).SetAlign(tview.AlignRight)
		}
		return tview.NewTableCell(priorityText(priority, strconv.Itoa(findings))).SetAlign(tview.AlignRight)
	}
	return tview.NewTableCell(safeText(label)).SetExpansion(1)
}

// file is a row of the Files list: the file, its findings and its skips;
// a nil file with the repository's for the repository.
func (a *App) file(row int) (*report.Subject, []report.Finding, []report.Skip) {
	if e := a.files[row]; e != repoEntry {
		f := &a.data.Files[e]
		return f, f.Findings, f.Skipped
	}
	return nil, a.data.Repository.Findings, a.data.Repository.Skipped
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

// mostUrgent is the most urgent priority among findings, none without one.
func mostUrgent(findings []report.Finding) model.Priority {
	p := model.PriorityNone
	for _, f := range findings {
		if p == model.PriorityNone || f.Priority != model.PriorityNone && f.Priority < p {
			p = f.Priority
		}
	}
	return p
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

// writeFile writes what pc found in the selected file: its findings, then
// the checks that skipped it.
func (a *App) writeFile(p *page) {
	row := a.row()
	if row < 0 {
		if a.data.Timestamp.IsZero() {
			p.WriteString(none("No results yet."))
		} else {
			p.WriteString(none("No file has a finding or a skip."))
		}
		return
	}
	f, findings, skips := a.file(row)
	writeHeading(p, safeText(subjectLabel(f)))
	if f != nil {
		p.WriteString("Name: " + safeText(f.Name) + "\n")
		p.WriteString("Path: " + safeText(f.Path) + "\n")
		if f.Archive != "" {
			p.WriteString("Archive: " + safeText(f.Archive) + "\n")
		}
	}
	fmt.Fprintf(p, "\n[green]Findings (%d)[-]\n", len(findings))

	// A rule's message is shown under the first finding that names the rule.
	var shown map[string]bool
	for i, finding := range findings {
		if !p.next() {
			continue
		}
		writeFinding(p, i+1, "[aqua]"+safeText(finding.Check)+"[-]", finding)
		for _, rule := range finding.Rules {
			msg := a.ruleMessage(rule)
			if msg == "" || shown[rule] {
				continue
			}
			if shown == nil {
				shown = make(map[string]bool)
			}
			shown[rule] = true
			p.WriteString("   [::d]" + safeText(rule+": "+msg) + "[::-]\n")
		}
	}

	if len(skips) > 0 {
		fmt.Fprintf(p, "\n[green]Skipped (%d)[-]\n", len(skips))
	}
	for i, skip := range skips {
		if p.next() {
			fmt.Fprintf(p, "\n[aqua]%d. %s[-]\n   %s\n", i+1, safeText(skip.Check), safeText(skip.Reason))
		}
	}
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
	// pass over the findings. A rule keeps the hits the page has room for;
	// more counts the others.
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

// writeSkipped writes every skip notice, over the files, the members and the
// repository; the heading counts files (Summary.FilesSkipped).
func (a *App) writeSkipped(p *page) {
	write := func(label string, skips []report.Skip) {
		for _, skip := range skips {
			if !p.next() {
				continue
			}
			if p.n == 1 {
				writeHeading(p, fmt.Sprintf("Skipped files (%d)", a.data.Summary.FilesSkipped))
			}
			fmt.Fprintf(p, "\n[aqua]%d.[-] %s\n", p.n, safeText(label))
			if skip.Check != "" {
				p.WriteString("   [::d]Check: " + safeText(skip.Check) + "[::-]\n")
			}
			p.WriteString("   [::d]Reason: " + safeText(skip.Reason) + "[::-]\n")
		}
	}
	for i := range a.data.Files {
		write(subjectLabel(&a.data.Files[i]), a.data.Files[i].Skipped)
	}
	write(repositoryLabel, a.data.Repository.Skipped)
	if p.n == 0 {
		p.WriteString(none("No skipped files."))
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
// enough: it skips tags whose URL field holds other characters, and those
// reach the terminal as OSC 8 hyperlinks. Text ending in a non-ASCII rune also
// gets a final tagBreak, so a Prepend rune cannot join a tag written after it.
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
