package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// The Files list is the overview of the scan: one row per file with its number
// of findings, the repository last.

// topRow is a top-level row of the Files list: a file, or an archive with
// its members.
type topRow struct {
	start    int32          // where its file, or its first member, is in data.Files
	findings int32          // its findings and its members'
	urgent   model.Priority // the most urgent of them
	notes    noteMark       // the worst note of it and its members
}

// noteMark is the worst note of a row of the Files list. Beside a finding
// count it shows as "!" for a warning, "!!" for an error.
type noteMark uint8

const (
	noMark noteMark = iota
	warningMark
	errorMark
)

var (
	markCell  = [...]string{noMark: "  ", warningMark: "! ", errorMark: "!!"} // padded to the widest mark
	markWord  = [...]string{noMark: "", warningMark: "warning", errorMark: "error"}
	markColor = [...]string{noMark: "", warningMark: warningColor, errorMark: errorColor}
)

func worstNote(warnings, errors []report.Note) noteMark {
	switch {
	case len(errors) > 0:
		return errorMark
	case len(warnings) > 0:
		return warningMark
	}
	return noMark
}

// startsRow reports whether files[i] starts a top-level row: a file does,
// and a member after anything but its archive or another member of it. The
// second is the first member of an archive with no finding of its own.
func startsRow(files []report.Subject, i int) bool {
	f := &files[i]
	if f.Archive == "" || i == 0 {
		return true
	}
	before := &files[i-1]
	if before.Archive == "" {
		return f.Archive != before.Path
	}
	return f.Archive != before.Archive
}

// indexLists finds the top-level rows of the report's files, the widest
// count and mark of both lists, and the number of warnings and of errors.
func (a *App) indexLists() {
	r := a.data
	n := 0
	for i := range r.Files {
		if startsRow(r.Files, i) {
			n++
		}
	}
	a.markWidth = 0 // a member's mark is never wider than its archive's
	mark := func(findings int, notes noteMark) {
		if findings > 0 {
			a.markWidth = max(a.markWidth, len(strings.TrimRight(markCell[notes], " ")))
		}
	}
	a.tops = slices.Grow(a.tops[:0], n)
	for i := range r.Files {
		f := &r.Files[i]
		if startsRow(r.Files, i) {
			a.tops = append(a.tops, topRow{start: int32(i)})
		}
		top := &a.tops[len(a.tops)-1]
		top.findings += int32(len(f.Findings))
		top.urgent = mostUrgent(top.urgent, f.Findings)
		top.notes = max(top.notes, worstNote(f.Warnings, f.Errors))
	}
	most := len(r.Repository.Findings)
	mark(most, worstNote(r.Repository.Warnings, r.Repository.Errors))
	for _, top := range a.tops {
		most = max(most, int(top.findings))
		mark(int(top.findings), top.notes)
	}
	a.digits[tabFiles] = len(strconv.Itoa(most))

	most = 0
	for _, check := range r.Checks {
		most = max(most, check.Findings)
	}
	a.digits[tabChecks] = len(strconv.Itoa(most))

	a.notes = [2]int{}
	for i, errors := range []bool{false, true} {
		eachNote(r, errors, func(string, report.Note) { a.notes[i]++ })
	}
}

// listedFiles is the number of files, members and the repository in the
// Files list, unfolded or not.
func (a *App) listedFiles() int {
	return len(a.data.Files) + a.repositoryRows()
}

// repositoryRows is the number of rows the repository has in the Files list:
// one, the last, when it has a finding, a warning or an error.
func (a *App) repositoryRows() int {
	if r := &a.data.Repository; len(r.Findings)+len(r.Warnings)+len(r.Errors) > 0 {
		return 1
	}
	return 0
}

// top is the top-level row g: its file, nil for an archive with no finding
// of its own, and the archive's members.
func (a *App) top(g int) (file *report.Subject, members []report.Subject) {
	end := len(a.data.Files)
	if g+1 < len(a.tops) {
		end = int(a.tops[g+1].start)
	}
	members = a.data.Files[a.tops[g].start:end]
	if members[0].Archive != "" {
		return nil, members
	}
	return &members[0], members[1:]
}

// fold is an unfolded archive of the Files list.
type fold struct {
	top     int32 // its index into tops
	before  int32 // the member rows of the unfolded archives above it
	members int32 // its member rows
}

func (f fold) row() int { return int(f.top + f.before) }

// locate is the top-level row a list row belongs to, and which of its
// members the row is: -1 for the top-level row itself.
func (a *App) locate(row int) (g, member int) {
	i, found := slices.BinarySearchFunc(a.folds, row, func(f fold, row int) int { return cmp.Compare(f.row(), row) })
	if !found {
		i--
	}
	if i < 0 {
		return row, -1
	}
	f := a.folds[i]
	if row <= f.row()+int(f.members) {
		return int(f.top), row - f.row() - 1
	}
	return row - int(f.before+f.members), -1
}

func (a *App) unfolded(g int) bool {
	_, found := a.findFold(g)
	return found
}

func (a *App) findFold(g int) (int, bool) {
	return slices.BinarySearchFunc(a.folds, g, func(f fold, g int) int { return cmp.Compare(int(f.top), g) })
}

// spaceDoes is what Space does on the selected row of the Files list:
// "unfold", "fold", or "" where it does nothing.
func (a *App) spaceDoes() string {
	row := a.row()
	if a.tab != tabFiles || row < 0 {
		return ""
	}
	g, _ := a.locate(row)
	switch {
	case g == len(a.tops):
		return ""
	case a.unfolded(g):
		return "fold"
	}
	if _, members := a.top(g); len(members) > 0 {
		return "unfold"
	}
	return ""
}

// toggle folds or unfolds the archive that row belongs to and returns the
// archive's row; any other row is left as it is and returned.
func (a *App) toggle(row int) int {
	g, member := a.locate(row)
	if g == len(a.tops) {
		return row
	}
	_, members := a.top(g)
	i, found := a.findFold(g)
	switch {
	case found:
		a.folds = slices.Delete(a.folds, i, i+1)
	case len(members) > 0:
		a.folds = slices.Insert(a.folds, i, fold{top: int32(g), members: int32(len(members))})
	default:
		return row
	}
	var before int32
	if i > 0 {
		before = a.folds[i-1].before + a.folds[i-1].members
	}
	for j := i; j < len(a.folds); j++ {
		a.folds[j].before = before
		before += a.folds[j].members
	}
	return row - member - 1
}

// fileRow is a row of the Files list: a file, an archive, a member or the
// repository.
type fileRow struct {
	label    string
	file     *report.Subject  // nil for the repository and an archive with no finding of its own
	findings []report.Finding // its own
	warnings []report.Note
	errors   []report.Note
	members  []report.Subject // an archive's
	unfolded bool             // an archive's members are listed
}

func (a *App) fileRow(row int) fileRow {
	g, member := a.locate(row)
	if g == len(a.tops) {
		repo := &a.data.Repository
		return fileRow{label: repositoryLabel, findings: repo.Findings, warnings: repo.Warnings, errors: repo.Errors}
	}
	file, members := a.top(g)
	if member >= 0 {
		file = &members[member]
		return fileRow{label: report.Label(file.Archive, file.Path), file: file, findings: file.Findings, warnings: file.Warnings, errors: file.Errors}
	}
	if file == nil {
		return fileRow{label: members[0].Archive, members: members, unfolded: a.unfolded(g)}
	}
	return fileRow{label: file.Path, file: file, findings: file.Findings, warnings: file.Warnings, errors: file.Errors, members: members, unfolded: len(members) > 0 && a.unfolded(g)}
}

// listLabel is the row's label in the list: an archive with the mark of its
// fold, a member under its archive by its path inside it.
func (r *fileRow) listLabel() string {
	switch {
	case r.unfolded:
		return "▾ " + safeText(r.label)
	case len(r.members) > 0:
		return "▸ " + safeText(r.label)
	case r.file != nil && r.file.Archive != "":
		return "  └ " + safeText(r.file.Path)
	}
	return safeText(r.label)
}

// count is the number of findings of the Files list's row, the most urgent
// of their priorities and the worst note; an archive's row counts its members too.
func (a *App) count(row int) (int, model.Priority, noteMark) {
	g, member := a.locate(row)
	repo := &a.data.Repository
	findings, warnings, errors := repo.Findings, repo.Warnings, repo.Errors
	switch {
	case g == len(a.tops):
	case member < 0:
		top := &a.tops[g]
		return int(top.findings), top.urgent, top.notes
	default:
		_, members := a.top(g)
		m := &members[member]
		findings, warnings, errors = m.Findings, m.Warnings, m.Errors
	}
	return len(findings), mostUrgent(model.PriorityNone, findings), worstNote(warnings, errors)
}

// mostUrgent is the most urgent priority of p and findings, none without
// one.
func mostUrgent(p model.Priority, findings []report.Finding) model.Priority {
	for _, f := range findings {
		if p == model.PriorityNone || f.Priority != model.PriorityNone && f.Priority < p {
			p = f.Priority
		}
	}
	return p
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
	n := len(r.a.tops) + r.a.repositoryRows()
	if folds := r.a.folds; len(folds) > 0 {
		n += int(folds[len(folds)-1].before + folds[len(folds)-1].members) // the member rows
	}
	return n
}

func (r rows) GetColumnCount() int {
	if r.a.tab == tabFiles && r.a.markWidth > 0 {
		return 3
	}
	return 2
}

// GetCell is a row's label, its count (findings, or without one "error" or
// "warning") and its mark. A long label is cut off, the count and mark never.
func (r rows) GetCell(row, column int) *tview.TableCell {
	_, _, width, _ := r.a.list.GetInnerRect()
	wordy := width >= wordyWidth
	// The widest count: "warning" or the digits, with words " findings" after them.
	countWidth := max(r.a.digits[r.a.tab], len("warning"))
	if wordy {
		countWidth = r.a.digits[r.a.tab] + len(" findings")
	}

	var (
		label    string
		findings int
		priority model.Priority
		notes    noteMark
	)
	switch {
	case r.a.tab == tabChecks:
		check := r.a.data.Checks[row]
		label, findings = safeText(check.Check), check.Findings
	case column == 0:
		f := r.a.fileRow(row)
		label = f.listLabel()
	default:
		findings, priority, notes = r.a.count(row)
	}
	switch {
	case column == 0:
		// The label leaves room for a blank, the count, the marks with their
		// blank and the blank the table keeps after its last column.
		if r.GetColumnCount() == 3 {
			countWidth += 1 + r.a.markWidth
		}
		return tview.NewTableCell(label).SetExpansion(1).SetMaxWidth(max(1, width-2-countWidth))
	case column == 2 && findings == 0:
		return tview.NewTableCell(markCell[noMark][:r.a.markWidth])
	case column == 2:
		return tview.NewTableCell(markCell[notes][:r.a.markWidth]).SetTextColor(tcell.GetColor(markColor[notes]))
	}
	// The colour is the cell's, not a tag in its text: the table measures
	// and parses every visible cell at every draw.
	cell := tview.NewTableCell(strconv.Itoa(findings)).SetAlign(tview.AlignRight)
	if findings == 0 {
		return cell.SetText(markWord[notes]).SetTextColor(tcell.GetColor(markColor[notes]))
	}
	switch {
	case findings == 1 && wordy:
		cell.Text += " finding"
	case wordy:
		cell.Text += " findings"
	}
	if color := priorityColor(priority); color != "" {
		cell.SetTextColor(tcell.GetColor(color))
	}
	return cell
}

// writeFile writes what pc found in the selected row of the Files list: its
// findings, its warnings and errors, and an archive's members. They are
// the entries of one page: its cap counts them together.
func (a *App) writeFile(p *page) {
	row := a.row()
	if row < 0 {
		if a.data.Timestamp.IsZero() {
			p.WriteString(none("No results yet."))
		} else {
			p.WriteString(none("No file has a finding, a warning or an error."))
		}
		return
	}
	r := a.fileRow(row)
	writeHeading(p, safeText(r.label))
	if f := r.file; f != nil {
		p.WriteString("Name: " + safeText(f.Name) + "\n")
		p.WriteString("Path: " + safeText(f.Path) + "\n")
		if f.Archive != "" {
			p.WriteString("Archive: " + safeText(f.Archive) + "\n")
		}
	}
	fmt.Fprintf(p, "\n[green]Findings (%d)[-]\n", len(r.findings))

	// A rule's message is shown under the first finding that names the rule.
	var shown map[string]bool
	for i, finding := range r.findings {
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

	writeNoteList(p, "Warnings", r.warnings)
	writeNoteList(p, "Errors", r.errors)

	if len(r.members) > 0 {
		fmt.Fprintf(p, "\n[green]Listed members (%d)[-]\n\n", len(r.members))
	}
	for i := range r.members {
		if !p.next() {
			continue
		}
		m := &r.members[i]
		var status []string
		if n := len(m.Findings); n > 0 {
			status = append(status, priorityText(mostUrgent(model.PriorityNone, m.Findings), report.Plural(n, "finding")))
		}
		if n := len(m.Warnings); n > 0 {
			status = append(status, "["+warningColor+"]"+report.Plural(n, "warning")+"[-]")
		}
		if n := len(m.Errors); n > 0 {
			status = append(status, "["+errorColor+"]"+report.Plural(n, "error")+"[-]")
		}
		fmt.Fprintf(p, "[aqua]%d.[-] %s  %s\n", i+1, safeText(m.Path), strings.Join(status, ", "))
	}
}

// writeNoteList writes a file's notes under title; a note without a check
// shows its reason alone.
func writeNoteList(p *page, title string, notes []report.Note) {
	if len(notes) > 0 {
		fmt.Fprintf(p, "\n[green]%s (%d)[-]\n", title, len(notes))
	}
	for i, note := range notes {
		if !p.next() {
			continue
		}
		if note.Check == "" {
			fmt.Fprintf(p, "\n[aqua]%d.[-] %s\n", i+1, safeText(note.Reason))
			continue
		}
		fmt.Fprintf(p, "\n[aqua]%d. %s[-]\n   %s\n", i+1, safeText(note.Check), safeText(note.Reason))
	}
}
