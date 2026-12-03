// Package tui is pc's interactive terminal view.
package tui

import (
	"encoding/base64"
	"fmt"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/atotto/clipboard"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// App is the terminal view of one scan. Its fields and widgets are touched
// only on the event loop; the wait animation's fields say where they differ.
type App struct {
	app  *tview.Application
	data *report.Report

	// The Files list (files.go): the top-level rows, each where its file
	// starts in data.Files, and the archives Space has unfolded.
	tops      []topRow
	folds     []fold // the unfolded archives, in list order
	digits    [2]int // the digits of the largest count in the Files and the Checks list
	markWidth int    // the widest mark beside a count in the Files list: 0, 1 or 2
	notes     [2]int // the warnings and the errors over the files, members and repository

	// The widgets, top to bottom.
	root        *tview.Flex
	info        *tview.TextView // the counts
	tabBar      *tview.TextView
	body        *tview.Flex     // list and details
	list        *tview.Table    // the rows of the Files or the Checks tab
	details     *tview.TextView // what the open tab shows for the selection
	progressBar *tview.TextView
	keys        *tview.TextView

	w, h      int    // the screen size the layout is made for
	tab       int    // the open tab, an index into tabs
	sel       [2]int // the selected row of the Files and of the Checks tab
	inDetails bool   // the details have the focus, not the list
	all       bool   // the details list every entry, not the first config.DetailEntries
	cut       bool   // the details leave entries out: A would show them
	space     string // what Space does on the selected row: "unfold", "fold" or ""

	startup func() // called when Run starts

	// The copy-paste summary.
	summary        *tview.TextView
	summaryVisible bool
	copy           func(text string) (title, note string) // copyText outside the tests
	location       string
	intro          string
	maxShown       int
	minGroupSize   int

	// The wait animation (progress.go).
	progress   atomic.Pointer[model.Progress] // the latest report, stored by the scan goroutine
	started    time.Time
	frames     int           // frames drawn
	settled    chan struct{} // closed when the scan has ended or the viewer has closed
	settleOnce sync.Once
}

// The sizes the layout changes at.
const (
	twoPaneWidth  = 60 // narrower: one pane at a time, the focused one
	maxListWidth  = 60
	wordyWidth    = 40 // a list this wide says "2 findings", a narrower one "2"
	roomyHeight   = 20 // lower: no border around the counts, no key hints
	minInfoHeight = 12 // lower: no counts, a one-line tab bar
)

// NewScanningApp creates the view of a scan that has not reported yet.
func NewScanningApp() *App {
	a := &App{
		app:     tview.NewApplication(),
		data:    &report.Report{}, // its zero timestamp reads "Scanning..."
		w:       80,
		h:       24,
		copy:    copyText,
		started: time.Now(),
		settled: make(chan struct{}),
	}
	a.info = tview.NewTextView().SetDynamicColors(true)
	a.info.SetTitle(" pc ").SetTitleAlign(tview.AlignLeft)
	a.tabBar = tview.NewTextView().SetDynamicColors(true)
	a.list = tview.NewTable().SetContent(rows{a: a}).SetSelectable(true, false)
	a.list.SetSelectionChangedFunc(func(row, _ int) {
		if row == a.sel[a.tab] {
			return
		}
		a.sel[a.tab] = row
		a.all = false
		a.show()
	})
	a.list.SetBorder(true).SetTitleAlign(tview.AlignLeft)
	a.details = tview.NewTextView().SetDynamicColors(true)
	a.details.SetBorder(true).SetTitle(" Details ").SetTitleAlign(tview.AlignLeft)
	a.progressBar = tview.NewTextView().SetDynamicColors(true)
	a.keys = tview.NewTextView().SetDynamicColors(true)
	a.body = tview.NewFlex()
	a.root = tview.NewFlex().SetDirection(tview.FlexRow)
	a.summary = tview.NewTextView().SetDynamicColors(true)
	a.summary.SetBorder(true).SetBorderColor(tcell.ColorYellow).SetTitleAlign(tview.AlignLeft)

	a.app.SetRoot(a.root, true)
	a.app.SetInputCapture(a.key)
	a.app.SetBeforeDrawFunc(func(screen tcell.Screen) bool {
		a.resize(screen.Size())
		return false
	})
	a.open(tabFiles)
	a.frame()
	return a
}

// resize lays the view out again when the screen size has changed.
func (a *App) resize(w, h int) {
	if w == a.w && h == a.h {
		return
	}
	a.w, a.h = w, h
	a.layout()
	a.reveal()
}

// reveal scrolls the list to its selected row. The table would otherwise
// stay at its end once all rows have fitted, whatever is selected.
func (a *App) reveal() {
	if a.listed() {
		a.list.SetOffset(a.list.GetOffset())
		a.list.Select(a.sel[a.tab], 0)
	}
}

// layout fits the view to the screen size, the open tab and inDetails. The
// counts, the tab bar and the key hints are flowed to the width and get the
// rows they need; a small screen drops what it has no room for.
func (a *App) layout() {
	a.root.Clear()

	if a.h >= minInfoHeight {
		border := a.h >= roomyHeight
		width := a.w
		if border {
			width -= 2
		}
		text, n := a.infoText(width)
		if border {
			n += 2
		} else {
			n = min(n, 2)
		}
		a.info.SetBorder(border)
		a.info.SetText(text)
		a.root.AddItem(a.info, n, 0, false)
	}

	parts := a.tabParts()
	text, n := flow(parts, a.w)
	if a.h < minInfoHeight {
		// One line, the one with the open tab: no counts name it otherwise.
		_, m := flow(parts[:a.tab+1], a.w)
		text, n = strings.Split(text, "\n")[m-1], 1
	}
	a.tabBar.SetText(text)
	a.root.AddItem(a.tabBar, n, 0, false)

	a.body.Clear()
	twoPanes := a.w >= twoPaneWidth
	if a.listed() && (twoPanes || !a.inDetails) {
		if twoPanes {
			a.body.AddItem(a.list, min(a.w*2/5, maxListWidth), 0, false)
		} else {
			a.body.AddItem(a.list, 0, 1, false)
		}
	}
	if a.detailsShown() {
		a.body.AddItem(a.details, 0, 1, false)
	}
	a.list.SetTitle(" " + tabs[a.tab].name + " ")
	a.list.SetBorderColor(borderColor(!a.inDetails))
	a.details.SetBorderColor(borderColor(a.inDetails))
	a.root.AddItem(a.body, 0, 1, false)

	a.root.AddItem(a.progressBar, 1, 0, false)

	if a.h >= roomyHeight {
		a.root.AddItem(a.keys, 0, 0, false)
		a.setKeys()
	}
}

func (a *App) detailsShown() bool {
	return !a.listed() || a.w >= twoPaneWidth || a.inDetails
}

// setKeys writes the key hints and gives them the lines they need.
func (a *App) setKeys() {
	text, n := flow(a.keyParts(), a.w)
	a.keys.SetText(text)
	a.root.ResizeItem(a.keys, n, 0)
}

// refocus gives the focus to the pane inDetails names. It is not part of
// layout: that also runs while the application draws, when the focus cannot
// be set.
func (a *App) refocus() {
	if a.inDetails {
		a.app.SetFocus(a.details)
	} else {
		a.app.SetFocus(a.list)
	}
}

// borderColor marks the pane that has the focus.
func borderColor(focused bool) tcell.Color {
	if focused {
		return tcell.ColorGreen
	}
	return tview.Styles.BorderColor
}

// flow joins parts, two spaces apart, into lines of at most width cells. It
// returns the text and the number of its lines; a part wider than a line
// has its own.
func flow(parts []string, width int) (string, int) {
	const sep = "  "
	var sb strings.Builder
	lines, used := 1, 0
	for i, part := range parts {
		w := tview.TaggedStringWidth(part)
		switch {
		case i == 0:
		case used+len(sep)+w > width:
			sb.WriteByte('\n')
			lines++
			used = 0
		default:
			sb.WriteString(sep)
			used += len(sep)
		}
		sb.WriteString(part)
		used += w
	}
	return sb.String(), lines
}

// stamp is the report's timestamp as shown; a report without one is the
// placeholder of a scan still running.
func stamp(t time.Time) string {
	if t.IsZero() {
		return "Scanning..."
	}
	return t.UTC().Format(time.RFC3339)
}

// infoText is the counts for lines of width cells, and the number of its lines:
// the findings per priority and the timestamp, then the HTML report's count
// tiles.
func (a *App) infoText(width int) (string, int) {
	s := a.data.Summary
	tile := func(n int, label string) string {
		if n == 0 {
			return "[::d]" + label + " 0[::-]"
		}
		return fmt.Sprintf("%s [::b]%d[::-]", label, n)
	}
	counts, n := flow([]string{
		tile(s.Files, "Files"),
		tile(s.FilesWithFindings, "Files with findings"),
		tile(s.FileFindings, "File findings"),
		tile(s.RepositoryFindings, "Repository findings"),
		tile(s.MetadataFindings, "Metadata findings"),
		tile(s.FilesWithWarnings, "Files with warnings"),
		tile(s.FilesWithErrors, "Files with errors"),
	}, width)
	levels := make([]string, 0, len(s.ByPriority)+1)
	for _, level := range s.ByPriority {
		levels = append(levels, badge(level.Priority, fmt.Sprintf("%s %d", level.Priority.Label(), level.Findings)))
	}
	levels = append(levels, "[::d]"+stamp(a.data.Timestamp)+"[::-]")
	priorities, m := flow(levels, width)
	return priorities + "\n" + counts, n + m
}

// tabParts is the tab bar's entries: each tab with its count, the open one
// reversed, one without entries dim.
func (a *App) tabParts() []string {
	parts := make([]string, len(tabs))
	for i, t := range tabs {
		n := t.count(a)
		attr := "-"
		switch {
		case i == a.tab:
			attr = "r"
		case n == 0:
			attr = "d"
		}
		parts[i] = fmt.Sprintf("[::%s]%s %d[::-]", attr, t.name, n)
	}
	return parts
}

// keyParts is the key hints for the open tab, the focus, the selected row
// and, with details on screen, whether they leave entries out.
func (a *App) keyParts() []string {
	hint := func(key, does string) string { return "[yellow]" + key + "[-] " + does }
	var parts []string
	if a.listed() {
		parts = append(parts, hint("Tab", "pane"))
	}
	if a.inDetails {
		parts = append(parts, hint("←→", "view"), hint("↑↓", "scroll"))
	} else {
		parts = append(parts, hint("Enter", "details"))
		if a.space != "" {
			parts = append(parts, hint("Space", a.space))
		}
		parts = append(parts, hint("←→", "view"), hint("↑↓", "move"))
	}
	if a.cut && a.detailsShown() {
		parts = append(parts, hint("A", "all"))
	}
	return append(parts, hint("X", "summary"), hint("Q", "quit"))
}

// key handles the keys of the whole view; the focused widget gets the rest.
func (a *App) key(event *tcell.EventKey) *tcell.EventKey {
	if a.summaryVisible {
		// Esc, X and Q close the summary; the rest scrolls it.
		if r := unicode.ToLower(event.Rune()); event.Key() == tcell.KeyEsc || r == 'x' || r == 'q' {
			a.hideSummary()
			return nil
		}
		return event
	}

	switch event.Key() {
	case tcell.KeyEsc, tcell.KeyCtrlC:
		a.app.Stop()
	case tcell.KeyTab:
		a.focus(!a.inDetails)
	case tcell.KeyEnter:
		a.focus(true)
	case tcell.KeyLeft:
		a.open(a.tab - 1)
	case tcell.KeyRight:
		a.open(a.tab + 1)
	case tcell.KeyUp:
		return a.scroll(event, -2)
	case tcell.KeyDown:
		return a.scroll(event, 2)
	case tcell.KeyRune:
		switch unicode.ToLower(event.Rune()) {
		case 'q':
			a.app.Stop()
		case 's', 'f':
			a.open(tabFiles)
		case 'c':
			a.open(tabChecks)
		case 'd':
			a.focus(true)
		case 'a':
			a.all = true
			row, column := a.details.GetScrollOffset()
			a.show()
			a.details.ScrollTo(row, column)
		case 'x':
			a.showSummary()
		case ' ':
			if row := a.row(); a.tab == tabFiles && !a.inDetails && row >= 0 {
				a.list.SetOffset(a.list.GetOffset()) // unpins the table from its end, as in reveal
				a.list.Select(a.toggle(row), 0)
				a.updateHints(a.cut)
			}
		default:
			return event
		}
	default:
		return event
	}
	return nil
}

// scroll moves the focused details by lines; the list handles event itself.
func (a *App) scroll(event *tcell.EventKey, lines int) *tcell.EventKey {
	if !a.inDetails {
		return event
	}
	row, column := a.details.GetScrollOffset()
	a.details.ScrollTo(row+lines, column)
	return nil
}

// open switches to a tab; a tab that does not exist changes nothing. The
// focus goes to the tab's list, or to the details of a tab without one.
func (a *App) open(tab int) {
	if tab < 0 || tab >= len(tabs) {
		return
	}
	a.tab = tab
	a.inDetails = !a.listed()
	a.all = false
	a.reveal()
	a.show()
	a.layout()
	a.refocus()
}

// focus moves the focus between the list and the details. The details take
// it only when a row is selected.
func (a *App) focus(details bool) {
	if !a.listed() || details && a.row() < 0 {
		return
	}
	a.inDetails = details
	a.layout()
	a.refocus()
}

// show writes the details of the open tab and its selected row: the first
// config.DetailEntries entries, all of them once A was pressed.
func (a *App) show() {
	p := page{max: config.DetailEntries}
	if a.all {
		p.max = math.MaxInt
	}
	tabs[a.tab].write(a, &p)
	cut := p.n > p.max
	if cut {
		fmt.Fprintf(&p, "\n[yellow]%d more.[-] Press [yellow]A[-] to show all %d.\n", p.n-p.max, p.n)
	}
	a.details.SetText(p.String()).ScrollToBeginning()
	a.updateHints(cut)
}

// updateHints keeps the key hints in step with what A and Space would do,
// writing them again only when that changes.
func (a *App) updateHints(cut bool) {
	if space := a.spaceDoes(); cut != a.cut || space != a.space {
		a.cut, a.space = cut, space
		a.setKeys()
	}
}

// UpdateData shows a finished report, from any goroutine.
func (a *App) UpdateData(r *report.Report) {
	a.app.QueueUpdateDraw(func() { a.showReport(r) })
}

// showReport puts a finished report on screen, with the first file selected;
// it runs on the event loop.
func (a *App) showReport(r *report.Report) {
	a.data = r
	a.settle()
	// The last frame said "Finalizing results..."; the report replaces it.
	a.progressBar.SetText("[green]Scan complete:[-] " + report.Plural(r.Summary.Files, "file"))

	a.indexLists()
	a.folds = a.folds[:0]
	a.sel = [2]int{}
	a.open(tabFiles)
}

// SetStartupCallback sets what Run calls when it starts.
func (a *App) SetStartupCallback(callback func()) {
	a.startup = callback
}

// Stop closes the viewer, from any goroutine; Run then returns.
func (a *App) Stop() {
	a.app.Stop()
}

// Run shows the viewer until it is closed. The startup callback and the wait
// animation share one goroutine.
func (a *App) Run() error {
	go func() {
		if a.startup != nil {
			a.startup()
		}
		a.animate()
	}()
	defer a.settle()
	return a.app.Run()
}

// SetLocation sets the scanned location, shown in the title and the summary.
func (a *App) SetLocation(location string) {
	a.location = location
	a.info.SetTitle(" pc: " + safeText(location) + " ")
}

// SetSummary sets the summary's intro text, the lines it shows of a group
// before it truncates, and the smallest group it truncates.
func (a *App) SetSummary(intro string, maxShown, minGroup int) {
	a.intro, a.maxShown, a.minGroupSize = intro, maxShown, minGroup
}

// showSummary generates the copy-paste summary, copies it to the clipboard
// and shows it in place of the view.
func (a *App) showSummary() {
	text := newSummaryGenerator(a.data, a.location, a.intro, a.maxShown, a.minGroupSize).generate()
	title, note := a.copy(text)
	a.summary.SetTitle(" Summary: Esc or X closes, ↑↓ scroll (" + title + ") ")
	a.summary.SetText(summaryDisplayText(text) + note).ScrollToBeginning()

	a.summaryVisible = true
	a.app.SetRoot(a.summary, true)
}

func (a *App) hideSummary() {
	a.summaryVisible = false
	a.app.SetRoot(a.root, true)
	a.refocus()
}

// copyText copies text to the clipboard, through OSC 52 when there is no
// clipboard (SSH, tmux). It returns how that went, for the summary's title,
// and a note to show under the summary when it is not simply copied.
func copyText(text string) (title, note string) {
	err := clipboard.WriteAll(text)
	if err == nil {
		return "copied to clipboard", ""
	}
	if osc52(text) == nil {
		return "OSC 52 clipboard", "\n\n[yellow]Note: Used OSC 52 for clipboard (works if terminal supports it)[-]"
	}
	return "clipboard unavailable", "\n\n[red]Note: Could not copy to clipboard: " + safeText(err.Error()) + "[-]"
}

// osc52 copies text with the OSC 52 escape sequence, which works over SSH and
// tmux when the terminal supports it. It writes to /dev/tty, past tview's
// screen.
func osc52(text string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer tty.Close()
	_, err = fmt.Fprintf(tty, "\033]52;c;%s\a", base64.StdEncoding.EncodeToString([]byte(text)))
	return err
}

// summaryDisplayText makes the summary safe for display line by line, so it
// keeps its layout on screen.
func summaryDisplayText(summary string) string {
	lines := strings.Split(summary, "\n")
	for i, line := range lines {
		lines[i] = safeText(line)
	}
	return strings.Join(lines, "\n")
}
