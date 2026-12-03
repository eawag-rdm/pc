package tui

import (
	"path"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// newTestApp is the app main.go shows when a scan ends: NewScanningApp, then
// the report UpdateData hands the event loop. Its summary copies nowhere.
func newTestApp(data *report.Report) *App {
	app := NewScanningApp()
	app.copy = func(string) (string, string) { return "not copied", "" }
	app.showReport(data)
	return app
}

// tabNamed is the index of the tab named name.
func tabNamed(t *testing.T, name string) int {
	t.Helper()
	for i := range tabs {
		if tabs[i].name == name {
			return i
		}
	}
	t.Fatalf("no tab named %q", name)
	return -1
}

// view opens the tab named name and returns its details as shown.
func view(t *testing.T, a *App, name string) string {
	t.Helper()
	a.open(tabNamed(t, name))
	return a.details.GetText(true)
}

// listRows is the open list as shown, each row as "<label>: <count>" and
// " <mark>" when it has one.
func listRows(a *App) []string {
	content := rows{a: a}
	lines := make([]string, content.GetRowCount())
	for i := range lines {
		lines[i] = plain(content.GetCell(i, 0).Text) + ": " + plain(content.GetCell(i, 1).Text)
		if content.GetColumnCount() == 3 {
			lines[i] = strings.TrimRight(lines[i]+" "+content.GetCell(i, 2).Text, " ")
		}
	}
	return lines
}

// press sends the app one key the way the event loop does: to the app's own
// handler, then to the focused widget.
func press(a *App, key tcell.Key, r rune) {
	event := a.key(tcell.NewEventKey(key, r, tcell.ModNone))
	if event == nil {
		return
	}
	if focused := a.app.GetFocus(); focused != nil {
		if handler := focused.InputHandler(); handler != nil {
			handler(event, func(p tview.Primitive) { a.app.SetFocus(p) })
		}
	}
}

// taggedName is a file name that tview would read as a hyperlink and a colour
// tag.
const taggedName = "a[:::https://evil.example/]tag[red]x.txt"

func unbreak(s string) string { return strings.ReplaceAll(s, tagBreak, "") }

// screenLines is the screen's text, one string per row, trailing blanks cut.
func screenLines(scr tcell.SimulationScreen) []string {
	scr.Show()
	cells, w, h := scr.GetContents()
	lines := make([]string, h)
	for y := range lines {
		var sb strings.Builder
		for x := range w {
			sb.WriteString(string(cells[y*w+x].Runes))
		}
		lines[y] = strings.TrimRight(sb.String(), " ")
	}
	return lines
}

// draw lays the app out for a w by h screen and returns what it draws.
func draw(t testing.TB, a *App, w, h int) []string {
	t.Helper()
	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(w, h)
	a.resize(w, h)
	a.root.SetRect(0, 0, w, h)
	a.root.Draw(scr)
	return screenLines(scr)
}

// lineWith is the first line that contains text, "" when none does.
func lineWith(lines []string, text string) string {
	for _, line := range lines {
		if strings.Contains(line, text) {
			return line
		}
	}
	return ""
}

// The tests build the TUI's input the way main.go does: report.Build over
// the engine's messages.

// testTime is the timestamp of every test report; it shows as testStamp.
var testTime = time.Date(2024, 1, 14, 10, 30, 0, 0, time.UTC)

const testStamp = "2024-01-14T10:30:00Z"

// localFile is a collected local file at rel under /scan.
func localFile(rel string) model.File {
	name := path.Base(rel)
	return model.File{Path: "/scan/" + rel, Name: name, RelPath: rel, DisplayName: name}
}

func memberOf(archive model.File, inner string) model.File {
	return model.NewMember(archive, inner, 1)
}

func found(src model.Source, check, msg string, rules ...string) model.Message {
	return model.Message{Content: msg, Source: src, Check: check, Rules: rules}
}

func warned(src model.Source, check, reason string) model.Message {
	return model.Message{Kind: model.Warning, Content: reason, Source: src, Check: check}
}

// buildReport is the report of msgs. The collected files are the top-level
// files the messages name, in first-seen order, then extra (an archive whose
// members alone have messages goes there).
func buildReport(msgs []model.Message, extra ...model.File) *report.Report {
	var files []model.File
	seen := make(map[string]bool)
	for _, f := range extra {
		seen[f.Path] = true
	}
	for _, m := range msgs {
		if f, ok := m.Source.(model.File); ok && f.ArchiveName == "" && !seen[f.Path] {
			seen[f.Path] = true
			files = append(files, f)
		}
	}
	files = append(files, extra...)
	return report.Build(msgs, files, nil, nil, testTime)
}

// plain is s as a dynamic-colour TextView shows it.
func plain(s string) string {
	return tview.NewTextView().SetDynamicColors(true).SetText(s).GetText(true)
}

// hyperlinkName survives tview.Escape and would draw as "areport.pdf" with an
// OSC 8 link to the URL.
const hyperlinkName = "a[:::https://evil.example/]report.pdf"

// fixtureReport is what main.go hands the TUI: the fixture's report.
func fixtureReport() *report.Report {
	f := testkit.Build()
	return report.Build(f.Messages, f.Files, f.PDFs, f.Rules, testTime)
}
