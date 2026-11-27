package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/outputtest"
	"github.com/eawag-rdm/pc/pkg/output/report"
)

// The TUI's texts for the shared fixture. Rewrite the goldens with
// `go test ./pkg/output/tui -run 'TestTUIGolden|TestSummaryGolden' -update`.

// tuiNotes name today's known flaws where the screen golden shows them.
var tuiNotes = []outputtest.Note{
	{After: "== subjects ==", Contains: "results.csv (1)",
		Text: "two CKAN resources named results.csv are two entries with one label: nothing but the order tells them apart (docs/plan-output-json.md, open point 1)."},
}

// summaryNotes name today's known flaws where the summary golden shows them.
var summaryNotes = []outputtest.Note{
	{Contains: "  - a/data.zip -> readme.txt",
		Text: "members are written \"archive -> member\" here and \"archive > member\" everywhere else."},
}

// fixtureReport is what main.go hands the TUI: the fixture's report.
func fixtureReport() *report.Report {
	f := outputtest.Build()
	return report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, report.RuleMessages(f.RuleMessages), testTime)
}

// TestTUIGolden pins the texts the screen shows for the fixture: the info
// header, the section bar, both lists, the details of every subject and check,
// and every other panel. Texts keep their tview tags.
func TestTUIGolden(t *testing.T) {
	a := NewApp(fixtureReport())
	var sb strings.Builder
	section := func(title, text string) {
		fmt.Fprintf(&sb, "== %s ==\n%s\n", title, strings.TrimRight(text, "\n"))
	}
	section("info", a.info.GetText(false))
	section("sections", a.leftSections.GetText(false))

	var items []string
	for i := 0; i < a.subjectsList.GetItemCount(); i++ {
		main, _ := a.subjectsList.GetItemText(i)
		items = append(items, main)
	}
	section("subjects", strings.Join(items, "\n"))
	a.selectedLeftPanel = 0
	a.switchToSelectedLeftPanel()
	for i, item := range items {
		a.subjectsList.SetCurrentItem(i)
		a.updateDetailsForCurrentSelection()
		section(fmt.Sprintf("subject %d: %s", i, item), a.detailsContent.GetText(false))
	}

	items = nil
	for i := 0; i < a.checksList.GetItemCount(); i++ {
		main, _ := a.checksList.GetItemText(i)
		items = append(items, main)
	}
	section("checks", strings.Join(items, "\n"))
	a.selectedLeftPanel = 1
	a.switchToSelectedLeftPanel()
	for i, item := range items {
		a.checksList.SetCurrentItem(i)
		a.updateDetailsForCurrentSelection()
		section(fmt.Sprintf("check %d: %s", i, item), a.detailsContent.GetText(false))
	}

	for i := 2; i < len(leftPanelSections); i++ {
		a.selectedLeftPanel = i
		a.switchToSelectedLeftPanel()
		section("panel "+leftPanelSections[i], a.detailsContent.GetText(false))
	}
	outputtest.Golden(t, "testdata/screen.golden", sb.String(), tuiNotes)
}

// TestSummaryGolden pins SummaryGenerator.Generate for the fixture, with the
// default truncation settings.
func TestSummaryGolden(t *testing.T) {
	sg := NewSummaryGenerator(fixtureReport(), "/scan", "Intro.", 5, 3)
	outputtest.Golden(t, "testdata/summary.golden", sg.Generate(), summaryNotes)
}
