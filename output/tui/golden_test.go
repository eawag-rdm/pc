package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/outputtest"
)

// The TUI's texts for the shared fixture. Rewrite the goldens with
// `go test ./output/tui -run 'Golden' -update`.

// tuiNotes name today's known flaws where the views golden shows them.
var tuiNotes = []outputtest.Note{
	{After: "== list Files ==", Contains: "1 results.csv",
		Text: "two CKAN resources named results.csv are two entries with one label: nothing but the order tells them apart."},
}

// fixtureReport is what main.go hands the TUI: the fixture's report.
func fixtureReport() *report.Report {
	f := outputtest.Build()
	return report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, testTime)
}

// TestViewsGolden pins the texts the view shows for the fixture at 80x24:
// the progress line, the counts, the tab bar, the key hints, both lists, the
// details of every row and every other tab. Texts keep their tview tags.
func TestViewsGolden(t *testing.T) {
	a := newTestApp(fixtureReport())
	var sb strings.Builder
	section := func(title, text string) {
		fmt.Fprintf(&sb, "== %s ==\n%s\n", title, strings.TrimRight(text, "\n"))
	}
	section("progress", a.progressBar.GetText(false))
	section("counts", a.info.GetText(false))
	section("tabs", a.tabBar.GetText(false))
	section("keys", a.keys.GetText(false))

	for tab := range tabs {
		a.open(tab)
		name := tabs[tab].name
		if !a.listed() {
			section("tab "+name, a.details.GetText(false))
			continue
		}
		list := listRows(a)
		section("list "+name, strings.Join(list, "\n"))
		for i, row := range list {
			a.list.Select(i, 0)
			section(fmt.Sprintf("%s %d: %s", name, i, row), a.details.GetText(false))
		}
	}
	outputtest.Golden(t, "testdata/views.golden", sb.String(), tuiNotes)
}

// TestSummaryGolden pins summaryGenerator.generate for the fixture, with the
// default truncation settings.
func TestSummaryGolden(t *testing.T) {
	sg := newSummaryGenerator(fixtureReport(), "/scan", "Intro.", 5, 3)
	outputtest.Golden(t, "testdata/summary.golden", sg.generate(), nil)
}
