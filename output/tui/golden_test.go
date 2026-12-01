package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/outputtest"
	"github.com/gdamore/tcell/v2"
)

// The TUI's texts for the shared fixture. Rewrite the goldens with
// `go test ./output/tui -run 'Golden' -update`.

// tuiNotes name today's known flaws where the views golden shows them.
var tuiNotes = []outputtest.Note{
	{After: "== list Files ==", Contains: "results.csv: 1",
		Text: "two CKAN resources named results.csv are two entries with one label: nothing but the order tells them apart. " +
			"Were both archives, and the second without a finding of its own, its members would be listed under the first: the report names a member's archive by its label."},
}

// fixtureReport is what main.go hands the TUI: the fixture's report.
func fixtureReport() *report.Report {
	f := outputtest.Build()
	return report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, testTime)
}

// TestViewsGolden pins the texts the view shows for the fixture at 80x24:
// the progress line, the counts, the tab bar, the key hints, both lists, the
// details of every row (every archive unfolded in turn) and every other tab.
// Texts keep their tview tags.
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
		section("list "+name, strings.Join(listRows(a), "\n"))
		// Down the list: the Files list unfolds each archive the walk comes
		// to and folds the one it leaves.
		for i, row := 0, -1; row != a.sel[tab]; i++ {
			row = a.sel[tab]
			section(fmt.Sprintf("%s %d: %s", name, i, listRows(a)[row]), a.details.GetText(false))
			press(a, tcell.KeyDown, 0)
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
