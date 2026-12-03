package tui

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

var safeTextSeeds = []string{
	"tag[red]x.txt",
	hyperlinkName,
	"[draft] report.pdf",
	"data[1][].csv",
	"x[",
	"two\nlines[red]",
	"bad\xff[utf8]",
	"résumé",
	"plain.txt",
}

func FuzzSafeTextShownLiterally(f *testing.F) {
	for _, s := range safeTextSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want := report.TermSafe(s)
		nonASCIIEnd := want != "" && want[len(want)-1] >= utf8.RuneSelf
		want = strings.ReplaceAll(want, "[", "["+tagBreak)
		if nonASCIIEnd {
			want += tagBreak
		}
		tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
		tv.SetText(safeText(s))
		if got := tv.GetText(true); got != want {
			t.Errorf("safeText(%q) shown as %q, want %q", s, got, want)
		}
	})
}

func TestSafeTextCleanInputUnchanged(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() { safeText("plain.txt") }); n != 0 {
		t.Errorf("safeText allocated %v times on clean input", n)
	}
}

// The TUI's texts for the shared fixture. Rewrite the goldens with
// `go test ./output/tui -run 'Golden' -update`.

// tuiNotes name today's known flaws where the views golden shows them.
var tuiNotes = []testkit.Note{
	{After: "== list Files ==", Contains: "results.csv: 1",
		Text: "two CKAN resources named results.csv are two entries with one label: nothing but the order tells them apart. " +
			"Were both archives, and the second without a finding of its own, its members would be listed under the first: the report names a member's archive by its label."},
}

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
		// Down the list, unfolding each archive on the way.
		for i, row := 0, -1; row != a.sel[tab]; i++ {
			row = a.sel[tab]
			if strings.HasPrefix(listRows(a)[row], "▸") {
				press(a, tcell.KeyRune, ' ')
			}
			section(fmt.Sprintf("%s %d: %s", name, i, listRows(a)[row]), a.details.GetText(false))
			press(a, tcell.KeyDown, 0)
		}
	}
	testkit.Golden(t, "testdata/views.golden", sb.String(), tuiNotes)
}

func TestDetailsListTheFirstEntries(t *testing.T) {
	const n = config.DetailEntries + 50
	one := localFile("one.txt")
	entity := &model.Entity{Kind: "package", Name: "pkg"}
	var (
		msgs  []model.Message
		files []model.File
		diags []model.Diagnostic
	)
	for i := range n {
		file := localFile(fmt.Sprintf("f%03d.pdf", i))
		files = append(files, file)
		msgs = append(msgs,
			found(one, "IsFreeOfKeywords", fmt.Sprintf("hit %d", i)),
			found(file, "IsValidName", "bad name", "names"),
			skipped(file, "IsFreeOfSecrets", "no text"),
			model.Message{Kind: model.Warning, Content: "in part", Source: file, Check: "IsFreeOfKeywords"},
			model.Message{Content: "not set", Source: entity, Check: "Required"},
		)
		diags = append(diags,
			model.Diagnostic{Level: model.DiagError, Message: "an error", Timestamp: testStamp},
			model.Diagnostic{Level: model.DiagWarning, Message: "a warning", Timestamp: testStamp},
		)
	}
	app := newTestApp(report.Build(msgs, diags, append(files, one), files, nil, testTime))

	left := fmt.Sprintf("50 more. Press A to show all %d.", n)
	check := func(view string, capped bool) {
		t.Helper()
		got := app.details.GetText(true)
		if strings.Contains(got, left) != capped || strings.Contains(got, fmt.Sprintf("\n%d. ", n)) == capped ||
			!strings.Contains(got, fmt.Sprintf("\n%d. ", config.DetailEntries)) {
			t.Errorf("%s: want capped %v; the details end:\n%s", view, capped, got[max(0, len(got)-200):])
		}
		if hint := strings.Contains(app.keys.GetText(true), "A all"); hint != capped {
			t.Errorf("%s: the hint for A is shown %v, want %v", view, hint, capped)
		}
	}
	for tab := range tabs {
		name := tabs[tab].name
		app.open(tab)
		switch tab {
		case tabFiles:
			app.list.Select(n, 0) // one.txt, after the f files
		case tabChecks:
			app.list.Select(1, 0) // IsValidName
		}
		check(name, true)
		press(app, tcell.KeyRune, 'a')
		check(name+" after A", false)
		if app.listed() {
			press(app, tcell.KeyUp, 0)
			if tab == tabFiles && strings.Contains(app.keys.GetText(true), "A all") {
				t.Error("the hint for A stays on a file whose details are whole")
			}
			press(app, tcell.KeyDown, 0)
			check(name+" selected again", true)
		}
	}
	press(app, tcell.KeyRune, 'A')
	press(app, tcell.KeyLeft, 0)
	press(app, tcell.KeyRight, 0)
	check("a tab opened again", true)
	app.open(tabFiles)
	if lines := draw(t, app, 59, 24); lineWith(lines, "A all") != "" {
		t.Errorf("A is offered for details not on screen:\n%s", strings.Join(lines, "\n"))
	}
}
