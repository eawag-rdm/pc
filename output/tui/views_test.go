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
	"[red:::https:evil]report.pdf",
	"a[::R:mailto:x]b",
	"a[::R:mailto:x[]b",
	"a[:::x\x1b\\\x1b[2J\x1b[5;31m]b.txt",
	"[:::]x",
	"[:::ee[]",
	`["region"]x`,
	"[[",
	"[]",
	"x[",
	"[draft] report.pdf",
	"data[1][].csv",
	"two\nlines[red]",
	"bad\xff[utf8]",
	"plain.txt",
}

// FuzzSafeTextShownLiterally requires a tag-parsing TextView to display
// safeText(s) as exactly report.TermSafe(s) plus the tagBreaks safeText adds:
// one after every '[' and one at the end after a non-ASCII rune.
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
	if got := safeText("plain.txt"); got != "plain.txt" {
		t.Errorf("safeText changed clean input to %q", got)
	}
	if n := testing.AllocsPerRun(100, func() { safeText("plain.txt") }); n != 0 {
		t.Errorf("safeText allocated %v times on clean input", n)
	}
}

// TestSafeTextRendersPlainCells draws the hyperlink name in a TextView and a
// List: each character must land in its own cell, styled exactly like a
// constant character drawn before it (no URL, colour or attribute change).
func TestSafeTextRendersPlainCells(t *testing.T) {
	const prefix = "Z"
	text := prefix + safeText(hyperlinkName)

	tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
	tv.SetText(text)
	list := tview.NewList().ShowSecondaryText(false)
	list.AddItem(text, "", 0, nil)

	for _, w := range []struct {
		name string
		p    tview.Primitive
	}{{"TextView", tv}, {"List", list}} {
		t.Run(w.name, func(t *testing.T) {
			scr := tcell.NewSimulationScreen("UTF-8")
			if err := scr.Init(); err != nil {
				t.Fatal(err)
			}
			defer scr.Fini()
			scr.SetSize(80, 1)
			w.p.SetRect(0, 0, 80, 1)
			w.p.Draw(scr)

			want := prefix + hyperlinkName
			_, _, ref, _ := scr.GetContent(0, 0)
			var got strings.Builder
			for x := range len(want) {
				mainc, _, style, width := scr.GetContent(x, 0)
				got.WriteRune(mainc)
				if width != 1 || style != ref {
					t.Errorf("cell %d (%q): width %d, style differs from plain text: %v", x, mainc, width, style != ref)
				}
			}
			if got.String() != want {
				t.Errorf("cells spell %q, want %q", got.String(), want)
			}
		})
	}
}

// TestSafeTextTrailingBracketKeepsCodeTag pins that a value ending in '[' does
// not swallow the colour tag the format string writes after it.
func TestSafeTextTrailingBracketKeepsCodeTag(t *testing.T) {
	tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
	tv.SetText("[red]" + safeText("x[") + "[white]y")
	if got := unbreak(tv.GetText(true)); got != "x[y" {
		t.Errorf("shown as %q, want %q", got, "x[y")
	}

	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(10, 1)
	tv.SetRect(0, 0, 10, 1)
	tv.Draw(scr)
	_, _, bracket, _ := scr.GetContent(1, 0)
	_, _, after, _ := scr.GetContent(2, 0)
	if fg, _, _ := bracket.Decompose(); fg != tcell.ColorRed {
		t.Errorf("'[' drawn in %v, want red", fg)
	}
	if fg, _, _ := after.Decompose(); fg != tcell.ColorWhite {
		t.Errorf("text after the code's [white] drawn in %v, want white", fg)
	}
}

// TestSafeTextPrependEndKeepsCodeTag pins that a value ending in a Unicode
// Prepend rune (U+0600) does not join the colour tag written after it into
// one grapheme, which would leave the tag unparsed.
func TestSafeTextPrependEndKeepsCodeTag(t *testing.T) {
	tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
	tv.SetText("[red]" + safeText("x\u0600") + "[white]y")
	if got := tv.GetText(true); strings.Contains(got, "[white]") {
		t.Errorf("code tag shown as text: %q", got)
	}

	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(10, 1)
	tv.SetRect(0, 0, 10, 1)
	tv.Draw(scr)
	for x := range 10 {
		if mainc, _, style, _ := scr.GetContent(x, 0); mainc == 'y' {
			if fg, _, _ := style.Decompose(); fg != tcell.ColorWhite {
				t.Errorf("text after the code's [white] drawn in %v, want white", fg)
			}
			return
		}
	}
	t.Error("'y' not drawn")
}

// The TUI's texts for the shared fixture. Rewrite the goldens with
// `go test ./output/tui -run 'Golden' -update`.

// tuiNotes name today's known flaws where the views golden shows them.
var tuiNotes = []testkit.Note{
	{After: "== list Files ==", Contains: "results.csv: 1",
		Text: "two CKAN resources named results.csv are two entries with one label: nothing but the order tells them apart. " +
			"Were both archives, and the second without a finding of its own, its members would be listed under the first: the report names a member's archive by its label."},
}

// TestViewsGolden pins the texts the view shows for the fixture at 80x24:
// the progress line, the counts, the tab bar, the key hints, both lists, the
// details of every row (every archive unfolded in turn) and every other tab.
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
	testkit.Golden(t, "testdata/views.golden", sb.String(), tuiNotes)
}

// TestDetailsListTheFirstEntries pins the cap of every view at config.DetailEntries
// entries, the line that says how many are left out, and A, which lifts the
// cap until the selection or the tab changes.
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
			press(app, tcell.KeyDown, 0)
			check(name+" selected again", true)
		}
	}
	press(app, tcell.KeyRune, 'A')
	press(app, tcell.KeyLeft, 0)
	press(app, tcell.KeyRight, 0)
	check("a tab opened again", true)
}

// TestRulesTabShowsRuleAttribution asserts the details text after opening
// the Rules tab, not the tab's index: only that proves the rule data reaches
// the screen.
func TestRulesTabShowsRuleAttribution(t *testing.T) {
	archive := localFile("archive.zip")
	app := newTestApp(buildReport([]model.Message{
		found(memberOf(archive, "inner.txt"), "IsFreeOfKeywords", "Found 'PASSWORD'", "sensitive-content"),
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'SECRET'", "sensitive-content"),
	}, archive))

	rendered := view(t, app, "Rules")
	for _, want := range []string{
		"Rule findings (2)", // the findings that name a rule
		"sensitive-content (2)",
		"Check: IsFreeOfKeywords",
		"1. archive.zip > inner.txt (1)",
		"2. config.yaml (1)",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Rules tab missing %q, got:\n%s", want, rendered)
		}
	}
	if bar := app.tabBar.GetText(true); !strings.Contains(bar, "Rules 1") {
		t.Errorf("tab bar missing the rule count, got:\n%s", bar)
	}
}

func TestSkippedTabNamesCheck(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{
		skipped(localFile("data.pdf"), "IsFreeOfKeywords", "too big"),
		skipped(localFile("data.pdf"), "IsFreeOfSecrets", "too big"),
		skipped(model.Repository{}, "IsFreeOfSecrets", "unnamed"),
	}))
	content := view(t, app, "Skipped")
	for _, want := range []string{
		"Skipped files (1)\n",
		"1. data.pdf\n   Check: IsFreeOfKeywords\n",
		"2. data.pdf\n   Check: IsFreeOfSecrets\n",
		"3. Repository\n   Check: IsFreeOfSecrets\n   Reason: unnamed",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("Expected %q in the Skipped tab, got: %s", want, content)
		}
	}
}
