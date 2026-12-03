package tui

import (
	"fmt"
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

func TestEmptyViews(t *testing.T) {
	app := newTestApp(buildReport(nil))
	for name, want := range map[string]string{
		"Files":           "No file has a finding or a note.",
		"Checks":          "No check reported a finding.",
		"Rules":           "No rule findings.",
		"Metadata":        "No metadata findings.",
		"Skipped":         "No skipped files.",
		"Scanned in part": "No file was scanned in part.",
		"PDFs":            "No PDF files found.",
		"Warnings":        "No warnings.",
		"Errors":          "No errors.",
	} {
		if got := view(t, app, name); got != want {
			t.Errorf("%s shows %q, want %q", name, got, want)
		}
	}
	if bar := app.tabBar.GetText(true); !strings.Contains(bar, "Rules 0") {
		t.Errorf("tab bar missing the empty rule count, got:\n%s", bar)
	}
	app.open(tabFiles)
	for _, key := range []struct {
		key tcell.Key
		r   rune
	}{{tcell.KeyTab, 0}, {tcell.KeyEnter, 0}, {tcell.KeyRune, 'd'}} {
		press(app, key.key, key.r)
		if app.inDetails {
			t.Fatalf("key %v %q moved the focus to the details of nothing", key.key, key.r)
		}
	}

	scanning := NewScanningApp()
	if n := len(listRows(scanning)); n != 0 {
		t.Errorf("the list has %d rows before the report, want 0", n)
	}
	if got := scanning.details.GetText(true); got != "No results yet." {
		t.Errorf("details before the report: %q", got)
	}
	if got := scanning.info.GetText(true); !strings.Contains(got, "Scanning...") {
		t.Errorf("counts before the report do not say the scan runs: %q", got)
	}
}

func TestKeys(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{
		found(localFile("a.txt"), "IsValidName", "first"),
		found(localFile("b.txt"), "HasOnlyASCII", "second"),
	}))
	last := len(tabs) - 1
	type state struct {
		tab       int
		inDetails bool
	}
	type step struct {
		name string
		key  tcell.Key
		r    rune
		want state
	}
	steps := []step{
		{"left stops at the first tab", tcell.KeyLeft, 0, state{tabFiles, false}},
		{"right", tcell.KeyRight, 0, state{tabChecks, false}},
		{"tab to the details", tcell.KeyTab, 0, state{tabChecks, true}},
		{"tab back", tcell.KeyTab, 0, state{tabChecks, false}},
		{"D", tcell.KeyRune, 'D', state{tabChecks, true}},
		{"s", tcell.KeyRune, 's', state{tabFiles, false}},
		{"enter", tcell.KeyEnter, 0, state{tabFiles, true}},
		{"c", tcell.KeyRune, 'c', state{tabChecks, false}},
		{"d", tcell.KeyRune, 'd', state{tabChecks, true}},
		{"right from the details", tcell.KeyRight, 0, state{tabChecks + 1, true}},
		{"tab without a list", tcell.KeyTab, 0, state{tabChecks + 1, true}},
		{"left to a list", tcell.KeyLeft, 0, state{tabChecks, false}},
		{"F", tcell.KeyRune, 'F', state{tabFiles, false}},
		{"S", tcell.KeyRune, 'S', state{tabFiles, false}},
		{"C", tcell.KeyRune, 'C', state{tabChecks, false}},
	}
	for tab := tabChecks + 1; tab <= last; tab++ {
		steps = append(steps, step{"right", tcell.KeyRight, 0, state{tab, true}})
	}
	steps = append(steps, step{"right stops at the last tab", tcell.KeyRight, 0, state{last, true}})

	for _, step := range steps {
		press(app, step.key, step.r)
		if got := (state{app.tab, app.inDetails}); got != step.want {
			t.Fatalf("after %s: %+v, want %+v", step.name, got, step.want)
		}
		focused := tview.Primitive(app.list)
		if step.want.inDetails {
			focused = app.details
		}
		if app.app.GetFocus() != focused {
			t.Fatalf("after %s: the focus is not on the pane the state names", step.name)
		}
	}
}

func TestArrowsMoveAndScroll(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{
		found(localFile("a.txt"), "IsValidName", "first"),
		found(localFile("b.txt"), "IsValidName", "second"),
	}))
	press(app, tcell.KeyDown, 0)
	if got := app.details.GetText(true); app.sel[tabFiles] != 1 || !strings.Contains(got, "second") {
		t.Errorf("down in the list: row %d, details:\n%s", app.sel[tabFiles], got)
	}
	press(app, tcell.KeyTab, 0)
	press(app, tcell.KeyDown, 0)
	if row, _ := app.details.GetScrollOffset(); row != 2 {
		t.Errorf("down in the details scrolled to line %d, want 2", row)
	}
	press(app, tcell.KeyUp, 0)
	if row, _ := app.details.GetScrollOffset(); row != 0 {
		t.Errorf("up in the details scrolled to line %d, want 0", row)
	}
	if app.sel[tabFiles] != 1 {
		t.Errorf("scrolling the details moved the list to row %d", app.sel[tabFiles])
	}
}

func TestSummaryKeys(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{found(localFile("a[b].txt"), "IsValidName", "bad name")}))
	app.SetLocation("/scan")
	app.SetSummary("Intro.", 5, 3)
	var copied string
	app.copy = func(text string) (string, string) {
		copied = text
		return "clipboard unavailable", "\n\n[red]Note: none[-]"
	}
	press(app, tcell.KeyTab, 0)

	for _, closing := range []struct {
		key tcell.Key
		r   rune
	}{{tcell.KeyEsc, 0}, {tcell.KeyRune, 'x'}, {tcell.KeyRune, 'X'}, {tcell.KeyRune, 'q'}, {tcell.KeyRune, 'Q'}} {
		press(app, tcell.KeyRune, 'X')
		if !app.summaryVisible {
			t.Fatal("X did not open the summary")
		}
		shown := unbreak(app.summary.GetText(true))
		if !strings.HasPrefix(copied, "Intro.\n\n=== Package Checker Scan Summary ===\nLocation: /scan\n") ||
			!strings.Contains(copied, "- a[b].txt: bad name") || shown != copied+"\n\nNote: none" {
			t.Errorf("copied:\n%s\nshown:\n%s", copied, shown)
		}
		// The closing keys come first: a narrow screen cuts the title's end.
		if title := app.summary.GetTitle(); !strings.HasPrefix(title, " Summary: Esc or X closes") ||
			!strings.Contains(title, "clipboard unavailable") {
			t.Errorf("summary title %q does not say how to close it and how the copy went", title)
		}
		press(app, tcell.KeyRight, 0)
		if app.tab != tabFiles {
			t.Fatal("a key of the view worked under the summary")
		}
		press(app, closing.key, closing.r)
		if app.summaryVisible || app.app.GetFocus() != app.details {
			t.Fatalf("key %v %q: summary visible %v, focus back on the details %v",
				closing.key, closing.r, app.summaryVisible, app.app.GetFocus() == app.details)
		}
	}
}

func TestQuitKeys(t *testing.T) {
	for _, quit := range []struct {
		key tcell.Key
		r   rune
	}{{tcell.KeyRune, 'q'}, {tcell.KeyRune, 'Q'}, {tcell.KeyEsc, 0}, {tcell.KeyCtrlC, 0}} {
		a := NewScanningApp()
		screen := tcell.NewSimulationScreen("UTF-8")
		a.app.SetScreen(screen)
		done := make(chan error, 1)
		go func() { done <- a.Run() }()
		screen.InjectKey(quit.key, quit.r, tcell.ModNone)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("key %v %q did not end Run", quit.key, quit.r)
		}
	}
}

func TestShowReportSelectsTheFirstFile(t *testing.T) {
	a := NewScanningApp()
	press(a, tcell.KeyRight, 0)
	press(a, tcell.KeyRight, 0)
	a.showReport(buildReport([]model.Message{
		found(localFile("a.txt"), "IsValidName", "first"),
		found(localFile("b.txt"), "IsValidName", "second"),
	}))
	if a.tab != tabFiles || a.inDetails || a.row() != 0 || !strings.Contains(a.details.GetText(true), "first") || strings.Contains(a.keys.GetText(true), "Space") {
		t.Errorf("tab %d, in details %v, row %d, hints %q, details:\n%s", a.tab, a.inDetails, a.row(), a.keys.GetText(true), a.details.GetText(true))
	}
}

func TestUntrustedTextShownLiterally(t *testing.T) {
	archive := localFile(taggedName)
	member := memberOf(archive, taggedName)
	msgs := []model.Message{
		found(member, "IsValidName", taggedName, taggedName),
		found(localFile("x"+taggedName), taggedName, "m"),
		skipped(member, "IsValidName", taggedName),
		{Content: taggedName, Source: &model.Entity{Kind: taggedName, Name: taggedName}, Check: "IsValidName"},
	}
	diags := []model.Diagnostic{
		{Level: model.DiagError, Message: taggedName, Timestamp: testStamp},
		{Level: model.DiagWarning, Message: taggedName, Timestamp: testStamp},
	}
	app := newTestApp(report.Build(msgs, diags, []model.File{archive, localFile("x" + taggedName)}, []model.File{member}, nil, testTime))
	press(app, tcell.KeyRune, ' ')
	app.list.Select(1, 0) // the member, under its archive

	for name, want := range map[string]int{ // occurrences of taggedName on screen
		"Files":    6, // label, path, archive, message, skip reason
		"Checks":   3, // label, message
		"Rules":    3, // rule, label
		"Metadata": 3, // kind, name, message
		"Skipped":  3, // label, reason
		"PDFs":     2,
		"Errors":   1,
		"Warnings": 1,
	} {
		t.Run(name, func(t *testing.T) {
			got := unbreak(view(t, app, name))
			if n := strings.Count(got, taggedName); n != want {
				t.Errorf("%q shown %d times, want %d; got:\n%s", taggedName, n, want, got)
			}
		})
	}
	if got, name := unbreak(view(t, app, "Files")), "Name: "+path.Base(taggedName)+"\n"; !strings.Contains(got, name) {
		t.Errorf("file name not shown literally, want %q in:\n%s", name, got)
	}
	if got, want := unbreak(strings.Join(listRows(app), "\n")), "▾ "+taggedName+": 1\n  └ "+taggedName+": 1\nx"+taggedName+": 1"; got != want {
		t.Errorf("Files list:\n%s\nwant:\n%s", got, want)
	}
	app.open(tabChecks)
	if got := unbreak(listRows(app)[1]); got != taggedName+": 1" {
		t.Errorf("Checks list row %q, want %q", got, taggedName+": 1")
	}

	app.SetLocation(taggedName)
	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(80, 3)
	app.info.SetBorder(true).SetRect(0, 0, 80, 3)
	app.info.Draw(scr)
	if top := screenLines(scr)[0]; !strings.Contains(unbreak(top), " pc: "+taggedName+" ") {
		t.Errorf("location not shown literally in the title: %q", top)
	}
}

func TestFlow(t *testing.T) {
	parts := []string{"[red]one[-]", "two", "[::b]three[::-]", "a-part-wider-than-the-line", "four"}
	tests := []struct {
		width int
		want  string
	}{
		{80, "[red]one[-]  two  [::b]three[::-]  a-part-wider-than-the-line  four"},
		{15, "[red]one[-]  two  [::b]three[::-]\na-part-wider-than-the-line\nfour"},
		{14, "[red]one[-]  two\n[::b]three[::-]\na-part-wider-than-the-line\nfour"},
		{0, "[red]one[-]\ntwo\n[::b]three[::-]\na-part-wider-than-the-line\nfour"},
	}
	for _, tt := range tests {
		got, n := flow(parts, tt.width)
		if got != tt.want || n != strings.Count(tt.want, "\n")+1 {
			t.Errorf("flow at width %d = %q in %d lines, want %q", tt.width, got, n, tt.want)
		}
	}
	if got, n := flow(nil, 10); got != "" || n != 1 {
		t.Errorf("flow of nothing = %q in %d lines", got, n)
	}
}

func TestLayoutSizes(t *testing.T) {
	a := newTestApp(fixtureReport())
	a.SetLocation("/scan")

	t.Run("a tab without a list gives the details the full width", func(t *testing.T) {
		a.open(tabNamed(t, "PDFs"))
		defer a.open(tabFiles)
		lines := draw(t, a, 80, 24)
		if lineWith(lines, " Files ═") != "" || !strings.HasPrefix(lineWith(lines, " Details "), "╔ Details ") {
			t.Errorf("the details are not alone:\n%s", strings.Join(lines, "\n"))
		}
		if hints := lines[23]; strings.Contains(hints, "Tab") {
			t.Errorf("Tab is offered without a list: %q", hints)
		}
	})

	t.Run("59 columns: one pane, the focused one", func(t *testing.T) {
		lines := draw(t, a, 59, 24)
		if panes := lineWith(lines, "╔ Files "); panes == "" || strings.Contains(panes, " Details ") || lineWith(lines, "▸ a/data.zip") == "" {
			t.Errorf("want the list alone, with its selected row:\n%s", strings.Join(lines, "\n"))
		}
		a.focus(true)
		defer a.focus(false)
		lines = draw(t, a, 59, 24)
		if lineWith(lines, " Files ─") != "" || !strings.HasPrefix(lineWith(lines, " Details "), "╔ Details ") {
			t.Errorf("want the details alone:\n%s", strings.Join(lines, "\n"))
		}
		if !strings.Contains(lineWith(lines, "↑↓"), "↑↓ scroll") {
			t.Errorf("the hints do not say the arrows scroll:\n%s", strings.Join(lines, "\n"))
		}
	})

	t.Run("19 rows: counts without a border, no key hints", func(t *testing.T) {
		lines := draw(t, a, 80, 19)
		if !strings.HasPrefix(lines[0], " Must fix 5 ") || !strings.HasPrefix(lines[1], "Files 12  Files with findings 8") {
			t.Errorf("first rows are not the plain counts:\n%s\n%s", lines[0], lines[1])
		}
		if !strings.HasPrefix(lines[2], "Files 15  Checks 4") {
			t.Errorf("the counts take more than two rows: %q", lines[2])
		}
		if !strings.HasPrefix(lines[18], "Scan complete") || lineWith(lines, "Q quit") != "" {
			t.Errorf("last row is not the progress line: %q", lines[18])
		}
	})

	t.Run("11 rows: tab bar, panes and progress line", func(t *testing.T) {
		lines := draw(t, a, 80, 11)
		if !strings.HasPrefix(lines[0], "Files 15  Checks 4") || !strings.HasPrefix(lines[1], "╔ Files ") ||
			!strings.HasPrefix(lines[10], "Scan complete") {
			t.Errorf("want tab bar, panes, progress line:\n%s", strings.Join(lines, "\n"))
		}
	})

	t.Run("30x10: the tab bar line with the open tab", func(t *testing.T) {
		a.open(tabNamed(t, "Errors"))
		defer a.open(tabFiles)
		if lines := draw(t, a, 30, 10); !strings.Contains(lines[0], "Errors 2") {
			t.Errorf("the open tab is not named:\n%s", strings.Join(lines, "\n"))
		}
	})

	t.Run("30 columns: the tab bar wraps", func(t *testing.T) {
		lines := draw(t, a, 30, 24)
		if lineWith(lines, "Errors 2") == "" || !strings.HasPrefix(lineWith(lines, " Files "), "╔ Files ") {
			t.Errorf("a tab or the list is missing:\n%s", strings.Join(lines, "\n"))
		}
	})
}

func TestScreenGolden(t *testing.T) {
	for _, size := range []struct {
		w, h     int
		unfolded bool
	}{{80, 24, false}, {160, 48, true}} {
		a := newTestApp(fixtureReport())
		a.SetLocation("/scan")
		if size.unfolded {
			press(a, tcell.KeyRune, ' ')
		}
		text := strings.Join(draw(t, a, size.w, size.h), "\n") + "\n"
		testkit.Golden(t, fmt.Sprintf("testdata/screen-%dx%d.golden", size.w, size.h), text, nil)
	}
}

// Only meaningful under -race: the scan goroutine reports while keys arrive.
func TestUpdatesFromScanGoroutineWhileKeysArrive(t *testing.T) {
	a := NewScanningApp()
	screen := tcell.NewSimulationScreen("UTF-8")
	a.app.SetScreen(screen)
	runErr := make(chan error, 1)
	go func() { runErr <- a.Run() }()

	var msgs []model.Message
	for i := range 30 {
		msgs = append(msgs, found(localFile(fmt.Sprintf("file%02d.txt", i)), "HasOnlyASCII", "non-ASCII"))
	}
	data := buildReport(msgs)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		keys := []tcell.Key{tcell.KeyRight, tcell.KeyDown, tcell.KeyLeft, tcell.KeyUp, tcell.KeyTab}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				screen.InjectKey(keys[i%len(keys)], 0, tcell.ModNone)
			}
		}
	}()
	files := make(chan int, 1)
	go func() {
		for i := range 20 {
			a.UpdateScanProgress(model.Progress{Phase: model.PhaseFileChecks, Current: i, Total: 20})
		}
		a.UpdateData(data)
		a.app.QueueUpdate(func() { files <- tabs[tabFiles].count(a) })
	}()
	select {
	case n := <-files:
		if n != len(data.Files) {
			t.Errorf("the Files tab has %d rows, want %d", n, len(data.Files))
		}
	case err := <-runErr:
		t.Fatalf("Run returned before the report was shown: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the report never reached the event loop")
	}
	a.app.Stop()
	if err := <-runErr; err != nil {
		t.Errorf("Run: %v", err)
	}
}
