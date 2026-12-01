package tui

import (
	"path"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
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

// listRows is the open list as shown, each row as "<label>: <count>".
func listRows(a *App) []string {
	content := rows{a: a}
	lines := make([]string, content.GetRowCount())
	for i := range lines {
		lines[i] = plain(content.GetCell(i, 0).Text) + ": " + plain(content.GetCell(i, 1).Text)
	}
	return lines
}

// cellColor is the colour of a list cell's text.
func cellColor(cell *tview.TableCell) tcell.Color {
	color, _, _ := cell.Style.Decompose()
	return color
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

// TestEmptyViews pins what each view says for a clean run, and for no run
// yet.
func TestEmptyViews(t *testing.T) {
	app := newTestApp(buildReport(nil))
	for name, want := range map[string]string{
		"Files":    "No file has a finding or a skip.",
		"Checks":   "No check reported a finding.",
		"Rules":    "No rule findings.",
		"Metadata": "No metadata findings.",
		"Skipped":  "No skipped files.",
		"PDFs":     "No PDF files found.",
		"Warnings": "No warnings.",
		"Errors":   "No errors.",
	} {
		if got := view(t, app, name); got != want {
			t.Errorf("%s shows %q, want %q", name, got, want)
		}
	}
	if bar := app.tabBar.GetText(true); !strings.Contains(bar, "Rules 0") {
		t.Errorf("tab bar missing the empty rule count, got:\n%s", bar)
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

// TestKeys pins every key of the view by the state it leaves.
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

// TestArrowsMoveAndScroll pins the up and down keys: a row in the list, two
// lines in the details.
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

// TestDetailsNeedASelection pins that the focus stays on an empty list.
func TestDetailsNeedASelection(t *testing.T) {
	app := newTestApp(buildReport(nil))
	for _, key := range []struct {
		key tcell.Key
		r   rune
	}{{tcell.KeyTab, 0}, {tcell.KeyEnter, 0}, {tcell.KeyRune, 'd'}} {
		press(app, key.key, key.r)
		if app.inDetails {
			t.Fatalf("key %v %q moved the focus to the details of nothing", key.key, key.r)
		}
	}
}

// TestSummaryKeys pins the copy-paste summary: X shows it with what the
// copy reported, the keys of the view are off while it shows, and Esc, X and
// Q close it with the focus back where it was.
func TestSummaryKeys(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{found(localFile("a[b].txt"), "IsValidName", "bad name")}))
	app.SetLocation("/scan")
	app.SetSummaryIntroText("Intro.")
	app.SetSummaryMaxIssuesBeforeTruncation(5)
	app.SetSummaryMinGroupSizeForTruncation(3)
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

// TestQuitKeys pins that Q, Esc and Ctrl-C end Run.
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

// TestSummaryOmitsRuleNames guards ONE artefact: the TUI's clipboard summary.
//
// That text is copied by a curator and sent to the DEPOSITOR — it is prefixed
// by the configured summaryIntroText ("We have analyzed your data
// package..."). Rule names are the operator's own configuration vocabulary
// (internal grouping labels), so they are kept out of THAT text, no matter how
// the rule section grows. This says nothing about the other outputs: the
// server's analyze response deliberately carries the rules, by an explicit
// operator decision that the section behaves like its two sibling
// sections everywhere.
func TestSummaryOmitsRuleNames(t *testing.T) {
	const ruleName = "internal-only-rule-name"

	data := buildReport([]model.Message{
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'PASSWORD'", ruleName),
	})

	sg := newSummaryGenerator(data, "my-package", "We have analyzed your data package.", 5, 3)
	result := sg.generate()

	if strings.Contains(result, ruleName) {
		t.Errorf("Depositor summary leaked rule name %q, got:\n%s", ruleName, result)
	}

	// Sanity: the summary really did render findings, so the check above is not
	// passing on an empty document.
	if !strings.Contains(result, "config.yaml") {
		t.Fatalf("Summary rendered no findings, got:\n%s", result)
	}
}

// TestShowReportSelectsTheFirstFile pins what a report arriving does to a
// view the user has moved in: the Files tab, its first row and its details,
// the focus on the list.
func TestShowReportSelectsTheFirstFile(t *testing.T) {
	a := NewScanningApp()
	press(a, tcell.KeyRight, 0)
	press(a, tcell.KeyRight, 0)
	a.showReport(buildReport([]model.Message{
		found(localFile("a.txt"), "IsValidName", "first"),
		found(localFile("b.txt"), "IsValidName", "second"),
	}))
	if a.tab != tabFiles || a.inDetails || a.row() != 0 || !strings.Contains(a.details.GetText(true), "first") {
		t.Errorf("tab %d, in details %v, row %d, details:\n%s", a.tab, a.inDetails, a.row(), a.details.GetText(true))
	}
}

// TestFileDetailsRuleMessage pins that a file's details show a rule's
// message once, under the first finding that names the rule, and nothing for
// a rule without one.
func TestFileDetailsRuleMessage(t *testing.T) {
	file := localFile("notes.txt")
	app := newTestApp(report.Build([]model.Message{
		found(file, "IsFreeOfKeywords", "hit 1", "words"),
		found(file, "IsFreeOfKeywords", "hit 2", "words", "plain"),
	}, nil, []model.File{file}, nil, map[string]checks.RuleInfo{"words": {Message: "Mean [it]"}}, testTime))
	got := app.details.GetText(false)
	want := "   hit 1\n   [::d]words: " + safeText("Mean [it]") + "[::-]\n"
	if !strings.Contains(got, want) || strings.Count(got, "words: ") != 1 || strings.Contains(got, "plain: ") {
		t.Errorf("details = %q, want the words message once after hit 1", got)
	}
}

// TestSkipsInTheFilesTab pins that a file with skips alone is listed, and
// that a file's details show its skips after its findings.
func TestSkipsInTheFilesTab(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{
		found(localFile("a.pdf"), "IsValidName", "bad name"),
		skipped(localFile("a.pdf"), "IsFreeOfKeywords", "too big"),
		skipped(localFile("b.pdf"), "IsFreeOfSecrets", "no text"),
		skipped(model.Repository{}, "IsFreeOfSecrets", "unnamed"),
	}))
	if got, want := strings.Join(listRows(app), "\n"), "a.pdf: 1\nb.pdf: skip\nRepository: skip"; got != want {
		t.Fatalf("list:\n%s\nwant:\n%s", got, want)
	}
	for row, want := range []string{
		"Findings (1)\n\n1.  Should fix  IsValidName\n   bad name\n\nSkipped (1)\n\n1. IsFreeOfKeywords\n   too big\n",
		"Findings (0)\n\nSkipped (1)\n\n1. IsFreeOfSecrets\n   no text\n",
		"Repository\n\nFindings (0)\n\nSkipped (1)\n\n1. IsFreeOfSecrets\n   unnamed\n",
	} {
		app.list.Select(row, 0)
		if got := app.details.GetText(true); !strings.HasSuffix(got, want) {
			t.Errorf("row %d details:\n%s\nwant the end:\n%s", row, got, want)
		}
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

// TestCounts pins that the counts box and the tab bar show the report's own
// counts.
func TestCounts(t *testing.T) {
	file1, file2 := localFile("file1.go"), localFile("file2.py")
	data := report.Build([]model.Message{
		found(file1, "Check1", "Issue 1"),
		found(file1, "Check1", "Issue 2"),
		found(file2, "Check2", "Issue 3"),
		found(model.Repository{}, "HasReadme", "No README"),
		skipped(localFile("binary1.bin"), "IsFreeOfKeywords", "Binary file detected"),
		skipped(localFile("binary2.exe"), "IsFreeOfKeywords", "Binary file detected"),
	}, []model.Diagnostic{
		{Level: model.DiagError, Message: "Error 1", Timestamp: testStamp},
		{Level: model.DiagError, Message: "Error 2", Timestamp: testStamp},
		{Level: model.DiagWarning, Message: "Warning 1", Timestamp: testStamp},
	}, []model.File{file1, file2, localFile("binary1.bin"), localFile("binary2.exe"), localFile("clean.txt")}, nil, nil, testTime)

	app := newTestApp(data)
	app.resize(200, 24) // one line of priorities, one of counts

	want := " Must fix 0    Should fix 4    Recommended to fix 0   " + testStamp + "\n" +
		"Files 5  Files with findings 2  File findings 3  Repository findings 1  Metadata findings 0  Skipped files 2  Warnings 1  Errors 2"
	if info := app.info.GetText(true); info != want {
		t.Errorf("counts:\n%s\nwant:\n%s", info, want)
	}
	if bar, want := app.tabBar.GetText(true), "Files 5  Checks 3  Rules 0  Metadata 0  Skipped 2  PDFs 0  Warnings 1  Errors 2"; bar != want {
		t.Errorf("tab bar %q, want %q", bar, want)
	}
}

// TestSameNamedMembersStaySeparate pins the identity by path: two archives of
// one name, each with a member of one name, give two archives, and each
// member opens its own findings.
func TestSameNamedMembersStaySeparate(t *testing.T) {
	zipA, zipB := localFile("a/data.zip"), localFile("b/data.zip")
	app := newTestApp(buildReport([]model.Message{
		found(memberOf(zipA, "readme.txt"), "IsFreeOfKeywords", "Found keyword 'password' in line 1"),
		found(memberOf(zipB, "readme.txt"), "IsFreeOfKeywords", "Found keyword 'token' in line 2"),
	}, zipA, zipB))

	for _, w := range []struct{ list, archive, has, hasNot string }{
		{"▾ a/data.zip: 1\n  └ readme.txt: 1\n▸ b/data.zip: 1", "a/data.zip", "'password'", "'token'"},
		{"▸ a/data.zip: 1\n▾ b/data.zip: 1\n  └ readme.txt: 1", "b/data.zip", "'token'", "'password'"},
	} {
		if got := strings.Join(listRows(app), "\n"); got != w.list {
			t.Errorf("list:\n%s\nwant:\n%s", got, w.list)
		}
		press(app, tcell.KeyDown, 0) // to the member
		got := app.details.GetText(true)
		if !strings.Contains(got, "Archive: "+w.archive+"\n") || !strings.Contains(got, w.has) || strings.Contains(got, w.hasNot) {
			t.Errorf("the member of %s shows the wrong findings:\n%s", w.archive, got)
		}
		press(app, tcell.KeyDown, 0) // to the next archive
	}
}

// TestRepositoryApartFromFileNamedRepository pins that a file named
// repository and the repository are two entries with their own findings.
func TestRepositoryApartFromFileNamedRepository(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{
		found(localFile("repository"), "IsValidName", "File name 'repository' has no extension"),
		found(model.Repository{}, "HasReadme", "No ReadMe file found in the package."),
	}))
	list := listRows(app)
	for i, w := range []struct{ label, has, hasNot string }{
		{"repository: 1", "IsValidName", "HasReadme"},
		{"Repository: 1", "HasReadme", "IsValidName"},
	} {
		if list[i] != w.label {
			t.Errorf("row %d is %q, want %q", i, list[i], w.label)
		}
		app.list.Select(i, 0)
		if got := app.details.GetText(true); !strings.Contains(got, w.has) || strings.Contains(got, w.hasNot) {
			t.Errorf("row %d shows the wrong findings:\n%s", i, got)
		}
	}
}

// TestListCountInTheMostUrgentColour pins the list's count column: a file's
// number of findings in the colour of its most urgent one.
func TestListCountInTheMostUrgentColour(t *testing.T) {
	file := localFile("notes.txt")
	app := newTestApp(report.Build([]model.Message{
		found(file, "IsFreeOfKeywords", "hit", "words"),
		found(file, "IsValidName", "bad", "names"),
	}, nil, []model.File{file}, nil, map[string]checks.RuleInfo{
		"words": {Priority: model.PriorityRecommended},
		"names": {Priority: model.PriorityMust},
	}, testTime))
	if cell := (rows{a: app}).GetCell(0, 1); cell.Text != "2" || cellColor(cell) != tcell.ColorRed {
		t.Errorf("count cell %q in %v, want 2 in red", cell.Text, cellColor(cell))
	}
	app.open(tabChecks)
	if cell := (rows{a: app}).GetCell(0, 1); cell.Text != "1" || cellColor(cell) != tview.Styles.PrimaryTextColor {
		t.Errorf("a check's count cell %q in %v, want 1 in the plain colour", cell.Text, cellColor(cell))
	}
}

// taggedName is a file name that tview would read as a hyperlink and a colour
// tag.
const taggedName = "a[:::https://evil.example/]tag[red]x.txt"

func unbreak(s string) string { return strings.ReplaceAll(s, tagBreak, "") }

// TestUntrustedTextShownLiterally feeds a tag-shaped value into every view
// and asserts the screen shows it verbatim, not as styling. The value is an
// archive's path and its member's path, so a label "<archive> > <path>"
// shows it twice; the member's name is the path's last element.
func TestUntrustedTextShownLiterally(t *testing.T) {
	archive := localFile(taggedName)
	member := memberOf(archive, taggedName)
	msgs := []model.Message{
		found(member, "IsValidName", taggedName, taggedName),
		skipped(member, "IsValidName", taggedName),
		{Content: taggedName, Source: &checks.MetaEntity{Kind: taggedName, Name: taggedName}, TestName: "IsValidName"},
	}
	diags := []model.Diagnostic{
		{Level: model.DiagError, Message: taggedName, Timestamp: testStamp},
		{Level: model.DiagWarning, Message: taggedName, Timestamp: testStamp},
	}
	app := newTestApp(report.Build(msgs, diags, []model.File{archive}, []model.File{member}, nil, testTime))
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

// TestTaggedFileNameResolves pins that only the displayed list text is
// escaped: selecting the entry must still open the file's details.
func TestTaggedFileNameResolves(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{
		found(localFile("0first.txt"), "IsValidName", "first"),
		found(localFile(taggedName), "IsValidName", "bad name"),
	}))

	if row := unbreak(listRows(app)[1]); row != taggedName+": 1" {
		t.Errorf("list row shown as %q, want %q", row, taggedName+": 1")
	}

	app.list.Select(1, 0)
	got := unbreak(app.details.GetText(true))
	if !strings.Contains(got, "Path: "+taggedName) || !strings.Contains(got, "bad name") {
		t.Errorf("selecting %q did not show its details, got:\n%s", taggedName, got)
	}
}

// TestTaggedCheckNameListed pins that the checks list shows a tag-like check
// name literally.
func TestTaggedCheckNameListed(t *testing.T) {
	app := newTestApp(buildReport([]model.Message{found(localFile("x.txt"), taggedName, "m")}))
	app.open(tabChecks)
	if row := unbreak(listRows(app)[0]); row != taggedName+": 1" {
		t.Errorf("checks list row shown as %q, want %q", row, taggedName+": 1")
	}
}
