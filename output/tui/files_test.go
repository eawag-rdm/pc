package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// overviewReport has a file, an archive with a finding of its own and two
// members, an archive only a member of which has a finding, a file, another
// such archive and the repository.
func overviewReport() *report.Report {
	b, c, e := localFile("b.zip"), localFile("c.zip"), localFile("e.zip")
	msgs := []model.Message{
		found(localFile("a.txt"), "IsValidName", "bad a"),
		found(b, "IsValidName", "bad b", "names"),
		found(memberOf(b, "in/one.txt"), "IsFreeOfKeywords", "word 1", "words"),
		found(memberOf(b, "in/one.txt"), "IsFreeOfKeywords", "word 2", "words"),
		warned(memberOf(b, "in/two.pdf"), "IsFreeOfKeywords", "no text"),
		found(memberOf(c, "x.txt"), "IsValidName", "bad x"),
		found(localFile("d.txt"), "IsValidName", "bad d"),
		found(memberOf(e, "y.txt"), "IsValidName", "bad y"),
		found(model.Repository{}, "HasReadme", "no readme"),
	}
	files := []model.File{localFile("a.txt"), b, c, localFile("d.txt"), e, localFile("clean.txt")}
	return report.Build(msgs, files, nil, map[string]model.RuleInfo{
		"names": {Priority: model.PriorityRecommended},
		"words": {Priority: model.PriorityMust},
	}, testTime)
}

func TestSpaceFoldsArchives(t *testing.T) {
	app := newTestApp(overviewReport())
	const (
		a, d, r  = "a.txt: 1\n", "d.txt: 1\n", "Repository: 1"
		b, bOpen = "▸ b.zip: 3 !\n", "▾ b.zip: 3 !\n  └ in/one.txt: 2\n  └ in/two.pdf: warning\n"
		c, cOpen = "▸ c.zip: 1\n", "▾ c.zip: 1\n  └ x.txt: 1\n"
		e, eOpen = "▸ e.zip: 1\n", "▾ e.zip: 1\n  └ y.txt: 1\n"
		folded   = a + b + c + d + e + r
		all      = a + bOpen + cOpen + d + eOpen + r
	)
	steps := []struct {
		key     tcell.Key
		r       rune
		row     int
		list    string
		details string // the heading of the details
	}{
		{tcell.KeyHome, 0, 0, folded, "a.txt"},
		{tcell.KeyRune, ' ', 0, folded, "a.txt"},
		{tcell.KeyDown, 0, 1, folded, "b.zip"},
		{tcell.KeyDown, 0, 2, folded, "c.zip"},
		{tcell.KeyRune, ' ', 2, a + b + cOpen + d + e + r, "c.zip"},
		{tcell.KeyUp, 0, 1, a + b + cOpen + d + e + r, "b.zip"},
		{tcell.KeyRune, ' ', 1, a + bOpen + cOpen + d + e + r, "b.zip"},
		{tcell.KeyEnd, 0, 8, a + bOpen + cOpen + d + e + r, "Repository"},
		{tcell.KeyRune, ' ', 8, a + bOpen + cOpen + d + e + r, "Repository"},
		{tcell.KeyUp, 0, 7, a + bOpen + cOpen + d + e + r, "e.zip"},
		{tcell.KeyRune, ' ', 7, all, "e.zip"},
		{tcell.KeyTab, 0, 7, all, "e.zip"},
		{tcell.KeyRune, ' ', 7, all, "e.zip"}, // in the details
		{tcell.KeyTab, 0, 7, all, "e.zip"},
		{tcell.KeyDown, 0, 8, all, "e.zip > y.txt"},
		{tcell.KeyDown, 0, 9, all, "Repository"},
		{tcell.KeyUp, 0, 8, all, "e.zip > y.txt"},
		{tcell.KeyUp, 0, 7, all, "e.zip"},
		{tcell.KeyUp, 0, 6, all, "d.txt"},
		{tcell.KeyUp, 0, 5, all, "c.zip > x.txt"},
		{tcell.KeyUp, 0, 4, all, "c.zip"},
		{tcell.KeyUp, 0, 3, all, "b.zip > in/two.pdf"},
		{tcell.KeyRune, 'c', 0, "", ""}, // the Checks tab: Space on its second row
		{tcell.KeyDown, 0, 0, "", ""},
		{tcell.KeyRune, ' ', 0, "", ""},
		{tcell.KeyRune, 'f', 3, all, "b.zip > in/two.pdf"},
		{tcell.KeyRune, ' ', 1, a + b + cOpen + d + eOpen + r, "b.zip"},
		{tcell.KeyDown, 0, 2, a + b + cOpen + d + eOpen + r, "c.zip"},
		{tcell.KeyRune, ' ', 2, a + b + c + d + eOpen + r, "c.zip"},
	}
	for i, step := range steps {
		press(app, step.key, step.r)
		want := "" // the Space hint, none on a row where Space does nothing
		if app.tab == tabFiles && !app.inDetails {
			switch label := strings.Split(step.list, "\n")[step.row]; {
			case strings.HasPrefix(label, "▸"):
				want = "Space unfold"
			case strings.HasPrefix(label, "▾"), strings.HasPrefix(label, "  └"):
				want = "Space fold"
			}
		}
		if hints := app.keys.GetText(true); want == "" && strings.Contains(hints, "Space") || !strings.Contains(hints, want) {
			t.Fatalf("step %d: the key hints %q, want %q", i, hints, want)
		}
		if app.tab != tabFiles {
			continue
		}
		list := strings.Join(listRows(app), "\n")
		heading, _, _ := strings.Cut(app.details.GetText(true), "\n")
		if app.sel[tabFiles] != step.row || list != step.list || heading != step.details {
			t.Fatalf("step %d: row %d, details of %q, list:\n%s\nwant row %d, details of %q, list:\n%s",
				i, app.sel[tabFiles], heading, list, step.row, step.details, step.list)
		}
		if row, _ := app.list.GetSelection(); row != step.row {
			t.Fatalf("step %d: the table's cursor is on row %d, want %d", i, row, step.row)
		}
	}
	if bar := app.tabBar.GetText(true); !strings.HasPrefix(bar, "Files 8 ") {
		t.Errorf("the tab bar does not count the files and members with findings and the repository: %q", bar)
	}
	press(app, tcell.KeyRune, ' ')
	app.showReport(overviewReport())
	if got := strings.Join(listRows(app), "\n"); got != folded {
		t.Errorf("list of a new report:\n%s\nwant:\n%s", got, folded)
	}
}

func TestListCounts(t *testing.T) {
	app := newTestApp(overviewReport())
	press(app, tcell.KeyDown, 0)
	for range 2 { // folded, then unfolded
		if cell := (rows{a: app}).GetCell(1, 1); cell.Text != "3" || cellColor(cell) != tcell.ColorRed {
			t.Errorf("the archive's count cell %q in %v, want 3 in red", cell.Text, cellColor(cell))
		}
		press(app, tcell.KeyRune, ' ')
	}
	app.list.Select(2, 0) // c.zip
	want := "c.zip\n\nFindings (0)\n\nListed members (1)\n\n1. x.txt  1 finding\n"
	if got := app.details.GetText(true); got != want {
		t.Errorf("an archive with no finding of its own:\n%s\nwant:\n%s", got, want)
	}

	// An error is not hidden behind a warning or a finding, on a row or its archive's.
	failed := func(src model.Source) model.Message {
		return model.Message{Kind: model.Error, Content: "failed", Source: src, Check: "IsFreeOfKeywords"}
	}
	zip, q, both := localFile("p.zip"), localFile("q.zip"), localFile("both.txt")
	noted := newTestApp(buildReport([]model.Message{
		failed(memberOf(zip, "x.pdf")), warned(memberOf(zip, "x.pdf"), "IsFreeOfSecrets", "no text"), warned(memberOf(zip, "y.txt"), "IsFreeOfKeywords", "binary"),
		found(q, "IsValidName", "bad q"), failed(memberOf(q, "z.txt")),
		found(both, "IsValidName", "bad"), warned(both, "IsFreeOfSecrets", "too large"), failed(both),
		found(localFile("err.txt"), "IsValidName", "bad"), failed(localFile("err.txt")),
		found(localFile("warn.txt"), "IsValidName", "bad"), warned(localFile("warn.txt"), "IsFreeOfSecrets", "too large"),
	}, zip, q))
	noted.list.Select(2, 0)
	if got := noted.details.GetText(true); !strings.Contains(got, "1. x.pdf  1 warning, 1 error\n") {
		t.Errorf("the archive's details do not name the member's warning and error:\n%s", got)
	}
	press(noted, tcell.KeyRune, ' ')
	want = "both.txt: 1 !!\nerr.txt: 1 !!\n▾ p.zip: error\n  └ x.pdf: error\n  └ y.txt: warning\n▸ q.zip: 1 !!\nwarn.txt: 1 !"
	if got := strings.Join(listRows(noted), "\n"); got != want {
		t.Errorf("list:\n%s\nwant:\n%s", got, want)
	}
	for row, color := range map[[2]int]string{{2, 1}: errorColor, {4, 1}: warningColor, {0, 2}: errorColor, {6, 2}: warningColor} {
		if got := cellColor((rows{a: noted}).GetCell(row[0], row[1])); got != tcell.GetColor(color) {
			t.Errorf("the cell %v is in %v, want %s", row, got, color)
		}
	}
	if warn, none := (rows{a: noted}).GetCell(6, 2).Text, (rows{a: noted}).GetCell(4, 2).Text; warn != "! " || none != "  " {
		t.Errorf("the mark cells %q and %q are not as wide as the widest mark", warn, none)
	}

	app.open(tabChecks) // a check's count is plain, its findings must be fixed or not
	if cell := (rows{a: app}).GetCell(1, 1); cell.Text != "2" || cellColor(cell) != tview.Styles.PrimaryTextColor {
		t.Errorf("a check's count cell %q in %v, want 2 in the plain colour", cell.Text, cellColor(cell))
	}
}

func TestArchiveDetailsListTheFirstMembers(t *testing.T) {
	const n = config.DetailEntries + 50
	zip := localFile("big.zip")
	msgs := make([]model.Message, n)
	for i := range msgs {
		msgs[i] = found(memberOf(zip, fmt.Sprintf("m%03d.txt", i)), "IsValidName", "bad name")
	}
	app := newTestApp(buildReport(msgs, zip))
	draw(t, app, 80, 24) // the folded list fits: the table follows its end
	press(app, tcell.KeyRune, ' ')
	if lines := draw(t, app, 80, 24); lineWith(lines, "▾ big.zip") == "" {
		t.Errorf("the unfolded archive's row is off screen:\n%s", strings.Join(lines, "\n"))
	}
	if got, want := (rows{a: app}).GetRowCount(), n+1; got != want {
		t.Fatalf("the unfolded archive has %d rows, want %d", got, want)
	}
	left := fmt.Sprintf("50 more. Press A to show all %d.", n)
	if got := app.details.GetText(true); !strings.Contains(got, left) || strings.Contains(got, "m249.txt") {
		t.Errorf("the member list is not cut at %d:\n%s", config.DetailEntries, got[max(0, len(got)-200):])
	}
	press(app, tcell.KeyRune, 'a')
	if got := app.details.GetText(true); strings.Contains(got, left) || !strings.Contains(got, "250. m249.txt  1 finding\n") {
		t.Errorf("A does not list every member:\n%s", got[max(0, len(got)-200):])
	}
	press(app, tcell.KeyEnd, 0)
	draw(t, app, 80, 24)
	press(app, tcell.KeyRune, ' ')
	if lines := draw(t, app, 80, 24); lineWith(lines, "▸ big.zip") == "" {
		t.Errorf("the archive folded from its last member is off screen:\n%s", strings.Join(lines, "\n"))
	}
}

// listRow is the drawn row of the list that starts with label, without the
// list's borders.
func listRow(lines []string, label string) string {
	row, _, _ := strings.Cut(strings.TrimPrefix(lineWith(lines, "║"+label), "║"), "║")
	return row
}

// endsInCount reports whether a drawn row of the list ends in count, with its
// mark column, and the one blank before the border.
func endsInCount(row, count string) bool {
	return strings.HasSuffix(row, " "+count+" ")
}

func TestFilesListAtEverySize(t *testing.T) {
	long := localFile("a/" + strings.Repeat("long-name-", 12) + ".zip")
	msgs := []model.Message{found(long, "IsValidName", "bad name")}
	for i := range 12 {
		msgs = append(msgs, found(memberOf(long, strings.Repeat("deep/", 15)+"member.txt"), "IsValidName", fmt.Sprintf("bad %d", i)))
	}
	msgs = append(msgs, warned(localFile("b.pdf"), "IsFreeOfKeywords", "no text"), warned(msgs[1].Source, "IsFreeOfSecrets", "too large"))
	app := newTestApp(buildReport(msgs))
	press(app, tcell.KeyRune, ' ')

	for _, size := range []struct {
		w, h   int
		counts [3]string // of the archive, its member and b.pdf, with the mark column
	}{
		{160, 48, [3]string{"13 findings !", "12 findings !", "warning  "}},
		{80, 24, [3]string{"13 !", "12 !", "warning  "}},
		{59, 24, [3]string{"13 findings !", "12 findings !", "warning  "}},
		{30, 10, [3]string{"13 !", "12 !", "warning  "}},
	} {
		lines := draw(t, app, size.w, size.h)
		for i, label := range []string{"▾ a/long-name-", "  └ deep/deep/", "b.pdf"} {
			if !endsInCount(listRow(lines, label), size.counts[i]) {
				t.Errorf("%dx%d: the row %q does not end in %q:\n%s", size.w, size.h, label, size.counts[i], strings.Join(lines, "\n"))
			}
		}
	}
	// A list with no room for a label still shows the count.
	if lines := draw(t, app, 8, 10); lineWith(lines, "13") == "" {
		t.Errorf("8x10: the archive's count is not shown:\n%s", strings.Join(lines, "\n"))
	}
}

func TestRepositoryCountHasRoom(t *testing.T) {
	// Only the repository row has two digits and a mark here.
	msgs := []model.Message{found(localFile(strings.Repeat("long-name-", 12)+".csv"), "IsValidName", "bad name")}
	for i := range 12 {
		msgs = append(msgs, found(model.Repository{}, "ReadMeContainsTOC", fmt.Sprintf("not in the readme: %d", i)))
	}
	lines := draw(t, newTestApp(buildReport(msgs)), 160, 48)
	if row := listRow(lines, "Repository"); !endsInCount(row, "12 findings") {
		t.Errorf("a list without marks has a mark column: %q", row)
	}
	msgs = append(msgs, warned(model.Repository{}, "IsFreeOfSecrets", "timeout"))
	lines = draw(t, newTestApp(buildReport(msgs)), 160, 48)
	for label, count := range map[string]string{"long-name-": "1 finding  ", "Repository": "12 findings !"} {
		if !endsInCount(listRow(lines, label), count) {
			t.Errorf("the row %q does not end in %q:\n%s", label, count, strings.Join(lines, "\n"))
		}
	}
}

// cellColor is the colour of a list cell's text.
func cellColor(cell *tview.TableCell) tcell.Color {
	color, _, _ := cell.Style.Decompose()
	return color
}

func TestFileDetailsRuleMessage(t *testing.T) {
	file := localFile("notes.txt")
	app := newTestApp(report.Build([]model.Message{
		found(file, "IsFreeOfKeywords", "hit 1", "words"),
		found(file, "IsFreeOfKeywords", "hit 2", "words", "plain"),
	}, []model.File{file}, nil, map[string]model.RuleInfo{"words": {Message: "Mean [it]"}}, testTime))
	got := app.details.GetText(false)
	want := "   hit 1\n   [::d]words: " + safeText("Mean [it]") + "[::-]\n"
	if !strings.Contains(got, want) || strings.Count(got, "words: ") != 1 || strings.Contains(got, "plain: ") {
		t.Errorf("details = %q, want the words message once after hit 1", got)
	}
}
