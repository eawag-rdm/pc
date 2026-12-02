package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/gdamore/tcell/v2"
)

// overviewReport has a file, an archive with a finding of its own and two
// members, an archive only a member of which has a finding, a file and the
// repository.
func overviewReport() *report.Report {
	b, c := localFile("b.zip"), localFile("c.zip")
	msgs := []model.Message{
		found(localFile("a.txt"), "IsValidName", "bad a"),
		found(b, "IsValidName", "bad b", "names"),
		found(memberOf(b, "in/one.txt"), "IsFreeOfKeywords", "word 1", "words"),
		found(memberOf(b, "in/one.txt"), "IsFreeOfKeywords", "word 2", "words"),
		skipped(memberOf(b, "in/two.pdf"), "IsFreeOfKeywords", "no text"),
		found(memberOf(c, "x.txt"), "IsValidName", "bad x"),
		found(localFile("d.txt"), "IsValidName", "bad d"),
		found(model.Repository{}, "HasReadme", "no readme"),
	}
	files := []model.File{localFile("a.txt"), b, c, localFile("d.txt"), localFile("clean.txt")}
	return report.Build(msgs, nil, files, nil, map[string]model.RuleInfo{
		"names": {Priority: model.PriorityRecommended},
		"words": {Priority: model.PriorityMust},
	}, testTime)
}

// TestFilesListUnfoldsTheArchiveUnderTheCursor walks the Files list: an archive's members are rows
// while the cursor is on the archive or on one of them, and the cursor moves to the row the key meant.
func TestFilesListUnfoldsTheArchiveUnderTheCursor(t *testing.T) {
	app := newTestApp(overviewReport())
	const (
		folded = "a.txt: 1\n▸ b.zip: 3\n▸ c.zip: 1\nd.txt: 1\nRepository: 1"
		openB  = "a.txt: 1\n▾ b.zip: 3\n  └ in/one.txt: 2\n  └ in/two.pdf: skip\n▸ c.zip: 1\nd.txt: 1\nRepository: 1"
		openC  = "a.txt: 1\n▸ b.zip: 3\n▾ c.zip: 1\n  └ x.txt: 1\nd.txt: 1\nRepository: 1"
	)
	steps := []struct {
		key     tcell.Key
		row     int
		list    string
		details string // the heading of the details
	}{
		{tcell.KeyDown, 1, openB, "b.zip"},
		{tcell.KeyDown, 2, openB, "b.zip > in/one.txt"},
		{tcell.KeyDown, 3, openB, "b.zip > in/two.pdf"},
		{tcell.KeyDown, 2, openC, "c.zip"}, // b folds above the cursor
		{tcell.KeyDown, 3, openC, "c.zip > x.txt"},
		{tcell.KeyDown, 3, folded, "d.txt"},
		{tcell.KeyDown, 4, folded, "Repository"},
		{tcell.KeyDown, 4, folded, "Repository"}, // the end
		{tcell.KeyUp, 3, folded, "d.txt"},
		{tcell.KeyUp, 2, openC, "c.zip"}, // from below: the archive, not its last member
		{tcell.KeyUp, 1, openB, "b.zip"},
		{tcell.KeyUp, 0, folded, "a.txt"},
		{tcell.KeyEnd, 4, folded, "Repository"},
		{tcell.KeyHome, 0, folded, "a.txt"},
	}
	if got := strings.Join(listRows(app), "\n"); got != folded {
		t.Fatalf("list of a new report:\n%s\nwant:\n%s", got, folded)
	}
	for i, step := range steps {
		press(app, step.key, 0)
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
	if bar := app.tabBar.GetText(true); !strings.HasPrefix(bar, "Files 7 ") {
		t.Errorf("the tab bar does not count the files and members with findings and the repository: %q", bar)
	}
}

// TestFilesListUnfoldsTheFirstRow pins that a report whose first file is an
// archive shows it unfolded: the cursor starts on it.
func TestFilesListUnfoldsTheFirstRow(t *testing.T) {
	zip := localFile("a.zip")
	app := newTestApp(buildReport([]model.Message{
		found(memberOf(zip, "x.txt"), "IsValidName", "bad x"),
		found(localFile("b.txt"), "IsValidName", "bad b"),
	}, zip))
	if got, want := strings.Join(listRows(app), "\n"), "▾ a.zip: 1\n  └ x.txt: 1\nb.txt: 1"; got != want {
		t.Errorf("list:\n%s\nwant:\n%s", got, want)
	}
	// The same after the Checks tab and back: the fold belongs to the cursor.
	press(app, tcell.KeyRune, 'c')
	press(app, tcell.KeyRune, 'f')
	press(app, tcell.KeyDown, 0)
	if got := app.details.GetText(true); !strings.HasPrefix(got, "a.zip > x.txt\n") {
		t.Errorf("down from the archive does not open its member:\n%s", got)
	}
}

// TestArchiveRowCountsItsMembers pins that an archive's count takes the colour of the most urgent
// finding of its members, folded or not.
func TestArchiveRowCountsItsMembers(t *testing.T) {
	app := newTestApp(overviewReport())
	for range 2 { // folded, then under the cursor
		if cell := (rows{a: app}).GetCell(1, 1); cell.Text != "3" || cellColor(cell) != tcell.ColorRed {
			t.Errorf("the archive's count cell %q in %v, want 3 in red", cell.Text, cellColor(cell))
		}
		press(app, tcell.KeyDown, 0)
	}
	app.list.Select(4, 0) // c.zip, under the unfolded b.zip
	want := "c.zip\n\nFindings (0)\n\nMembers with findings or notes (1)\n\n1. x.txt  1 finding\n"
	if got := app.details.GetText(true); got != want {
		t.Errorf("an archive with no finding of its own:\n%s\nwant:\n%s", got, want)
	}

	// An archive whose member was only scanned in part says so too.
	zip := localFile("p.zip")
	part := model.Message{Kind: model.Warning, Content: "cut", Source: memberOf(zip, "x.pdf"), Check: "IsFreeOfKeywords"}
	if got, want := strings.Join(listRows(newTestApp(buildReport([]model.Message{part}, zip))), "\n"), "▾ p.zip: part\n  └ x.pdf: part"; got != want {
		t.Errorf("list:\n%s\nwant:\n%s", got, want)
	}
}

// TestArchiveDetailsListTheFirstMembers pins the cap on an archive's member
// list in the details, and A.
func TestArchiveDetailsListTheFirstMembers(t *testing.T) {
	const n = config.DetailEntries + 50
	zip := localFile("big.zip")
	msgs := make([]model.Message, n)
	for i := range msgs {
		msgs[i] = found(memberOf(zip, fmt.Sprintf("m%03d.txt", i)), "IsValidName", "bad name")
	}
	app := newTestApp(buildReport(msgs, zip))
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
}

// listRow is the drawn row of the list that starts with label, without the
// list's borders.
func listRow(lines []string, label string) string {
	row, _, _ := strings.Cut(strings.TrimPrefix(lineWith(lines, "║"+label), "║"), "║")
	return row
}

// endsInCount reports whether a drawn row of the list ends in count and the
// one blank before the border.
func endsInCount(row, count string) bool {
	return strings.HasSuffix(row, " "+count+" ") && !strings.HasSuffix(row, "  ")
}

// TestFilesListAtEverySize pins the list as drawn: the count at the right
// edge, in words when the list is wide, and never cut off by a long name,
// one blank before the border.
func TestFilesListAtEverySize(t *testing.T) {
	long := localFile("a/" + strings.Repeat("long-name-", 12) + ".zip")
	msgs := []model.Message{found(long, "IsValidName", "bad name")}
	for i := range 12 {
		msgs = append(msgs, found(memberOf(long, strings.Repeat("deep/", 15)+"member.txt"), "IsValidName", fmt.Sprintf("bad %d", i)))
	}
	msgs = append(msgs, skipped(localFile("b.pdf"), "IsFreeOfKeywords", "no text"))
	app := newTestApp(buildReport(msgs))

	for _, size := range []struct {
		w, h   int
		counts [3]string // of the archive, its member and b.pdf
	}{
		{160, 48, [3]string{"13 findings", "12 findings", "skipped"}},
		{80, 24, [3]string{"13", "12", "skip"}},
		{59, 24, [3]string{"13 findings", "12 findings", "skipped"}},
		{30, 10, [3]string{"13", "12", "skip"}},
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

// TestRepositoryCountHasRoom pins that the repository's count is one of
// those the count column is as wide as: no other row has two digits here.
func TestRepositoryCountHasRoom(t *testing.T) {
	msgs := []model.Message{found(localFile(strings.Repeat("long-name-", 12)+".csv"), "IsValidName", "bad name")}
	for i := range 12 {
		msgs = append(msgs, found(model.Repository{}, "ReadMeContainsTOC", fmt.Sprintf("not in the readme: %d", i)))
	}
	lines := draw(t, newTestApp(buildReport(msgs)), 160, 48)
	for label, count := range map[string]string{"long-name-": "1 finding", "Repository": "12 findings"} {
		if !endsInCount(listRow(lines, label), count) {
			t.Errorf("the row %q does not end in %q:\n%s", label, count, strings.Join(lines, "\n"))
		}
	}
}

// TestFoldingKeepsTheCursorInPlace pins the list's scroll position when the cursor leaves an archive
// with more members than the list has rows: the next file stays where the cursor was.
func TestFoldingKeepsTheCursorInPlace(t *testing.T) {
	const before, members, after = 30, 100, 30
	zip := localFile("m.zip")
	var msgs []model.Message
	for i := range before {
		msgs = append(msgs, found(localFile(fmt.Sprintf("a%02d.txt", i)), "IsValidName", "bad name"))
	}
	for i := range members {
		msgs = append(msgs, found(memberOf(zip, fmt.Sprintf("m%03d.txt", i)), "IsValidName", "bad name"))
	}
	for i := range after {
		msgs = append(msgs, found(localFile(fmt.Sprintf("z%02d.txt", i)), "IsValidName", "bad name"))
	}
	app := newTestApp(buildReport(msgs, zip))

	// place is the cursor's row on screen, from the list's first.
	place := func() int {
		draw(t, app, 80, 24)
		offset, _ := app.list.GetOffset()
		return app.sel[tabFiles] - offset
	}
	for range before + members {
		press(app, tcell.KeyDown, 0)
		place() // the list scrolls when it is drawn
	}
	_, _, _, height := app.list.GetInnerRect()
	if got := place(); app.sel[tabFiles] != before+members || got != height-1 {
		t.Fatalf("on the last member: row %d at place %d of %d", app.sel[tabFiles], got, height)
	}
	press(app, tcell.KeyDown, 0)
	got := place()
	if heading, _, _ := strings.Cut(app.details.GetText(true), "\n"); heading != "z00.txt" || app.sel[tabFiles] != before+1 || got != height-1 {
		t.Errorf("after the archive: %q in row %d at place %d, want z00.txt in row %d at place %d",
			heading, app.sel[tabFiles], got, before+1, height-1)
	}
}
