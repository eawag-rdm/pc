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

// cellColor is the colour of a list cell's text.
func cellColor(cell *tview.TableCell) tcell.Color {
	color, _, _ := cell.Style.Decompose()
	return color
}

// TestFileDetailsRuleMessage pins that a file's details show a rule's
// message once, under the first finding that names the rule, and nothing for
// a rule without one.
func TestFileDetailsRuleMessage(t *testing.T) {
	file := localFile("notes.txt")
	app := newTestApp(report.Build([]model.Message{
		found(file, "IsFreeOfKeywords", "hit 1", "words"),
		found(file, "IsFreeOfKeywords", "hit 2", "words", "plain"),
	}, nil, []model.File{file}, nil, map[string]model.RuleInfo{"words": {Message: "Mean [it]"}}, testTime))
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
	}, nil, []model.File{file}, nil, map[string]model.RuleInfo{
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
