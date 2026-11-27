package tui

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/outputtest"
	jsonformatter "github.com/eawag-rdm/pc/pkg/output/json"
)

// The TUI's texts as they are today, pinned before the TUI reads the output
// model instead of a JSON round trip. Rewrite the goldens with
// `go test ./pkg/output/tui -run 'TestTUIGolden|TestSummaryGolden' -update`.

// tuiNotes name today's known flaws where the screen golden shows them.
var tuiNotes = []outputtest.Note{
	{After: "== info ==", Contains: "Scanned: 7",
		Text: "\"Scanned\" counts the subjects WITH findings (len(scanned)), not the files scanned."},
	{After: "== info ==", Contains: "Issues: 16",
		Text: "the file named repository's finding is counted twice, from scanned[] and from the merged \"repository\" subject: the data holds 15 findings."},
	{After: "== subjects ==", Contains: "data.zip > readme.txt (2)",
		Text: "the readme.txt members of a/data.zip and b/data.zip are one entry."},
	{After: "== subjects ==", Contains: "data.zip (2)",
		Text: "a/data.zip and b/data.zip are one entry."},
	{After: "== subjects ==", Contains: "notes.txt (3)",
		Text: "a/notes.txt and b/notes.txt are one entry."},
	{After: "== subjects ==", Contains: "repository (1)",
		Text: "\"repository\" is listed twice, once for the file (here) and once for the repository (last); both open the same merged subject."},
	{After: "== subjects ==", Contains: "results.csv (2)",
		Text: "two CKAN resources named results.csv are one entry."},
	{After: "== subject 5:", Contains: "Issues (2):",
		Text: "the file named repository opens the merged subject, the repository's finding included."},
}

// summaryNotes name today's known flaws where the summary golden shows them.
var summaryNotes = []outputtest.Note{
	{Contains: "  - repository: No ReadMe",
		Text: "the repository's finding is labelled \"repository\": the renderer looks for \"Repository\" (formatIssueItem)."},
	{Contains: "  - data.zip -> readme.txt",
		Text: "members are written \"archive -> member\" here and \"archive > member\" everywhere else."},
	{Contains: "Total: 15 issues in 6 files",
		Text: "\"files\" are distinct subject names without the archive: readme.txt (two members and a top-level file), notes.txt, results.csv and data.zip each count once, and the repository counts as a file."},
}

// fixtureScanResult is what main.go hands the TUI: the fixture's JSON
// document, unmarshalled. The document is canonicalised first, since its
// arrays come in map order today.
func fixtureScanResult(t *testing.T) *ScanResult {
	t.Helper()
	f := outputtest.Build()
	out, err := jsonformatter.NewJSONFormatter().FormatResults("/scan", "LocalCollector", f.Messages, f.TotalFiles(), jsonformatter.PDFNames(f.PDFs), f.Diagnostics)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := outputtest.CanonicalJSON([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	var sr ScanResult
	if err := json.Unmarshal(canon, &sr); err != nil {
		t.Fatal(err)
	}
	return &sr
}

// TestTUIGolden pins the texts the screen shows for the fixture: the info
// header, the section bar, both lists, the details of every subject and check,
// and every other panel. Texts keep their tview tags.
func TestTUIGolden(t *testing.T) {
	a := NewApp(fixtureScanResult(t))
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
	sg := NewSummaryGenerator(fixtureScanResult(t), "/scan", "Intro.", 5, 3)
	outputtest.Golden(t, "testdata/summary.golden", sg.Generate(), summaryNotes)
}
