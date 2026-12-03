package plain

import (
	"path"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/testkit"
)

func local(rel string) model.File {
	name := path.Base(rel)
	return model.File{Path: "/path/" + rel, Name: name, RelPath: rel, DisplayName: name}
}

func render(location string, msgs []model.Message, diags []model.Diagnostic, files []model.File) string {
	return Render(location, report.Build(msgs, diags, files, nil, nil, time.Time{}))
}

func TestRenderGroupsOneCheck(t *testing.T) {
	file := local("f.txt")
	messages := []model.Message{
		{Content: "one", Source: file, Check: "Multi"},
		{Content: "two", Source: file, Check: "Multi"},
		{Content: "single", Source: file, Check: "Single"},
	}
	want := "📄 f.txt (3 issues):\n  • Multi (2 occurrences):\n    - [Should fix] one\n    - [Should fix] two\n  • [Should fix] single\n"
	if got := render("loc", messages, nil, []model.File{file}); !strings.Contains(got, want) {
		t.Errorf("want %q in:\n%s", want, got)
	}
}

func TestRenderNeutralisesControlCharacters(t *testing.T) {
	run := func(name, location string) string {
		file := model.File{Name: name, Path: "/p/" + name, RelPath: name, DisplayName: name}
		zip := local("a.zip")
		member := model.NewMember(zip, name, 1)
		messages := []model.Message{
			{Content: "metadata " + name, Source: &model.Entity{Kind: "package", Name: name}, Check: "Meta"},
			{Content: "readme misses " + name, Source: model.Repository{}, Check: "ReadMeContainsTOC"},
			{Content: "single " + name, Source: file, Check: "HasNoWhiteSpace", Rules: []string{"rule " + name}},
			{Content: "multi " + name, Source: file, Check: "check " + name},
			{Content: "multi again " + name, Source: file, Check: "check " + name},
			{Content: "too big: " + name, Source: file, Check: "IsFreeOfKeywords", Kind: model.Skip},
			{Content: "member " + name, Source: member, Check: "IsFreeOfKeywords"},
		}
		diagnostics := []model.Diagnostic{
			{Level: model.DiagWarning, Subject: name, Message: "unreadable " + name},
			{Level: model.DiagWarning, Subject: name, Message: "unreadable " + name, File: &file},
			{Level: model.DiagError, Message: "failed " + name},
		}
		return render(location, messages, diagnostics, []model.File{file, zip})
	}

	evil := run("evil\x1b]0;PWNED\x07\x1b[2J\u009b31m\xff\nLocation: forged", "loc\x1b[2J\nLocation: forged")
	harmless := run("harmless-name.txt", "loc")

	if strings.Contains(evil, "\x1b") {
		t.Errorf("output contains a raw ESC byte:\n%s", evil)
	}
	if strings.Contains(evil, "\u009b") {
		t.Errorf("output contains a raw C1 control:\n%s", evil)
	}
	if !utf8.ValidString(evil) {
		t.Errorf("output is not valid UTF-8:\n%q", evil)
	}
	if !utf8.ValidString(harmless) {
		t.Errorf("output is not valid UTF-8:\n%q", harmless)
	}
	if got, want := strings.Count(evil, "\n"), strings.Count(harmless, "\n"); got != want {
		t.Errorf("evil names rendered %d lines, harmless names %d:\n%s", got, want, evil)
	}
}

func TestRenderCleanRun(t *testing.T) {
	huge, part := local("huge.bin"), local("part.pdf")
	messages := []model.Message{
		{Content: "too big", Source: huge, Check: "IsFreeOfKeywords", Kind: model.Skip},
		{Content: "cut short", Source: part, Check: "IsFreeOfKeywords", Kind: model.Warning},
	}
	want := "=== PC Scan Results ===\nLocation: loc\nFiles scanned: 2\n\n✅ No issues found!\nSkipped files: 1\nFiles scanned in part: 1\n" +
		"\n⏭️  Skipped:\n  • huge.bin [IsFreeOfKeywords]: too big\n" +
		"\n◐  Scanned in part:\n  • part.pdf [IsFreeOfKeywords]: cut short\n"
	if got := render("loc", messages, nil, []model.File{huge, part}); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Rewrite the golden with `go test ./output/plain -run TestPlainGolden -update`.

// plainNotes name today's known flaws where the golden shows them.
var plainNotes = []testkit.Note{
	{Contains: "📄 results.csv (1 issue)",
		Text: "two CKAN resources named results.csv have the same label; only the order tells them apart."},
}

func TestPlainGolden(t *testing.T) {
	f := testkit.Build()
	r := report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, time.Time{})
	out := Render("/scan", r)
	testkit.Golden(t, "testdata/report.golden", out, plainNotes)
}
