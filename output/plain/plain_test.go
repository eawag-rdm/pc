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

func render(location string, msgs []model.Message, files []model.File) string {
	return Render(location, report.Build(msgs, files, nil, nil, time.Time{}))
}

func TestRenderGroupsOneCheck(t *testing.T) {
	file := local("f.txt")
	messages := []model.Message{
		{Content: "one", Source: file, Check: "Multi"},
		{Content: "two", Source: file, Check: "Multi"},
		{Content: "single", Source: file, Check: "Single"},
	}
	want := "📄 f.txt (3 findings):\n  • Multi (2 occurrences):\n    - [Should fix] one\n    - [Should fix] two\n  • [Should fix] single\n"
	if got := render("loc", messages, []model.File{file}); !strings.Contains(got, want) {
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
			{Content: "too big: " + name, Source: file, Check: "IsFreeOfKeywords", Kind: model.Warning},
			{Content: "member " + name, Source: member, Check: "IsFreeOfKeywords"},
		}
		return render(location, messages, []model.File{file, zip})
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

func TestRenderNoFindings(t *testing.T) {
	huge, locked := local("huge.bin"), local("locked.txt")
	messages := []model.Message{
		{Content: "too big", Source: huge, Check: "IsFreeOfKeywords", Kind: model.Warning},
		{Content: "unreadable", Source: locked, Check: "IsFreeOfKeywords", Kind: model.Error},
	}
	head := "=== PC Scan Results ===\nLocation: loc\nFiles scanned: 2\n\n"
	want := head + "No findings in what was checked. Not everything was checked: see the warnings and errors below.\n" +
		"Files with warnings: 1\nFiles with errors: 1\n" +
		"\n⚠️  Warnings:\n  • huge.bin [IsFreeOfKeywords]: too big\n" +
		"\n❌ Errors:\n  • locked.txt [IsFreeOfKeywords]: unreadable\n"
	if got := render("loc", messages, []model.File{huge, locked}); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got, want := render("loc", nil, []model.File{huge, locked}), head+"✅ No findings.\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	packageOnly := []model.Message{{Content: "stopped", Source: model.Repository{}, Kind: model.Warning}}
	if got := render("loc", packageOnly, []model.File{huge}); !strings.Contains(got, "No findings in what was checked.") {
		t.Errorf("a package note alone:\n%s", got)
	}
}

// Rewrite the golden with `go test ./output/plain -run TestPlainGolden -update`.

// plainNotes name today's known flaws where the golden shows them.
var plainNotes = []testkit.Note{
	{Contains: "📄 results.csv (1 finding)",
		Text: "two CKAN resources named results.csv have the same label; only the order tells them apart."},
}

func TestPlainGolden(t *testing.T) {
	f := testkit.Build()
	r := report.Build(f.Messages, f.Files, f.PDFs, f.Rules, time.Time{})
	out := Render("/scan", r)
	testkit.Golden(t, "testdata/report.golden", out, plainNotes)
}
