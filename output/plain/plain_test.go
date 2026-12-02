package plain

import (
	"path"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/outputtest"
)

// local is a collected top-level file at rel.
func local(rel string) model.File {
	name := path.Base(rel)
	return model.File{Path: "/path/" + rel, Name: name, RelPath: rel, DisplayName: name}
}

// render builds the report from msgs, diags and the collected files and
// formats it.
func render(location string, msgs []model.Message, diags []model.Diagnostic, files []model.File) string {
	return New().FormatResults(location, report.Build(msgs, diags, files, nil, nil, time.Time{}))
}

// TestFormatter_FormatResults_SkippedNamesItsCheck pins that each skip line names its check, a member
// is labelled with its archive's path, and a repository skip is labelled apart from a file named "repository".
func TestFormatter_FormatResults_SkippedNamesItsCheck(t *testing.T) {
	file := local("docs/data.pdf")
	zip := local("a.zip")
	repoFile := local("repository")
	messages := []model.Message{
		{Content: "too big", Source: file, TestName: "IsFreeOfKeywords", Kind: model.Skip},
		{Content: "too big", Source: file, TestName: "IsFreeOfSecrets", Kind: model.Skip},
		{Content: "no files", Source: model.Repository{}, TestName: "HasReadme", Kind: model.Skip},
		{Content: "binary", Source: repoFile, TestName: "IsFreeOfKeywords", Kind: model.Skip},
		{Content: "unnamed", Source: file, Kind: model.Skip},
		{Content: "too big", Source: model.NewMember(zip, "x.csv", 1), TestName: "IsFreeOfKeywords", Kind: model.Skip},
	}

	result := render("test/path", messages, nil, []model.File{file, zip, repoFile})

	want := "\n⏭️  Skipped:\n" +
		"  • a.zip > x.csv [IsFreeOfKeywords]: too big\n" +
		"  • docs/data.pdf: unnamed\n" +
		"  • docs/data.pdf [IsFreeOfKeywords]: too big\n" +
		"  • docs/data.pdf [IsFreeOfSecrets]: too big\n" +
		"  • repository [IsFreeOfKeywords]: binary\n" +
		"  • (repository) [HasReadme]: no files\n"
	if !strings.Contains(result, want) {
		t.Errorf("Expected skipped section %q, got: %s", want, result)
	}
}

// TestFormatter_FormatResults_LongMessagesInFull: a long message is
// printed whole, in a check with several findings on one subject as in a
// single one.
func TestFormatter_FormatResults_LongMessagesInFull(t *testing.T) {
	file := local("long.txt")
	long := strings.Repeat("a", 76) + "é" + strings.Repeat("b", 100)
	messages := []model.Message{
		{Content: long, Source: file, TestName: "Multi"},
		{Content: long + "c", Source: file, TestName: "Multi"},
		{Content: long, Source: file, TestName: "Single"},
	}

	result := render("test/path", messages, nil, []model.File{file})

	for _, want := range []string{
		"  • Multi (2 occurrences):\n    - [Should fix] " + long + "\n    - [Should fix] " + long + "c\n",
		"  • [Should fix] " + long + "\n",
	} {
		if !strings.Contains(result, want) {
			t.Errorf("Expected %q, got: %s", want, result)
		}
	}
}

func TestFormatter_FormatResults_NeutralisesControlCharacters(t *testing.T) {
	run := func(name, location string) string {
		file := model.File{Name: name, Path: "/p/" + name, RelPath: name, DisplayName: name}
		zip := local("a.zip")
		member := model.NewMember(zip, name, 1)
		messages := []model.Message{
			{Content: "metadata " + name, Source: &checks.MetaEntity{Kind: "package", Name: name}, TestName: "Meta"},
			{Content: "readme misses " + name, Source: model.Repository{}, TestName: "ReadMeContainsTOC"},
			{Content: "single " + name, Source: file, TestName: "HasNoWhiteSpace", Rules: []string{"rule " + name}},
			{Content: "multi " + name, Source: file, TestName: "check " + name},
			{Content: "multi again " + name, Source: file, TestName: "check " + name},
			{Content: "too big: " + name, Source: file, TestName: "IsFreeOfKeywords", Kind: model.Skip},
			{Content: "member " + name, Source: member, TestName: "IsFreeOfKeywords"},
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

// TestFormatter_FormatResults_SkippedOnly pins that skipped messages are never counted as issues:
// a clean but oversized file gives "No issues found!" and a separate "Skipped files" section.
func TestFormatter_FormatResults_SkippedOnly(t *testing.T) {
	huge := local("huge.bin")
	reason := "Skipped content scan of file: file size (2000 bytes) exceeds maximum (1000 bytes)."
	messages := []model.Message{
		{Content: reason, Source: huge, TestName: "IsFreeOfKeywords", Kind: model.Skip},
	}

	result := render("test/path", messages, nil, []model.File{huge})

	// Skip-only input must not be reported as issues.
	if !strings.Contains(result, "✅ No issues found!") {
		t.Errorf("Expected 'No issues found!' for skip-only input, got: %s", result)
	}
	if strings.Contains(result, "❌ Found") {
		t.Errorf("Skip-only input must not produce a 'Found N issues' header, got: %s", result)
	}
	if strings.Contains(result, "Total issues:") {
		t.Errorf("Skip-only input must not produce an issue total, got: %s", result)
	}
	if strings.Contains(result, "Issue types:") {
		t.Errorf("Skip-only input must not produce an issue-type breakdown, got: %s", result)
	}

	// The skip must still be surfaced in its own section with its reason,
	// and counted.
	if !strings.Contains(result, "✅ No issues found!\nSkipped files: 1\n") {
		t.Errorf("Expected the skipped-file count on a clean run, got: %s", result)
	}
	if !strings.Contains(result, "⏭️  Skipped:\n") {
		t.Errorf("Expected a 'Skipped files' section, got: %s", result)
	}
	if !strings.Contains(result, "huge.bin") || !strings.Contains(result, reason) {
		t.Errorf("Expected skipped file name and reason, got: %s", result)
	}
}

// The plain output for the shared fixture. Rewrite the golden with
// `go test ./output/plain -run TestPlainGolden -update`.

// plainNotes name today's known flaws where the golden shows them.
var plainNotes = []outputtest.Note{
	{Contains: "📄 results.csv (1 issue)",
		Text: "two CKAN resources named results.csv have the same label; only the order tells them apart."},
}

// TestPlainGolden pins the plain output for the fixture. The report's order
// is fixed, so the output is compared as it is.
func TestPlainGolden(t *testing.T) {
	f := outputtest.Build()
	r := report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, time.Time{})
	out := New().FormatResults("/scan", r)
	outputtest.Golden(t, "testdata/report.golden", out, plainNotes)
}
