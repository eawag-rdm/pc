package plain

import (
	"fmt"
	"path"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/output/report"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// local is a collected top-level file at rel.
func local(rel string) structs.File {
	name := path.Base(rel)
	return structs.File{Path: "/path/" + rel, Name: name, RelPath: rel, DisplayName: name}
}

// others returns n collected files no message refers to.
func others(n int) []structs.File {
	fs := make([]structs.File, n)
	for i := range fs {
		fs[i] = local(fmt.Sprintf("other%d.txt", i))
	}
	return fs
}

// render builds the report from msgs, diags and the collected files and
// formats it.
func render(location string, msgs []structs.Message, diags []structs.Diagnostic, files []structs.File) string {
	return NewPlainFormatter().FormatResults(location, report.Build(msgs, diags, files, nil, nil, time.Time{}))
}

func TestPlainFormatter_FormatResults_NoIssues(t *testing.T) {
	result := render("test/path", nil, nil, others(5))

	if !strings.Contains(result, "✅ No issues found!") {
		t.Errorf("Expected no issues message, got: %s", result)
	}

	if !strings.Contains(result, "Files scanned: 5") {
		t.Errorf("Expected files scanned count, got: %s", result)
	}
	if strings.Contains(result, "Skipped files:") {
		t.Errorf("A clean run without skips shows no skipped-file count, got: %s", result)
	}
}

func TestPlainFormatter_FormatResults_WithIssues(t *testing.T) {
	file1 := local("test1.txt")
	file2 := local("sub/test2.txt")

	messages := []structs.Message{
		{Content: "Different issue", Source: file2, TestName: "TestCheck2"},
		{Content: "Test issue 1", Source: file1, TestName: "TestCheck1"},
		{Content: "Test issue 2", Source: file1, TestName: "TestCheck1"},
	}

	result := render("test/path", messages, nil, append(others(8), file1, file2))

	for _, want := range []string{
		"=== PC Scan Results ===\n",
		"Location: test/path\n",
		"Files scanned: 10\n",
		"❌ Found 3 issues:\n",
		"📄 test1.txt (2 issues):\n  • TestCheck1 (2 occurrences):\n    - Test issue 1\n    - Test issue 2\n",
		"📄 sub/test2.txt (1 issues):\n  • Different issue\n",
		"=== Summary ===\nTotal issues: 3\nFiles with issues: 2/10\nFile issues: 3\nRepository issues: 0\nMetadata issues: 0\n",
		"  • TestCheck1: 2\n  • TestCheck2: 1\n",
	} {
		if !strings.Contains(result, want) {
			t.Errorf("Expected %q, got: %s", want, result)
		}
	}

	// Files come in the report's order (by path), not the messages' order.
	if strings.Index(result, "📄 sub/test2.txt") > strings.Index(result, "📄 test1.txt") {
		t.Errorf("Expected sub/test2.txt before test1.txt, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_SameNameFilesStaySeparate verifies that two
// files of one base name, and two members of one name in two archives of one
// name, are separate blocks labelled by their paths, each archive's members
// right after it.
func TestPlainFormatter_FormatResults_SameNameFilesStaySeparate(t *testing.T) {
	zipA, zipB := local("a/data.zip"), local("b/data.zip")
	notesA, notesB := local("a/notes.txt"), local("b/notes.txt")
	readmeA, readmeB := structs.NewMember(zipA, "readme.txt", 1), structs.NewMember(zipB, "readme.txt", 1)

	messages := []structs.Message{
		{Content: "b notes", Source: notesB, TestName: "IsFreeOfKeywords"},
		{Content: "a notes", Source: notesA, TestName: "IsFreeOfKeywords"},
		{Content: "b readme", Source: readmeB, TestName: "IsFreeOfKeywords"},
		{Content: "a readme", Source: readmeA, TestName: "IsFreeOfKeywords"},
		{Content: "a zip", Source: zipA, TestName: "IsValidName"},
	}

	result := render("test/path", messages, nil, []structs.File{zipA, notesA, zipB, notesB})

	at := -1
	for _, want := range []string{
		"📄 a/data.zip (1 issues):\n  • a zip\n",
		"📄 a/data.zip > readme.txt (1 issues):\n  • a readme\n",
		"📄 a/notes.txt (1 issues):\n  • a notes\n",
		"📄 b/data.zip > readme.txt (1 issues):\n  • b readme\n",
		"📄 b/notes.txt (1 issues):\n  • b notes\n",
	} {
		i := strings.Index(result, want)
		if i < 0 {
			t.Fatalf("Expected %q, got: %s", want, result)
		}
		if i < at {
			t.Errorf("Expected %q after the block before it, got: %s", want, result)
		}
		at = i
	}
	// A member's finding counts for its archive: a/data.zip, a/notes.txt,
	// b/data.zip, b/notes.txt.
	if !strings.Contains(result, "Files with issues: 4/4\n") {
		t.Errorf("Expected 4 of 4 files with issues, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_RuleBreakdown verifies the "Rules:" section:
// findings are counted per configured rule rather than per check, findings
// without a rule are not counted at all, and the lines are sorted.
func TestPlainFormatter_FormatResults_RuleBreakdown(t *testing.T) {
	file1 := local("test1.txt")
	file2 := local("test2.txt")
	files := []structs.File{file1, file2}

	// Same check, different rules, fed in reverse-alphabetical order.
	messages := []structs.Message{
		{Content: "zeta issue 1", Source: file1, TestName: "IsFreeOfKeywords", Rules: []string{"zeta-rule"}},
		{Content: "zeta issue 2", Source: file1, TestName: "IsFreeOfKeywords", Rules: []string{"zeta-rule"}},
		{Content: "alpha issue", Source: file2, TestName: "IsFreeOfKeywords", Rules: []string{"alpha-rule"}},
		{Content: "no rule issue", Source: file2, TestName: "IsFreeOfKeywords"},
	}

	result := render("test/path", messages, nil, files)

	if !strings.Contains(result, "\nRules:\n") {
		t.Errorf("Expected a 'Rules:' section, got: %s", result)
	}

	// Two rules of the same check are counted separately.
	if !strings.Contains(result, "• zeta-rule: 2") {
		t.Errorf("Expected zeta-rule count of 2, got: %s", result)
	}
	if !strings.Contains(result, "• alpha-rule: 1") {
		t.Errorf("Expected alpha-rule count of 1, got: %s", result)
	}

	// The rule-less message is excluded: the check total is 4, the rule
	// lines account for only 3, and no empty rule line is rendered.
	if !strings.Contains(result, "IsFreeOfKeywords: 4") {
		t.Errorf("Expected all 4 issues counted for the check, got: %s", result)
	}
	if strings.Contains(result, "• : 1") {
		t.Errorf("A rule-less message must not produce a rule line, got: %s", result)
	}
	if got := strings.Count(result, "-rule: "); got != 2 {
		t.Errorf("Expected exactly 2 rule lines, got %d: %s", got, result)
	}

	// Rule lines are sorted, not input-ordered.
	if strings.Index(result, "alpha-rule: 1") > strings.Index(result, "zeta-rule: 2") {
		t.Errorf("Expected alpha-rule before zeta-rule, got: %s", result)
	}

	// No rule-carrying message means no heading.
	withoutRules := render("test/path", []structs.Message{
		{Content: "no rule issue", Source: file1, TestName: "IsFreeOfKeywords"},
	}, nil, files)
	if strings.Contains(withoutRules, "Rules:") {
		t.Errorf("Expected no 'Rules:' section without rule-carrying messages, got: %s", withoutRules)
	}
}

// TestPlainFormatter_FormatResults_RepositoryAndMetadata verifies that the
// repository and metadata findings get their own sections and their own count
// lines, and are not counted as files.
func TestPlainFormatter_FormatResults_RepositoryAndMetadata(t *testing.T) {
	repoFile := local("repository")
	messages := []structs.Message{
		{Content: "Repository issue", Source: structs.Repository{}, TestName: "RepoCheck"},
		{Content: "Metadata issue", Source: &metadata.Entity{Kind: "package", Name: "p"}, TestName: "Required"},
		{Content: "File issue", Source: repoFile, TestName: "IsValidName"},
	}

	result := render("test/path", messages, nil, append(others(4), repoFile))

	for _, want := range []string{
		"❌ Found 3 issues:\n",
		"📄 repository (1 issues):\n  • File issue\n",
		"📁 Repository Issues:\n  • Repository issue\n",
		"🏷  Metadata Issues:\n  • Metadata issue\n",
		"Files with issues: 1/5\nFile issues: 1\nRepository issues: 1\nMetadata issues: 1\n",
	} {
		if !strings.Contains(result, want) {
			t.Errorf("Expected %q, got: %s", want, result)
		}
	}
	// Files first, then the repository, then metadata.
	if !(strings.Index(result, "📄 repository") < strings.Index(result, "📁 Repository") &&
		strings.Index(result, "📁 Repository") < strings.Index(result, "🏷  Metadata")) {
		t.Errorf("Expected files, repository, metadata in that order, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_SkippedOnly verifies that skip-flagged
// Messages are never counted as issues (spec §6): a clean-but-oversized file
// must render "No issues found!" plus a separate "Skipped files" section, not an
// inflated issue count.
func TestPlainFormatter_FormatResults_SkippedOnly(t *testing.T) {
	huge := local("huge.bin")
	reason := "Skipped content scan of file: file size (2000 bytes) exceeds maximum (1000 bytes)."
	messages := []structs.Message{
		{Content: reason, Source: huge, TestName: "IsFreeOfKeywords", Skipped: true},
	}

	result := render("test/path", messages, nil, []structs.File{huge})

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

// TestPlainFormatter_FormatResults_SkipDoesNotInflateIssues verifies that skip
// Messages mixed with real issues do not inflate the issue count.
func TestPlainFormatter_FormatResults_SkipDoesNotInflateIssues(t *testing.T) {
	huge := local("huge.bin")
	ok := local("ok.txt")
	messages := []structs.Message{
		{Content: "skip reason", Source: huge, TestName: "IsFreeOfKeywords", Skipped: true},
		{Content: "Found keyword 'secret'", Source: ok, TestName: "IsFreeOfKeywords"},
	}

	result := render("test/path", messages, nil, []structs.File{huge, ok})

	if !strings.Contains(result, "❌ Found 1 issues:") {
		t.Errorf("Expected exactly 1 counted issue, got: %s", result)
	}
	if !strings.Contains(result, "Total issues: 1") || !strings.Contains(result, "Files with issues: 1/2") {
		t.Errorf("Expected 1 issue in 1 of 2 files, got: %s", result)
	}
	if strings.Contains(result, "📄 huge.bin") {
		t.Errorf("Skipped file must not be grouped as an issue file, got: %s", result)
	}
	if !strings.Contains(result, "Skipped files: 1\n") || !strings.Contains(result, "⏭️  Skipped:\n  • huge.bin") {
		t.Errorf("Expected skipped file counted in the summary and listed, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_SkippedNamesItsCheck verifies that each skip
// line names the check that skipped, so two checks skipping one file stay
// distinguishable, that a member is labelled with its archive's path, and
// that a repository skip is labelled apart from a file named "repository".
func TestPlainFormatter_FormatResults_SkippedNamesItsCheck(t *testing.T) {
	file := local("docs/data.pdf")
	zip := local("a.zip")
	repoFile := local("repository")
	messages := []structs.Message{
		{Content: "too big", Source: file, TestName: "IsFreeOfKeywords", Skipped: true},
		{Content: "too big", Source: file, TestName: "IsFreeOfSecrets", Skipped: true},
		{Content: "no files", Source: structs.Repository{}, TestName: "HasReadme", Skipped: true},
		{Content: "binary", Source: repoFile, TestName: "IsFreeOfKeywords", Skipped: true},
		{Content: "unnamed", Source: file, Skipped: true},
		{Content: "too big", Source: structs.NewMember(zip, "x.csv", 1), TestName: "IsFreeOfKeywords", Skipped: true},
	}

	result := render("test/path", messages, nil, []structs.File{file, zip, repoFile})

	want := "\n⏭️  Skipped:\n" +
		"  • a.zip > x.csv [IsFreeOfKeywords]: too big\n" +
		"  • docs/data.pdf [IsFreeOfKeywords]: too big\n" +
		"  • docs/data.pdf [IsFreeOfSecrets]: too big\n" +
		"  • docs/data.pdf [Unknown]: unnamed\n" +
		"  • repository [IsFreeOfKeywords]: binary\n" +
		"  • (repository) [HasReadme]: no files\n"
	if !strings.Contains(result, want) {
		t.Errorf("Expected skipped section %q, got: %s", want, result)
	}
}

// TestPlainFormatter_FormatResults_RepositorySkipsOnly: an empty folder skips
// only at the repository level; the list shows the skip, and no file counts
// as skipped.
func TestPlainFormatter_FormatResults_RepositorySkipsOnly(t *testing.T) {
	messages := []structs.Message{
		{Content: "No ReadMe file found in the package.", Source: structs.Repository{}, TestName: "HasReadme"},
		{Content: "no files", Source: structs.Repository{}, TestName: "IsFreeOfSecrets", Skipped: true},
	}

	result := render("test/path", messages, nil, nil)

	if !strings.Contains(result, "Skipped files: 0\n") {
		t.Errorf("Expected no skipped files in the summary, got: %s", result)
	}
	if want := "\n⏭️  Skipped:\n  • (repository) [IsFreeOfSecrets]: no files\n"; !strings.Contains(result, want) {
		t.Errorf("Expected skipped section %q, got: %s", want, result)
	}
}

// TestPlainFormatter_FormatResults_Diagnostics verifies the trailing
// diagnostics section: errors and warnings are rendered with their level and
// their file when they have one, info is not, and no diagnostics means no
// section.
func TestPlainFormatter_FormatResults_Diagnostics(t *testing.T) {
	file := local("ok.txt")
	broken := local("sub/broken.zip")
	member := structs.NewMember(broken, "inner.txt", 1)
	files := []structs.File{file, broken}
	messages := []structs.Message{
		{Content: "Found keyword 'secret'", Source: file, TestName: "IsFreeOfKeywords"},
	}
	diagnostics := []structs.Diagnostic{
		{Level: structs.DiagWarning, Message: "rule matched no file"},
		{Level: structs.DiagError, Message: "archive unreadable", Subject: "broken.zip", File: &broken},
		{Level: structs.DiagWarning, Message: "member unreadable", Subject: "inner.txt", File: &member},
		{Level: structs.DiagWarning, Message: "name only", Subject: "thing"},
		{Level: structs.DiagInfo, Message: "info diagnostic text"},
	}

	result := render("test/path", messages, diagnostics, files)

	want := "\n=== Diagnostics ===\n" +
		"  ERROR   sub/broken.zip: archive unreadable\n" +
		"  WARNING rule matched no file\n" +
		"  WARNING sub/broken.zip > inner.txt: member unreadable\n" +
		"  WARNING thing: name only\n"
	if !strings.HasSuffix(result, want) {
		t.Errorf("Expected diagnostics section %q, got: %s", want, result)
	}
	if strings.Contains(result, "info diagnostic text") {
		t.Errorf("Info diagnostics must not be rendered, got: %s", result)
	}

	withoutDiagnostics := render("test/path", messages, nil, files)
	if strings.Contains(withoutDiagnostics, "=== Diagnostics ===") {
		t.Errorf("Expected no diagnostics section without diagnostics, got: %s", withoutDiagnostics)
	}

	infoOnly := render("test/path", messages, []structs.Diagnostic{
		{Level: structs.DiagInfo, Message: "info diagnostic text"},
	}, files)
	if strings.Contains(infoOnly, "=== Diagnostics ===") {
		t.Errorf("Expected no diagnostics section for info-only diagnostics, got: %s", infoOnly)
	}
}

// TestPlainFormatter_FormatResults_DiagnosticsOnCleanRun verifies that a run
// without any issue Messages still reports its diagnostics: "No issues found"
// must not be the whole story when a diagnostic says otherwise.
func TestPlainFormatter_FormatResults_DiagnosticsOnCleanRun(t *testing.T) {
	diagnostics := []structs.Diagnostic{
		{Level: structs.DiagWarning, Message: "rule matched no file", Subject: "IsFreeOfKeywords"},
	}

	result := render("test/path", nil, diagnostics, others(3))

	if !strings.Contains(result, "No issues found") {
		t.Errorf("Expected 'No issues found' for message-free input, got: %s", result)
	}
	if !strings.Contains(result, "=== Diagnostics ===") {
		t.Errorf("Expected diagnostics section on a clean run, got: %s", result)
	}
	if !strings.Contains(result, "WARNING IsFreeOfKeywords: rule matched no file") {
		t.Errorf("Expected warning diagnostic on a clean run, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_Truncation verifies the 80-character cut:
// only a check with several findings on one subject has its lines cut, to 77
// bytes at a rune boundary plus "...".
func TestPlainFormatter_FormatResults_Truncation(t *testing.T) {
	file := local("long.txt")
	// 76 ASCII bytes, then a 2-byte rune across byte 77: the cut backs off to 76.
	long := strings.Repeat("a", 76) + "é" + strings.Repeat("b", 10)
	exact := strings.Repeat("c", 80)
	messages := []structs.Message{
		{Content: long, Source: file, TestName: "Multi"},
		{Content: exact, Source: file, TestName: "Multi"},
		{Content: long, Source: file, TestName: "Single"},
	}

	result := render("test/path", messages, nil, []structs.File{file})

	for _, want := range []string{
		"  • Multi (2 occurrences):\n    - " + strings.Repeat("a", 76) + "...\n    - " + exact + "\n",
		"  • " + long + "\n",
	} {
		if !strings.Contains(result, want) {
			t.Errorf("Expected %q, got: %s", want, result)
		}
	}
	if !utf8.ValidString(result) {
		t.Errorf("truncated output is not valid UTF-8:\n%q", result)
	}
}

func TestPlainFormatter_FormatResults_NeutralisesControlCharacters(t *testing.T) {
	run := func(name, location string) string {
		file := structs.File{Name: name, Path: "/p/" + name, RelPath: name, DisplayName: name}
		zip := local("a.zip")
		member := structs.NewMember(zip, name, 1)
		messages := []structs.Message{
			{Content: "metadata " + name, Source: &metadata.Entity{Kind: "package", Name: name}, TestName: "Meta"},
			{Content: "readme misses " + name, Source: structs.Repository{}, TestName: "ReadMeContainsTOC"},
			{Content: "single " + name, Source: file, TestName: "HasNoWhiteSpace", Rules: []string{"rule " + name}},
			{Content: "multi " + name, Source: file, TestName: "check " + name},
			{Content: "multi again " + name, Source: file, TestName: "check " + name},
			{Content: strings.Repeat("a", 76) + "é" + strings.Repeat("b", 10), Source: file, TestName: "check " + name},
			{Content: "too big: " + name, Source: file, TestName: "IsFreeOfKeywords", Skipped: true},
			{Content: "member " + name, Source: member, TestName: "IsFreeOfKeywords"},
		}
		diagnostics := []structs.Diagnostic{
			{Level: structs.DiagWarning, Subject: name, Message: "unreadable " + name},
			{Level: structs.DiagWarning, Subject: name, Message: "unreadable " + name, File: &file},
			{Level: structs.DiagError, Message: "failed " + name},
		}
		return render(location, messages, diagnostics, []structs.File{file, zip})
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
		t.Errorf("truncated output is not valid UTF-8:\n%q", harmless)
	}
	if got, want := strings.Count(evil, "\n"), strings.Count(harmless, "\n"); got != want {
		t.Errorf("evil names rendered %d lines, harmless names %d:\n%s", got, want, evil)
	}
}
