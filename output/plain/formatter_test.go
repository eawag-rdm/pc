package plain

import (
	"fmt"
	"path"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
)

// local is a collected top-level file at rel.
func local(rel string) model.File {
	name := path.Base(rel)
	return model.File{Path: "/path/" + rel, Name: name, RelPath: rel, DisplayName: name}
}

// others returns n collected files no message refers to.
func others(n int) []model.File {
	fs := make([]model.File, n)
	for i := range fs {
		fs[i] = local(fmt.Sprintf("other%d.txt", i))
	}
	return fs
}

// render builds the report from msgs, diags and the collected files and
// formats it.
func render(location string, msgs []model.Message, diags []model.Diagnostic, files []model.File) string {
	return New().FormatResults(location, report.Build(msgs, diags, files, nil, nil, time.Time{}))
}

func TestFormatter_FormatResults_NoIssues(t *testing.T) {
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

func TestFormatter_FormatResults_WithIssues(t *testing.T) {
	file1 := local("test1.txt")
	file2 := local("sub/test2.txt")

	messages := []model.Message{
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
		"📄 test1.txt (2 issues):\n  • TestCheck1 (2 occurrences):\n    - [Should fix] Test issue 1\n    - [Should fix] Test issue 2\n",
		"📄 sub/test2.txt (1 issue):\n  • [Should fix] Different issue\n",
		"=== Summary ===\nTotal issues: 3\nBy priority: Must fix 0, Should fix 3, Recommended to fix 0\nFiles with issues: 2/10\nFile issues: 3\nRepository issues: 0\nMetadata issues: 0\n",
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

// TestFormatter_FormatResults_SameNameFilesStaySeparate verifies that two
// files of one base name, and two members of one name in two archives of one
// name, are separate blocks labelled by their paths, each archive's members
// right after it.
func TestFormatter_FormatResults_SameNameFilesStaySeparate(t *testing.T) {
	zipA, zipB := local("a/data.zip"), local("b/data.zip")
	notesA, notesB := local("a/notes.txt"), local("b/notes.txt")
	readmeA, readmeB := model.NewMember(zipA, "readme.txt", 1), model.NewMember(zipB, "readme.txt", 1)

	messages := []model.Message{
		{Content: "b notes", Source: notesB, TestName: "IsFreeOfKeywords"},
		{Content: "a notes", Source: notesA, TestName: "IsFreeOfKeywords"},
		{Content: "b readme", Source: readmeB, TestName: "IsFreeOfKeywords"},
		{Content: "a readme", Source: readmeA, TestName: "IsFreeOfKeywords"},
		{Content: "a zip", Source: zipA, TestName: "IsValidName"},
	}

	result := render("test/path", messages, nil, []model.File{zipA, notesA, zipB, notesB})

	at := -1
	for _, want := range []string{
		"📄 a/data.zip (1 issue):\n  • [Should fix] a zip\n",
		"📄 a/data.zip > readme.txt (1 issue):\n  • [Should fix] a readme\n",
		"📄 a/notes.txt (1 issue):\n  • [Should fix] a notes\n",
		"📄 b/data.zip > readme.txt (1 issue):\n  • [Should fix] b readme\n",
		"📄 b/notes.txt (1 issue):\n  • [Should fix] b notes\n",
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

// TestFormatter_FormatResults_RuleBreakdown verifies the "Rules:" section:
// findings are counted per configured rule rather than per check, findings
// without a rule are not counted at all, and the lines are sorted.
func TestFormatter_FormatResults_RuleBreakdown(t *testing.T) {
	file1 := local("test1.txt")
	file2 := local("test2.txt")
	files := []model.File{file1, file2}

	// Same check, different rules, fed in reverse-alphabetical order.
	messages := []model.Message{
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
	if !strings.Contains(result, "• zeta-rule (Should fix): 2") {
		t.Errorf("Expected zeta-rule count of 2, got: %s", result)
	}
	if !strings.Contains(result, "• alpha-rule (Should fix): 1") {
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
	if got := strings.Count(result, "-rule (Should fix): "); got != 2 {
		t.Errorf("Expected exactly 2 rule lines, got %d: %s", got, result)
	}

	// Rule lines are sorted, not input-ordered.
	if strings.Index(result, "alpha-rule: 1") > strings.Index(result, "zeta-rule: 2") {
		t.Errorf("Expected alpha-rule before zeta-rule, got: %s", result)
	}

	// No rule-carrying message means no heading.
	withoutRules := render("test/path", []model.Message{
		{Content: "no rule issue", Source: file1, TestName: "IsFreeOfKeywords"},
	}, nil, files)
	if strings.Contains(withoutRules, "Rules:") {
		t.Errorf("Expected no 'Rules:' section without rule-carrying messages, got: %s", withoutRules)
	}
}

// TestFormatter_FormatResults_RepositoryAndMetadata verifies that the
// repository and metadata findings get their own sections and their own count
// lines, and are not counted as files.
func TestFormatter_FormatResults_RepositoryAndMetadata(t *testing.T) {
	repoFile := local("repository")
	messages := []model.Message{
		{Content: "Repository issue", Source: model.Repository{}, TestName: "RepoCheck"},
		{Content: "Metadata issue", Source: &checks.MetaEntity{Kind: "package", Name: "p"}, TestName: "Required"},
		{Content: "File issue", Source: repoFile, TestName: "IsValidName"},
	}

	result := render("test/path", messages, nil, append(others(4), repoFile))

	for _, want := range []string{
		"❌ Found 3 issues:\n",
		"📄 repository (1 issue):\n  • [Should fix] File issue\n",
		"📁 Repository Issues:\n  • [Should fix] Repository issue\n",
		"🏷  Metadata Issues:\n  • [Must fix] Metadata issue\n",
		"Files with issues: 1/5\nFile issues: 1\nRepository issues: 1\nMetadata issues: 1\n",
	} {
		if !strings.Contains(result, want) {
			t.Errorf("Expected %q, got: %s", want, result)
		}
	}
	// Files first, then the repository, then checks.
	if !(strings.Index(result, "📄 repository") < strings.Index(result, "📁 Repository") &&
		strings.Index(result, "📁 Repository") < strings.Index(result, "🏷  Metadata")) {
		t.Errorf("Expected files, repository, metadata in that order, got: %s", result)
	}
}

// TestFormatter_FormatResults_SkippedOnly verifies that skip-flagged
// Messages are never counted as issues (spec §6): a clean-but-oversized file
// must render "No issues found!" plus a separate "Skipped files" section, not an
// inflated issue count.
func TestFormatter_FormatResults_SkippedOnly(t *testing.T) {
	huge := local("huge.bin")
	reason := "Skipped content scan of file: file size (2000 bytes) exceeds maximum (1000 bytes)."
	messages := []model.Message{
		{Content: reason, Source: huge, TestName: "IsFreeOfKeywords", Skipped: true},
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

// TestFormatter_FormatResults_SkipDoesNotInflateIssues verifies that skip
// Messages mixed with real issues do not inflate the issue count.
func TestFormatter_FormatResults_SkipDoesNotInflateIssues(t *testing.T) {
	huge := local("huge.bin")
	ok := local("ok.txt")
	messages := []model.Message{
		{Content: "skip reason", Source: huge, TestName: "IsFreeOfKeywords", Skipped: true},
		{Content: "Found keyword 'secret'", Source: ok, TestName: "IsFreeOfKeywords"},
	}

	result := render("test/path", messages, nil, []model.File{huge, ok})

	if !strings.Contains(result, "❌ Found 1 issue:") {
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

// TestFormatter_FormatResults_SkippedNamesItsCheck verifies that each skip
// line names the check that skipped, so two checks skipping one file stay
// distinguishable, that a member is labelled with its archive's path, and
// that a repository skip is labelled apart from a file named "repository".
func TestFormatter_FormatResults_SkippedNamesItsCheck(t *testing.T) {
	file := local("docs/data.pdf")
	zip := local("a.zip")
	repoFile := local("repository")
	messages := []model.Message{
		{Content: "too big", Source: file, TestName: "IsFreeOfKeywords", Skipped: true},
		{Content: "too big", Source: file, TestName: "IsFreeOfSecrets", Skipped: true},
		{Content: "no files", Source: model.Repository{}, TestName: "HasReadme", Skipped: true},
		{Content: "binary", Source: repoFile, TestName: "IsFreeOfKeywords", Skipped: true},
		{Content: "unnamed", Source: file, Skipped: true},
		{Content: "too big", Source: model.NewMember(zip, "x.csv", 1), TestName: "IsFreeOfKeywords", Skipped: true},
	}

	result := render("test/path", messages, nil, []model.File{file, zip, repoFile})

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

// TestFormatter_FormatResults_RepositorySkipsOnly: an empty folder skips
// only at the repository level; the list shows the skip, and no file counts
// as skipped.
func TestFormatter_FormatResults_RepositorySkipsOnly(t *testing.T) {
	messages := []model.Message{
		{Content: "No ReadMe file found in the package.", Source: model.Repository{}, TestName: "HasReadme"},
		{Content: "no files", Source: model.Repository{}, TestName: "IsFreeOfSecrets", Skipped: true},
	}

	result := render("test/path", messages, nil, nil)

	if !strings.Contains(result, "Skipped files: 0\n") {
		t.Errorf("Expected no skipped files in the summary, got: %s", result)
	}
	if want := "\n⏭️  Skipped:\n  • (repository) [IsFreeOfSecrets]: no files\n"; !strings.Contains(result, want) {
		t.Errorf("Expected skipped section %q, got: %s", want, result)
	}
}

// TestFormatter_FormatResults_Diagnostics verifies the trailing
// diagnostics section: errors and warnings are rendered with their level and
// their file when they have one, info is not, and no diagnostics means no
// section.
func TestFormatter_FormatResults_Diagnostics(t *testing.T) {
	file := local("ok.txt")
	broken := local("sub/broken.zip")
	member := model.NewMember(broken, "inner.txt", 1)
	files := []model.File{file, broken}
	messages := []model.Message{
		{Content: "Found keyword 'secret'", Source: file, TestName: "IsFreeOfKeywords"},
	}
	diagnostics := []model.Diagnostic{
		{Level: model.DiagWarning, Message: "rule matched no file"},
		{Level: model.DiagError, Message: "archive unreadable", Subject: "broken.zip", File: &broken},
		{Level: model.DiagWarning, Message: "member unreadable", Subject: "inner.txt", File: &member},
		{Level: model.DiagWarning, Message: "name only", Subject: "thing"},
		{Level: model.DiagInfo, Message: "info diagnostic text"},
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

	infoOnly := render("test/path", messages, []model.Diagnostic{
		{Level: model.DiagInfo, Message: "info diagnostic text"},
	}, files)
	if strings.Contains(infoOnly, "=== Diagnostics ===") {
		t.Errorf("Expected no diagnostics section for info-only diagnostics, got: %s", infoOnly)
	}
}

// TestFormatter_FormatResults_DiagnosticsOnCleanRun verifies that a run
// without any issue Messages still reports its diagnostics: "No issues found"
// must not be the whole story when a diagnostic says otherwise.
func TestFormatter_FormatResults_DiagnosticsOnCleanRun(t *testing.T) {
	diagnostics := []model.Diagnostic{
		{Level: model.DiagWarning, Message: "rule matched no file", Subject: "IsFreeOfKeywords"},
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
			{Content: "too big: " + name, Source: file, TestName: "IsFreeOfKeywords", Skipped: true},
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
