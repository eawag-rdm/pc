package plain

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/structs"
)

func TestPlainFormatter_FormatResults_NoIssues(t *testing.T) {
	formatter := NewPlainFormatter()

	result := formatter.FormatResults("test/path", []structs.Message{}, 5, nil)

	if !strings.Contains(result, "✅ No issues found!") {
		t.Errorf("Expected no issues message, got: %s", result)
	}

	if !strings.Contains(result, "Files scanned: 5") {
		t.Errorf("Expected files scanned count, got: %s", result)
	}
}

func TestPlainFormatter_FormatResults_WithIssues(t *testing.T) {
	formatter := NewPlainFormatter()

	file1 := structs.File{Name: "test1.txt", Path: "/path/test1.txt"}
	file2 := structs.File{Name: "test2.txt", Path: "/path/test2.txt"}

	messages := []structs.Message{
		{
			Content:  "Test issue 1",
			Source:   file1,
			TestName: "TestCheck1",
		},
		{
			Content:  "Test issue 2",
			Source:   file1,
			TestName: "TestCheck1",
		},
		{
			Content:  "Different issue",
			Source:   file2,
			TestName: "TestCheck2",
		},
	}

	result := formatter.FormatResults("test/path", messages, 10, nil)

	// Check header
	if !strings.Contains(result, "=== PC Scan Results ===") {
		t.Errorf("Expected header, got: %s", result)
	}

	// Check location and file count
	if !strings.Contains(result, "Location: test/path") {
		t.Errorf("Expected location, got: %s", result)
	}

	if !strings.Contains(result, "Files scanned: 10") {
		t.Errorf("Expected files scanned count, got: %s", result)
	}

	// Check issue count
	if !strings.Contains(result, "Found 3 issues") {
		t.Errorf("Expected 3 issues found, got: %s", result)
	}

	// Check file sections
	if !strings.Contains(result, "📄 test1.txt (2 issues)") {
		t.Errorf("Expected test1.txt section, got: %s", result)
	}

	if !strings.Contains(result, "📄 test2.txt (1 issues)") {
		t.Errorf("Expected test2.txt section, got: %s", result)
	}

	// Check summary section
	if !strings.Contains(result, "=== Summary ===") {
		t.Errorf("Expected summary section, got: %s", result)
	}

	if !strings.Contains(result, "Total issues: 3") {
		t.Errorf("Expected total issues count, got: %s", result)
	}

	// Check issue types breakdown
	if !strings.Contains(result, "TestCheck1: 2") {
		t.Errorf("Expected TestCheck1 breakdown, got: %s", result)
	}

	if !strings.Contains(result, "TestCheck2: 1") {
		t.Errorf("Expected TestCheck2 breakdown, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_RuleBreakdown verifies the "Rules:" section:
// findings are counted per configured rule rather than per check, findings
// without a rule are not counted at all, and the lines are sorted.
func TestPlainFormatter_FormatResults_RuleBreakdown(t *testing.T) {
	formatter := NewPlainFormatter()

	file1 := structs.File{Name: "test1.txt", Path: "/path/test1.txt"}
	file2 := structs.File{Name: "test2.txt", Path: "/path/test2.txt"}

	// Same check, different rules, fed in reverse-alphabetical order.
	messages := []structs.Message{
		{Content: "zeta issue 1", Source: file1, TestName: "IsFreeOfKeywords", Rules: []string{"zeta-rule"}},
		{Content: "zeta issue 2", Source: file1, TestName: "IsFreeOfKeywords", Rules: []string{"zeta-rule"}},
		{Content: "alpha issue", Source: file2, TestName: "IsFreeOfKeywords", Rules: []string{"alpha-rule"}},
		{Content: "no rule issue", Source: file2, TestName: "IsFreeOfKeywords"},
	}

	result := formatter.FormatResults("test/path", messages, 4, nil)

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
	withoutRules := formatter.FormatResults("test/path", []structs.Message{
		{Content: "no rule issue", Source: file1, TestName: "IsFreeOfKeywords"},
	}, 1, nil)
	if strings.Contains(withoutRules, "Rules:") {
		t.Errorf("Expected no 'Rules:' section without rule-carrying messages, got: %s", withoutRules)
	}
}

func TestPlainFormatter_FormatResults_RepositoryIssues(t *testing.T) {
	formatter := NewPlainFormatter()

	repo := structs.Repository{Files: []structs.File{}}

	messages := []structs.Message{
		{
			Content:  "Repository issue",
			Source:   repo,
			TestName: "RepoCheck",
		},
	}

	result := formatter.FormatResults("test/path", messages, 5, nil)

	// Check repository section
	if !strings.Contains(result, "📁 Repository Issues:") {
		t.Errorf("Expected repository section, got: %s", result)
	}

	if !strings.Contains(result, "Repository issue") {
		t.Errorf("Expected repository issue content, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_SkippedOnly verifies that skip-flagged
// Messages are never counted as issues (spec §6): a clean-but-oversized file
// must render "No issues found!" plus a separate "Skipped files" section, not an
// inflated issue count.
func TestPlainFormatter_FormatResults_SkippedOnly(t *testing.T) {
	formatter := NewPlainFormatter()

	huge := structs.File{Name: "huge.bin", Path: "/path/huge.bin"}
	reason := "Skipped content scan of file: file size (2000 bytes) exceeds maximum (1000 bytes)."
	messages := []structs.Message{
		{
			Content:  reason,
			Source:   huge,
			TestName: "IsFreeOfKeywords",
			Skipped:  true,
			Reason:   reason,
		},
	}

	result := formatter.FormatResults("test/path", messages, 1, nil)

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

	// The skip must still be surfaced in its own section with its reason.
	if !strings.Contains(result, "Skipped files (1)") {
		t.Errorf("Expected a 'Skipped files' section, got: %s", result)
	}
	if !strings.Contains(result, "huge.bin") || !strings.Contains(result, reason) {
		t.Errorf("Expected skipped file name and reason, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_SkipDoesNotInflateIssues verifies that skip
// Messages mixed with real issues do not inflate the issue count.
func TestPlainFormatter_FormatResults_SkipDoesNotInflateIssues(t *testing.T) {
	formatter := NewPlainFormatter()

	huge := structs.File{Name: "huge.bin", Path: "/path/huge.bin"}
	ok := structs.File{Name: "ok.txt", Path: "/path/ok.txt"}
	messages := []structs.Message{
		{Content: "skip reason", Source: huge, TestName: "IsFreeOfKeywords", Skipped: true, Reason: "skip reason"},
		{Content: "Found keyword 'secret'", Source: ok, TestName: "IsFreeOfKeywords"},
	}

	result := formatter.FormatResults("test/path", messages, 2, nil)

	if !strings.Contains(result, "❌ Found 1 issues in 1 files") {
		t.Errorf("Expected exactly 1 counted issue, got: %s", result)
	}
	if !strings.Contains(result, "Total issues: 1") {
		t.Errorf("Expected total issues of 1, got: %s", result)
	}
	if strings.Contains(result, "📄 huge.bin") {
		t.Errorf("Skipped file must not be grouped as an issue file, got: %s", result)
	}
	if !strings.Contains(result, "Skipped files (1)") {
		t.Errorf("Expected skipped file to appear in skipped section, got: %s", result)
	}
}

// TestPlainFormatter_FormatResults_SkippedNamesItsCheck verifies that each skip
// line names the check that skipped, so two checks skipping one file stay
// distinguishable, and that a repository skip is labelled as such.
func TestPlainFormatter_FormatResults_SkippedNamesItsCheck(t *testing.T) {
	formatter := NewPlainFormatter()

	file := structs.File{Name: "data.pdf", Path: "/path/data.pdf"}
	messages := []structs.Message{
		{Content: "too big", Source: file, TestName: "IsFreeOfKeywords", Skipped: true, Reason: "too big"},
		{Content: "too big", Source: file, TestName: "IsFreeOfSecrets", Skipped: true, Reason: "too big"},
		{Content: "no files", Source: structs.Repository{}, TestName: "HasReadme", Skipped: true, Reason: "no files"},
		{Content: "unnamed", Source: file, Skipped: true, Reason: "unnamed"},
		{Content: "too big", Source: structs.File{Name: "x.csv", ArchiveName: "a.zip"}, TestName: "IsFreeOfKeywords", Skipped: true, Reason: "too big"},
	}

	result := formatter.FormatResults("test/path", messages, 1, nil)

	for _, line := range []string{
		"  • data.pdf [IsFreeOfKeywords]: too big\n",
		"  • data.pdf [IsFreeOfSecrets]: too big\n",
		"  • repository [HasReadme]: no files\n",
		"  • data.pdf: unnamed\n",
		"  • a.zip > x.csv [IsFreeOfKeywords]: too big\n",
	} {
		if !strings.Contains(result, line) {
			t.Errorf("Expected skip line %q, got: %s", line, result)
		}
	}
}

// TestPlainFormatter_FormatResults_Diagnostics verifies the trailing
// diagnostics section: errors and warnings are rendered with their level and
// optional subject, info is not, and no diagnostics means no section.
func TestPlainFormatter_FormatResults_Diagnostics(t *testing.T) {
	formatter := NewPlainFormatter()

	file := structs.File{Name: "ok.txt", Path: "/path/ok.txt"}
	messages := []structs.Message{
		{Content: "Found keyword 'secret'", Source: file, TestName: "IsFreeOfKeywords"},
	}
	diagnostics := []structs.Diagnostic{
		{Level: structs.DiagWarning, Message: "rule matched no file"},
		{Level: structs.DiagError, Message: "archive unreadable", Subject: "broken.zip"},
		{Level: structs.DiagInfo, Message: "info diagnostic text"},
	}

	result := formatter.FormatResults("test/path", messages, 1, diagnostics)

	if !strings.Contains(result, "=== Diagnostics ===") {
		t.Errorf("Expected diagnostics section, got: %s", result)
	}
	if !strings.Contains(result, "ERROR   broken.zip: archive unreadable") {
		t.Errorf("Expected error diagnostic with subject, got: %s", result)
	}
	if !strings.Contains(result, "WARNING rule matched no file") {
		t.Errorf("Expected warning diagnostic, got: %s", result)
	}
	if strings.Contains(result, "info diagnostic text") {
		t.Errorf("Info diagnostics must not be rendered, got: %s", result)
	}

	// Errors sort before warnings regardless of input order (the slice above is
	// warning-first).
	if strings.Index(result, "archive unreadable") > strings.Index(result, "rule matched no file") {
		t.Errorf("Expected error diagnostic before warning diagnostic, got: %s", result)
	}

	// A diagnostic with a subject renders exactly one line, not one per branch.
	if got := strings.Count(result, "archive unreadable"); got != 1 {
		t.Errorf("Expected subject diagnostic rendered once, rendered %d times: %s", got, result)
	}

	withoutDiagnostics := formatter.FormatResults("test/path", messages, 1, nil)
	if strings.Contains(withoutDiagnostics, "=== Diagnostics ===") {
		t.Errorf("Expected no diagnostics section without diagnostics, got: %s", withoutDiagnostics)
	}

	infoOnly := formatter.FormatResults("test/path", messages, 1, []structs.Diagnostic{
		{Level: structs.DiagInfo, Message: "info diagnostic text"},
	})
	if strings.Contains(infoOnly, "=== Diagnostics ===") {
		t.Errorf("Expected no diagnostics section for info-only diagnostics, got: %s", infoOnly)
	}
}

// TestPlainFormatter_FormatResults_DiagnosticsOnCleanRun verifies that a run
// without any issue Messages still reports its diagnostics: "No issues found"
// must not be the whole story when a diagnostic says otherwise.
func TestPlainFormatter_FormatResults_DiagnosticsOnCleanRun(t *testing.T) {
	formatter := NewPlainFormatter()

	diagnostics := []structs.Diagnostic{
		{Level: structs.DiagWarning, Message: "rule matched no file", Subject: "IsFreeOfKeywords"},
	}

	result := formatter.FormatResults("test/path", nil, 3, diagnostics)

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

func TestPlainFormatter_FormatResults_NeutralisesControlCharacters(t *testing.T) {
	render := func(name, location string) string {
		file := structs.File{Name: name, Path: "/p/" + name}
		messages := []structs.Message{
			{Content: "metadata " + name, Source: &metadata.Entity{Kind: "package", Name: name}, TestName: "Meta"},
			{Content: "readme misses " + name, Source: structs.Repository{}, TestName: "ReadMeContainsTOC"},
			{Content: "single " + name, Source: file, TestName: "HasNoWhiteSpace", Rules: []string{"rule " + name}},
			{Content: "multi " + name, Source: file, TestName: "check " + name},
			{Content: "multi again " + name, Source: file, TestName: "check " + name},
			{Content: strings.Repeat("a", 76) + "é" + strings.Repeat("b", 10), Source: file, TestName: "check " + name},
			{Content: "skipped", Source: file, TestName: "IsFreeOfKeywords", Skipped: true, Reason: "too big: " + name},
		}
		diagnostics := []structs.Diagnostic{
			{Level: structs.DiagWarning, Subject: name, Message: "unreadable " + name},
			{Level: structs.DiagError, Message: "failed " + name},
		}
		return NewPlainFormatter().FormatResults(location, messages, 1, diagnostics)
	}

	evil := render("evil\x1b]0;PWNED\x07\x1b[2J\u009b31m\xff\nLocation: forged", "loc\x1b[2J\nLocation: forged")
	harmless := render("harmless-name.txt", "loc")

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
