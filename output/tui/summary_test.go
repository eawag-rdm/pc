package tui

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

func TestSummaryGenerator_Generate_EmptyData(t *testing.T) {
	sg := newSummaryGenerator(nil, "test-location", "Test intro text.", 5, 3)
	result := sg.generate()

	if result != "No scan data available." {
		t.Errorf("Expected 'No scan data available.', got '%s'", result)
	}
}

func TestSummaryGenerator_Generate_NoIssues(t *testing.T) {
	data := buildReport(nil)

	sg := newSummaryGenerator(data, "test-package", "Test intro text.", 5, 3)
	result := sg.generate()

	if !strings.Contains(result, "No issues found.") {
		t.Errorf("Expected 'No issues found.' in output, got '%s'", result)
	}
	if !strings.Contains(result, "Location: test-package") {
		t.Errorf("Expected location in output, got '%s'", result)
	}
}

func TestSummaryNotesWithoutFindings(t *testing.T) {
	zip, tgz, bin := localFile("package.zip"), localFile("package.tar.gz"), localFile("data/raw_sensor.bin")
	partly := func(src model.Source) model.Message {
		return model.Message{Kind: model.Warning, Content: "stopped early", Source: src, Check: "IsFreeOfKeywords"}
	}
	data := buildReport([]model.Message{
		skipped(model.Repository{}, "", "Repository scan stopped"),
		partly(model.Repository{}),
		skipped(bin, "IsFreeOfKeywords", "binary"),
		skipped(memberOf(zip, "reports/long_report.pdf"), "IsFreeOfKeywords", "too many pages"),
		partly(tgz),
		skipped(localFile("notes.txt"), "IsFreeOfKeywords", "too big"),
		partly(localFile("notes.txt")),
		model.NewSkip(localFile("raw"), model.FolderContents, model.Cause{Reason: model.ReasonFolderDepth, Limit: 1}),
	}, zip, tgz)

	want := "=== Package Checker Scan Summary ===\nTimestamp: " + testStamp + "\n\n" +
		"No issues found in what was checked.\n\n## Not fully checked (4 files, 1 folder)\n\n" +
		"  - Repository: Repository scan stopped\n  - Repository: stopped early\n  - data/raw_sensor.bin: skipped\n" +
		"  - notes.txt: skipped and scanned in part\n  - package.tar.gz: scanned in part\n" +
		"  - package.zip > reports/long_report.pdf: skipped\n  - raw: skipped\n"
	if got := newSummaryGenerator(data, "", "", 5, 3).generate(); got != want {
		t.Errorf("summary:\ngot  %q\nwant %q", got, want)
	}
}

// TestSummaryGenerator_Generate_Scanning: a summary copied mid-scan (the empty
// report of NewScanningApp, no timestamp yet) says the scan is still running.
func TestSummaryGenerator_Generate_Scanning(t *testing.T) {
	result := newSummaryGenerator(NewScanningApp().data, "test-package", "", 5, 3).generate()
	if !strings.Contains(result, "Timestamp: Scanning...\n") {
		t.Errorf("Expected the scanning marker in output, got '%s'", result)
	}
}

func TestSummaryGenerator_Generate_MultipleChecks(t *testing.T) {
	data := buildReport([]model.Message{
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'PASSWORD'"),
		found(localFile("secrets.txt"), "IsFreeOfKeywords", "Found 'API_KEY'"),
		found(localFile("my file.txt"), "IsValidName", "File name contains spaces"),
	})

	sg := newSummaryGenerator(data, "test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Check both check types are present
	if !strings.Contains(result, "### IsFreeOfKeywords (2 issues)") {
		t.Errorf("Missing first check in '%s'", result)
	}
	if !strings.Contains(result, "### IsValidName (1 issue)") {
		t.Errorf("Missing second check in '%s'", result)
	}

	// Check total
	if !strings.Contains(result, "Total: 3 issues in 3 of 3 files, 0 repository issues, 0 metadata issues") {
		t.Errorf("Incorrect total in '%s'", result)
	}
}

func TestSummaryGenerator_Generate_ArchiveNesting(t *testing.T) {
	zip, tgz := localFile("archive.zip"), localFile("data.tar.gz")
	data := buildReport([]model.Message{
		found(memberOf(zip, "secrets/config.txt"), "IsFreeOfKeywords", "Possible credentials in file 'PASSWORD'"),
		found(memberOf(tgz, "backup/settings.ini"), "IsFreeOfKeywords", "Possible credentials in file 'API_KEY'"),
	}, zip, tgz)

	sg := newSummaryGenerator(data, "test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Check archive nesting format
	if !strings.Contains(result, "archive.zip > secrets/config.txt") {
		t.Errorf("Missing archive nesting for first issue in '%s'", result)
	}
	if !strings.Contains(result, "data.tar.gz > backup/settings.ini") {
		t.Errorf("Missing archive nesting for second issue in '%s'", result)
	}

	// The message should not contain the "In archived file" suffix
	if strings.Contains(result, "In archived file") {
		t.Errorf("Should not contain raw 'In archived file' text in '%s'", result)
	}
}

func TestSummaryGenerator_Generate_RepositoryIssues(t *testing.T) {
	data := buildReport([]model.Message{
		found(model.Repository{}, "HasReadme", "No README file found"),
	})

	sg := newSummaryGenerator(data, "test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Check repository issue is formatted correctly
	if !strings.Contains(result, "HasReadme") {
		t.Errorf("Missing check name in '%s'", result)
	}
	if !strings.Contains(result, "Repository: No README file found") {
		t.Errorf("Missing repository issue in '%s'", result)
	}
}

func TestSummaryGenerator_Generate_MixedIssues(t *testing.T) {
	zip := localFile("archive.zip")
	data := buildReport([]model.Message{
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'PASSWORD'"),
		found(memberOf(zip, "nested/file.txt"), "IsFreeOfKeywords", "Found 'SECRET'"),
		found(model.Repository{}, "HasReadMe", "No README file found"),
	}, zip)

	sg := newSummaryGenerator(data, "mixed-test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Regular file issue
	if !strings.Contains(result, "config.yaml: Found 'PASSWORD'") {
		t.Error("Missing regular file issue")
	}

	// Archive issue with nesting
	if !strings.Contains(result, "archive.zip > nested/file.txt") {
		t.Error("Missing archive nested issue")
	}

	// Repository issue
	if !strings.Contains(result, "Repository: No README file found") {
		t.Error("Missing repository issue")
	}

	// The report's counts: two of two files with findings (the member counts
	// for its archive), the repository's finding on its own.
	if !strings.Contains(result, "Total: 2 issues in 2 of 2 files, 1 repository issue, 0 metadata issues") {
		t.Errorf("Incorrect total count in '%s'", result)
	}
}

func TestFormatIssueItem(t *testing.T) {
	tests := []struct {
		name     string
		item     issueItem
		expected string
	}{
		{"regular", issueItem{Subject: "test.txt", Message: "Some issue"}, "  - test.txt: Some issue\n"},
		{"archive", issueItem{Subject: "archive.zip > inner/file.txt", Message: "Found issue"}, "  - archive.zip > inner/file.txt: Found issue\n"},
		{"repository", issueItem{Subject: "Repository", Message: "No README found"}, "  - Repository: No README found\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if result := formatIssueItem(tt.item); result != tt.expected {
				t.Errorf("Expected '%s', got '%s'", tt.expected, result)
			}
		})
	}
}

func TestExtractParentPath(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"archive.zip > folder/subfolder/file.txt", "archive.zip > folder/subfolder"},
		{"folder/file.txt", "folder"},
		{"file.txt", ""},
		{"archive.zip > Level0/2022-09-02T122044.xml", "archive.zip > Level0"},
		{"Lake Hallwil data.zip > Level0/not used/file.xml", "Lake Hallwil data.zip > Level0/not used"},
	}

	for _, tt := range tests {
		result := extractParentPath(tt.input)
		if result != tt.expected {
			t.Errorf("extractParentPath(%q) = %q, expected %q", tt.input, result, tt.expected)
		}
	}
}

func TestNormalizeMessageKey(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"Security credentials detected 'password'", "Security credentials detected"},
		{"Hardcoded file paths detected 'Q:'", "Hardcoded file paths detected"},
		{"File name contains spaces", "File name contains spaces"},
		{"Found keyword \"SECRET\"", "Found keyword"},
	}

	for _, tt := range tests {
		result := normalizeMessageKey(tt.input)
		if result != tt.expected {
			t.Errorf("normalizeMessageKey(%q) = %q, expected %q", tt.input, result, tt.expected)
		}
	}
}

func TestTruncation_SameParentPath(t *testing.T) {
	// Create 10 issues in the same parent folder
	zip := localFile("data.zip")
	var msgs []model.Message
	for i := 0; i < 10; i++ {
		msgs = append(msgs, found(memberOf(zip, "Level0/not used/file"+string(rune('A'+i))+".xml"), "HasValidFileName", "File name contains spaces"))
	}
	data := buildReport(msgs, zip)

	sg := newSummaryGenerator(data, "test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Should show 5 issues and truncation message
	if !strings.Contains(result, "... and 5 more in") {
		t.Errorf("Expected truncation message, got:\n%s", result)
	}

	// Should mention the parent path
	if !strings.Contains(result, "data.zip > Level0/not used") {
		t.Errorf("Expected parent path in truncation message, got:\n%s", result)
	}
}

func TestTruncation_DifferentMessageTypes(t *testing.T) {
	// Create issues with DIFFERENT error types in the same parent folder
	zip := localFile("data.zip")
	var msgs []model.Message

	// 8 issues with keyword detection
	for i := 0; i < 8; i++ {
		msgs = append(msgs, found(memberOf(zip, "Level0/file"+string(rune('A'+i))+".xml"), "IsFreeOfKeywords", "Hardcoded file paths detected 'Q:'"))
	}

	// 8 issues with different error type (spaces in filename)
	for i := 0; i < 8; i++ {
		msgs = append(msgs, found(memberOf(zip, "Level0/my file"+string(rune('A'+i))+".xml"), "IsFreeOfKeywords", "File name contains spaces"))
	}
	data := buildReport(msgs, zip)

	sg := newSummaryGenerator(data, "test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Should have two separate truncation messages (one per message type)
	count := strings.Count(result, "... and")
	if count != 2 {
		t.Errorf("Expected 2 truncation messages (one per message type), got %d in:\n%s", count, result)
	}

	// Both groups should reference the parent path
	if !strings.Contains(result, "data.zip > Level0") {
		t.Errorf("Expected parent path in truncation message, got:\n%s", result)
	}
}

func TestTruncation_SameMessageNormalized(t *testing.T) {
	// Create issues with same error TYPE but different specific values
	// These should be grouped together since the normalized message is the same
	zip := localFile("data.zip")
	var msgs []model.Message

	// 8 issues with 'Q:' detected
	for i := 0; i < 8; i++ {
		msgs = append(msgs, found(memberOf(zip, "Level0/file"+string(rune('A'+i))+".xml"), "IsFreeOfKeywords", "Hardcoded file paths detected 'Q:'"))
	}

	// 8 issues with '/Users/' detected (same error type, different value)
	for i := 0; i < 8; i++ {
		msgs = append(msgs, found(memberOf(zip, "Level0/file"+string(rune('A'+8+i))+".xml"), "IsFreeOfKeywords", "Hardcoded file paths detected '/Users/'"))
	}
	data := buildReport(msgs, zip)

	sg := newSummaryGenerator(data, "test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Should have ONE truncation message (normalized message groups them together)
	count := strings.Count(result, "... and")
	if count != 1 {
		t.Errorf("Expected 1 truncation message (same normalized message type), got %d in:\n%s", count, result)
	}

	// Should mention the normalized message type
	if !strings.Contains(result, "Hardcoded file paths detected") {
		t.Errorf("Expected normalized message in truncation, got:\n%s", result)
	}
}

func TestTruncation_NoTruncationForSmallGroups(t *testing.T) {
	// Create only 4 issues - below truncation threshold
	var msgs []model.Message
	for i := 0; i < 4; i++ {
		msgs = append(msgs, found(localFile("file"+string(rune('A'+i))+".txt"), "HasValidFileName", "Some issue"))
	}
	data := buildReport(msgs)

	sg := newSummaryGenerator(data, "test", "Test intro text.", 5, 3)
	result := sg.generate()

	// Should NOT have truncation message
	if strings.Contains(result, "... and") {
		t.Errorf("Should not truncate small groups, got:\n%s", result)
	}

	// Should contain all 4 files
	for i := 0; i < 4; i++ {
		expected := "file" + string(rune('A'+i)) + ".txt"
		if !strings.Contains(result, expected) {
			t.Errorf("Missing %s in:\n%s", expected, result)
		}
	}
}

func TestSummaryGenerator_CustomIntroText(t *testing.T) {
	data := buildReport(nil)

	customIntro := "This is a custom intro message for the summary."
	sg := newSummaryGenerator(data, "test", customIntro, 5, 3)
	result := sg.generate()

	if !strings.Contains(result, customIntro) {
		t.Errorf("Expected custom intro text in output, got:\n%s", result)
	}
}

func TestSummaryGenerator_CustomTruncationSettings(t *testing.T) {
	// Create 8 issues in the same parent folder
	zip := localFile("data.zip")
	var msgs []model.Message
	for i := 0; i < 8; i++ {
		msgs = append(msgs, found(memberOf(zip, "Level0/file"+string(rune('A'+i))+".xml"), "HasValidFileName", "File name contains spaces"))
	}
	data := buildReport(msgs, zip)

	t.Run("DefaultTruncation", func(t *testing.T) {
		// With default settings (5, 3), should truncate to 5 + "... and 3 more"
		sg := newSummaryGenerator(data, "test", "", 5, 3)
		result := sg.generate()

		if !strings.Contains(result, "... and 3 more in") {
			t.Errorf("Expected truncation with default settings, got:\n%s", result)
		}
	})

	t.Run("HigherMaxIssues", func(t *testing.T) {
		// With maxIssues=10, should NOT truncate (only 8 issues)
		sg := newSummaryGenerator(data, "test", "", 10, 3)
		result := sg.generate()

		if strings.Contains(result, "... and") {
			t.Errorf("Should not truncate with maxIssues=10, got:\n%s", result)
		}
	})

	t.Run("HigherMinGroupSize", func(t *testing.T) {
		// With minGroupSize=10, should NOT truncate (group size 8 < 10)
		sg := newSummaryGenerator(data, "test", "", 5, 10)
		result := sg.generate()

		if strings.Contains(result, "... and") {
			t.Errorf("Should not truncate with minGroupSize=10, got:\n%s", result)
		}
	})

	t.Run("LowerMaxIssues", func(t *testing.T) {
		// With maxIssues=3, should truncate to 3 + "... and 5 more"
		sg := newSummaryGenerator(data, "test", "", 3, 3)
		result := sg.generate()

		if !strings.Contains(result, "... and 5 more in") {
			t.Errorf("Expected '... and 5 more' with maxIssues=3, got:\n%s", result)
		}
	})
}

// summaryFixture builds a summary that writes s into every untrusted field:
// location, metadata kind, name and message, check name, file and archive
// names, messages, and a truncated group's parent path.
func summaryFixture(s string) string {
	arch := localFile("arch" + s + ".zip")
	data := buildReport([]model.Message{
		{Content: "meta" + s, Source: &model.Entity{Kind: "resource" + s, Name: "res" + s}, Check: "M"},
		found(localFile("dir"+s+"/a.txt"), "Check"+s, "msg"+s),
		found(localFile("dir"+s+"/b.txt"), "Check"+s, "msg"+s),
		found(memberOf(arch, "inner"+s+".txt"), "Other", "found"+s),
	}, arch)
	return newSummaryGenerator(data, "loc"+s, "Intro.", 1, 2).generate()
}

// TestSummaryNeutralisesControls pins that untrusted values cannot put
// control bytes on the clipboard or forge summary lines.
func TestSummaryNeutralisesControls(t *testing.T) {
	got := summaryFixture("\x1b[31m\xc2\x9b\nNo issues found.")
	if !utf8.ValidString(got) {
		t.Errorf("summary is not valid UTF-8: %q", got)
	}
	for _, r := range got {
		if r == 0x1b || (r >= 0x80 && r <= 0x9f) {
			t.Errorf("summary contains control %U: %q", r, got)
			break
		}
	}
	if n, want := strings.Count(got, "\n"), strings.Count(summaryFixture("x"), "\n"); n != want {
		t.Errorf("summary has %d lines, want %d:\n%s", n, want, got)
	}
}

// TestSummaryCleanOutputUnchanged pins a full summary of clean values byte
// for byte.
func TestSummaryCleanOutputUnchanged(t *testing.T) {
	const want = "Intro.\n\n=== Package Checker Scan Summary ===\nLocation: locx\nTimestamp: 2024-01-14T10:30:00Z\n\n" +
		"## Must fix (1 issue)\n\n### resourcex: resx (1 issue)\n  - metax\n\n## Should fix (3 issues)\n\n" +
		"### Checkx (2 issues)\n  - dirx/a.txt: msgx\n  ... and 1 more in \"dirx\" with \"msgx\"\n\n" +
		"### Other (1 issue)\n  - archx.zip > innerx.txt: foundx\n\n---\nTotal: 3 issues in 3 of 3 files, 0 repository issues, 1 metadata issue\n"
	if got := summaryFixture("x"); got != want {
		t.Errorf("summary changed:\ngot  %q\nwant %q", got, want)
	}
}

// TestSummaryOmitsRuleNames guards ONE artefact: the TUI's clipboard
// summary.
func TestSummaryOmitsRuleNames(t *testing.T) {
	const ruleName = "internal-only-rule-name"

	data := buildReport([]model.Message{
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'PASSWORD'", ruleName),
	})

	sg := newSummaryGenerator(data, "my-package", "We have analyzed your data package.", 5, 3)
	result := sg.generate()

	if strings.Contains(result, ruleName) {
		t.Errorf("Depositor summary leaked rule name %q, got:\n%s", ruleName, result)
	}

	// Sanity: the summary really did render findings, so the check above is not
	// passing on an empty document.
	if !strings.Contains(result, "config.yaml") {
		t.Fatalf("Summary rendered no findings, got:\n%s", result)
	}
}

// TestSummaryGolden pins summaryGenerator.generate for the fixture, with the
// default truncation settings.
func TestSummaryGolden(t *testing.T) {
	sg := newSummaryGenerator(fixtureReport(), "/scan", "Intro.", 5, 3)
	testkit.Golden(t, "testdata/summary.golden", sg.generate(), nil)
}
