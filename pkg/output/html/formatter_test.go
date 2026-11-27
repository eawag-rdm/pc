package html

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/internal/outputtest"
	"github.com/eawag-rdm/pc/pkg/output/report"
)

// ruleInfo is a fixture rule's data from its message.
func ruleInfo(message string) report.RuleInfo { return report.RuleInfo{Message: message} }

// generate writes the page for r into a temporary file and returns it.
func generate(t *testing.T, r *report.Report) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.html")
	if err := NewHTMLFormatter().GenerateReport(r, path); err != nil {
		t.Fatalf("GenerateReport failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("Failed to read generated HTML file: %v", err)
	}
	return string(raw)
}

func fixtureReport() *report.Report {
	f := outputtest.Build()
	return report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, outputtest.Rules(f, ruleInfo), time.Time{})
}

func TestNewHTMLFormatter(t *testing.T) {
	formatter := NewHTMLFormatter()

	if formatter == nil {
		t.Fatal("NewHTMLFormatter returned nil")
	}
}

func TestGenerateReport_Success(t *testing.T) {
	htmlContent := generate(t, fixtureReport())

	for _, want := range []string{
		"<!DOCTYPE html>",
		"<html lang=\"en\">",
		"Package Checker Scanner Report",
		"const scanData = ",
		".bedbody{",          // CSS
		"function setTheme(", // JavaScript
		`data-s="rules"`,     // the Rules tab
		"case 'rules':",      // and its view
	} {
		if !strings.Contains(htmlContent, want) {
			t.Errorf("Generated HTML lacks %q", want)
		}
	}
	for _, section := range []string{"Checks", "Rules", "Metadata", "Skipped files", "PDF files", "Warnings", "Errors"} {
		if !strings.Contains(htmlContent, ">"+section+"<span id=\"n-") {
			t.Errorf("Generated HTML is missing the tab: %s", section)
		}
	}
	// One self-contained file: nothing is fetched.
	for _, remote := range []string{"http://", "https://", "@import", "url("} {
		if strings.Contains(htmlTemplate, remote) {
			t.Errorf("Generated HTML refers to something outside the file: %q", remote)
		}
	}
}

func TestGenerateReport_EmptyData(t *testing.T) {
	htmlContent := generate(t, &report.Report{})

	if !strings.Contains(htmlContent, "Package Checker Scanner Report") {
		t.Error("Generated HTML with empty data is missing title")
	}
	// Empty lists are written as [], so the script never meets null.
	if !strings.Contains(htmlContent, `"files": []`) {
		t.Error("Generated HTML with empty data does not embed an empty files list")
	}
}

func TestGenerateReport_InvalidOutputPath(t *testing.T) {
	// /dev/null is a device, not a directory, so /dev/null/anything will always fail
	if err := NewHTMLFormatter().GenerateReport(&report.Report{}, "/dev/null/report.html"); err == nil {
		t.Error("Expected error for invalid output path, but got none")
	}
}

func TestGenerateReport_DirectoryCreation(t *testing.T) {
	// Create nested directory path that doesn't exist yet
	outputPath := filepath.Join(t.TempDir(), "reports", "2023", "test_report.html")

	if err := NewHTMLFormatter().GenerateReport(&report.Report{}, outputPath); err != nil {
		t.Fatalf("GenerateReport failed to create nested directories: %v", err)
	}
	if _, err := os.Stat(outputPath); os.IsNotExist(err) {
		t.Fatal("HTML report file was not created in nested directory")
	}
}

// Text that could close the script element or open a tag stays inside the
// JSON literal: encoding/json escapes <, > and &.
func TestGenerateReport_SpecialCharacters(t *testing.T) {
	r := &report.Report{Files: []report.Subject{{
		Name: "x</script><b>.txt",
		Path: "dir/x</script><b>.txt",
		Findings: []report.Finding{{
			Check:   "TestCheck",
			Message: "Message with \"quotes\" and 'apostrophes' & <tags>",
		}},
	}}}
	htmlContent := generate(t, r)

	if n := strings.Count(htmlContent, "</script>"); n != 1 {
		t.Errorf("page has %d </script>, want only the closing tag", n)
	}
	for _, raw := range []string{"<b>.txt", "<tags>"} {
		if strings.Contains(htmlContent, raw) {
			t.Errorf("page contains the raw text %q", raw)
		}
	}
	if !strings.Contains(htmlContent, `x\u003c/script\u003e\u003cb\u003e.txt`) {
		t.Error("page does not embed the escaped name")
	}
}

func TestGenerateReport_LargeDataset(t *testing.T) {
	r := &report.Report{}
	for i := 0; i < 50; i++ {
		name := filepath.Join("dir", "subdir", "file", "test", "file.go")
		r.Files = append(r.Files, report.Subject{
			Name: "file.go",
			Path: name,
			Findings: []report.Finding{
				{Check: "TestCheck1", Message: "First issue in " + name},
				{Check: "TestCheck1", Message: "Second issue in " + name},
				{Check: "TestCheck2", Message: "Third issue in " + name},
			},
		})
	}
	htmlContent := generate(t, r)

	// File should be reasonably large (> 50KB for 50 files with embedded CSS/JS)
	if len(htmlContent) < 50000 {
		t.Errorf("Generated HTML file seems too small for large dataset: %d bytes", len(htmlContent))
	}
}

func TestGenerateReport_ContentValidation(t *testing.T) {
	r := fixtureReport()
	r.Timestamp = time.Date(2023, 7, 12, 10, 0, 0, 0, time.UTC)
	htmlContent := generate(t, r)

	for _, want := range []string{
		"2023-07-12T10:00:00Z",      // the report's timestamp
		"Generated on",              // the generation stamp
		`"path": "tables/big.xlsx"`, // a file with only skips
		"Skipped content scan of file: container could not be parsed.", // its skip
		"Secrets scan could not start the scanner",                     // an error
		"CKAN answered slowly",                                         // a warning
	} {
		if !strings.Contains(htmlContent, want) {
			t.Errorf("Generated HTML lacks %q", want)
		}
	}
}

func TestGenerateReport_FilePermissions(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "permissions_test.html")

	if err := NewHTMLFormatter().GenerateReport(&report.Report{}, outputPath); err != nil {
		t.Fatalf("GenerateReport failed: %v", err)
	}

	// Check file permissions
	fileInfo, err := os.Stat(outputPath)
	if err != nil {
		t.Fatalf("Failed to stat generated file: %v", err)
	}

	// File should be readable
	file, err := os.Open(outputPath)
	if err != nil {
		t.Errorf("Generated file is not readable: %v", err)
	}
	defer file.Close()

	// Should be able to read content
	_, err = io.ReadAll(file)
	if err != nil {
		t.Errorf("Failed to read generated file content: %v", err)
	}

	// Verify it's a regular file
	if !fileInfo.Mode().IsRegular() {
		t.Error("Generated file is not a regular file")
	}
}

// Pins the report template's script text only; TestHTMLScriptRuns executes
// it against a DOM stub.
func TestTemplateScript_NoInlineHandlerOrSelectorConcat(t *testing.T) {
	// No inline handler whose value is concatenated with a JS expression.
	if m := regexp.MustCompile(`\bon[a-z]+="[^"]*'\s*\+`).FindString(htmlTemplate); m != "" {
		t.Errorf("inline event handler interpolates a value: %q", m)
	}
	// No attribute selector concatenated from a data value.
	if m := regexp.MustCompile(`\[data-[a-z-]+="'\s*\+`).FindString(htmlTemplate); m != "" {
		t.Errorf("selector is built by concatenating a data value: %q", m)
	}

	// escapeHtml must escape both quote characters (attribute breakout).
	start := strings.Index(htmlTemplate, "function escapeHtml(")
	if start < 0 {
		t.Fatal("function escapeHtml( not found in htmlTemplate")
	}
	end := strings.Index(htmlTemplate[start:], "\n}")
	if end < 0 {
		t.Fatal("end of escapeHtml body not found in htmlTemplate")
	}
	body := htmlTemplate[start : start+end]
	for _, call := range []string{`.replace(/"/g, '&quot;')`, `.replace(/'/g, '&#39;')`} {
		if !strings.Contains(body, call) {
			t.Errorf("escapeHtml body lacks %s", call)
		}
	}
}
