package html

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/outputtest"
)

// generate writes the page for r into a temporary file and returns it.
func generate(t *testing.T, r *report.Report) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "report.html")
	if err := New().GenerateReport(r, path); err != nil {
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
	return report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, time.Time{})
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
	if err := New().GenerateReport(&report.Report{}, "/dev/null/report.html"); err == nil {
		t.Error("Expected error for invalid output path, but got none")
	}
}

func TestGenerateReport_DirectoryCreation(t *testing.T) {
	// Create nested directory path that doesn't exist yet
	outputPath := filepath.Join(t.TempDir(), "reports", "2023", "test_report.html")

	if err := New().GenerateReport(&report.Report{}, outputPath); err != nil {
		t.Fatalf("GenerateReport failed to create nested directories: %v", err)
	}
	if _, err := os.Stat(outputPath); os.IsNotExist(err) {
		t.Fatal("HTML report file was not created in nested directory")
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
