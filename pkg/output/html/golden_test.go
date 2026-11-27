package html

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/outputtest"
	jsonformatter "github.com/eawag-rdm/pc/pkg/output/json"
)

// The HTML report as it is today, checked without running its JavaScript:
// what the template is handed, and the lookup the page keys subjects on.

// TestHTMLGolden generates the report for the fixture and pins: the JSON
// embedded verbatim, the title, and the generation stamp's format.
func TestHTMLGolden(t *testing.T) {
	f := outputtest.Build()
	jsonData, err := jsonformatter.NewJSONFormatter().FormatResults("/scan", "LocalCollector", f.Messages, f.TotalFiles(), jsonformatter.PDFNames(f.PDFs), f.Diagnostics)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := NewHTMLFormatter().GenerateReport(jsonData, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)

	const open, end = "const scanData = ", ";\n"
	start := strings.Index(page, open)
	if start < 0 {
		t.Fatal("no scanData in the page")
	}
	embedded := page[start+len(open):]
	stop := strings.Index(embedded, end)
	if stop < 0 {
		t.Fatalf("scanData is not followed by %q", end)
	}
	embedded = embedded[:stop]
	if embedded != jsonData {
		t.Errorf("the page does not embed the JSON verbatim:\n%s", embedded)
	}
	for _, want := range []string{
		"<title>Package Checker Scanner Report</title>",
		"<h1>Package Checker Scanner Report</h1>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	stamp := regexp.MustCompile(`Generated on (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)</div>`)
	if !stamp.MatchString(page) {
		t.Error("page lacks the \"Generated on YYYY-MM-DD hh:mm:ss\" stamp")
	}
	// KNOWN FLAW: the page keys a subject on `subject` alone, so the top-level
	// readme.txt and the data.zip member of that name open the same item.
	if !strings.Contains(htmlTemplate, "find(s => s.subject === itemId)") {
		t.Error("the template no longer looks subjects up by `subject`: review the known flaw noted here")
	}
}
