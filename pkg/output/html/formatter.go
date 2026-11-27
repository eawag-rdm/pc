package html

import (
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"time"

	jsonformatter "github.com/eawag-rdm/pc/pkg/output/json"
	"github.com/eawag-rdm/pc/pkg/output/report"
)

// HTMLFormatter handles generation of static HTML reports
type HTMLFormatter struct{}

// NewHTMLFormatter creates a new HTML formatter instance
func NewHTMLFormatter() *HTMLFormatter {
	return &HTMLFormatter{}
}

// GenerateReport writes r as a static HTML file: the page embeds r's JSON
// document (the one -json prints) and its JavaScript renders it.
func (h *HTMLFormatter) GenerateReport(r *report.Report, outputPath string) error {
	data, err := jsonformatter.Render(r)
	if err != nil {
		return err
	}

	templateData := struct {
		JSONData    template.JS
		GeneratedAt string
		Title       string
	}{
		// encoding/json escapes <, > and & (and U+2028/U+2029), so no text
		// in the document can close the script element or break the literal.
		JSONData:    template.JS(data),
		GeneratedAt: time.Now().Format("2006-01-02 15:04:05"),
		Title:       "Package Checker Scanner Report",
	}

	// Create the HTML template
	tmpl := template.Must(template.New("report").Parse(htmlTemplate))

	// Ensure output directory exists
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	// Create the output file
	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create HTML file: %w", err)
	}
	defer file.Close()

	// Execute the template
	if err := tmpl.Execute(file, templateData); err != nil {
		return fmt.Errorf("failed to execute template: %w", err)
	}

	return nil
}

// htmlTemplate is the page: the report's files as a list beside a panel that
// shows what pc found in the selected one, with the other views (checks,
// rules, metadata, skips, PDFs, warnings, errors) below. Its script draws the
// whole page at load; nothing is animated and nothing is loaded from the
// network. The file is not named *.html because .gitignore and .dockerignore
// exclude those.
//
//go:embed report.gohtml
var htmlTemplate string
