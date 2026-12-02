package html

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"time"

	"github.com/eawag-rdm/pc/model"
	jsonformatter "github.com/eawag-rdm/pc/output/json"
	"github.com/eawag-rdm/pc/output/report"
)

// Formatter handles generation of static HTML reports
type Formatter struct{}

// New creates a new HTML formatter instance
func New() *Formatter {
	return &Formatter{}
}

// GenerateReport writes r as a static HTML file: the page embeds r's JSON
// document (the one -json prints) and its JavaScript renders it.
func (h *Formatter) GenerateReport(r *report.Report, outputPath string) error {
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

	tmpl := template.Must(template.New("report").Funcs(template.FuncMap{"priorities": priorities}).Parse(htmlTemplate))

	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create HTML file: %w", err)
	}
	defer file.Close()

	if err := tmpl.Execute(file, templateData); err != nil {
		return fmt.Errorf("failed to execute template: %w", err)
	}

	return nil
}

// priorities is the levels, most urgent first, with their labels, as a JSON
// list for the page to show the document's priority names by.
func priorities() (template.JS, error) {
	type level struct {
		Priority string `json:"priority"`
		Label    string `json:"label"`
	}
	levels := make([]level, 0, len(model.Priorities()))
	for _, p := range model.Priorities() {
		levels = append(levels, level{p.String(), p.Label()})
	}
	out, err := json.Marshal(levels)
	return template.JS(out), err
}

// htmlTemplate is the page: a file list beside a panel with what pc found in
// the selected file, and the other views below. Nothing loads from the network.
// Not named *.html: .gitignore and .dockerignore exclude those.
//
//go:embed report.gohtml
var htmlTemplate string
