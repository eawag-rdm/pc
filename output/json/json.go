package json

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/eawag-rdm/pc/output/report"
)

// document is the JSON document: the report's own fields (see their tags)
// after the timestamp in UTC. docs/content/docs/output.md documents the shape.
type document struct {
	Timestamp string `json:"timestamp"`
	*report.Report
}

// Render writes r as the indented JSON document (the CLI's -json).
func Render(r *report.Report) ([]byte, error) {
	out, err := json.MarshalIndent(document{r.Timestamp.UTC().Format(time.RFC3339), r}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON: %w", err)
	}
	return out, nil
}

// RenderCompact writes r as the same document without indentation (the
// server's response body).
func RenderCompact(r *report.Report) ([]byte, error) {
	out, err := json.Marshal(document{r.Timestamp.UTC().Format(time.RFC3339), r})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON: %w", err)
	}
	return out, nil
}
