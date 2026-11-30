package plain

import (
	"testing"
	"time"

	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/outputtest"
)

// The plain output for the shared fixture. Rewrite the golden with
// `go test ./output/plain -run TestPlainGolden -update`.

// plainNotes name today's known flaws where the golden shows them.
var plainNotes = []outputtest.Note{
	{Contains: "📄 results.csv (1 issue)",
		Text: "two CKAN resources named results.csv have the same label; only the order tells them apart."},
}

// TestPlainGolden pins the plain output for the fixture. The report's order
// is fixed, so the output is compared as it is.
func TestPlainGolden(t *testing.T) {
	f := outputtest.Build()
	r := report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, time.Time{})
	out := New().FormatResults("/scan", r)
	outputtest.Golden(t, "testdata/report.golden", out, plainNotes)
}
