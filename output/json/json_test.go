package json_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	jsonformatter "github.com/eawag-rdm/pc/output/json"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/testkit"
)

// Rewrite the golden with `go test ./output/json -run TestJSONGolden -update`.

// jsonNotes name the known flaws where the golden shows them.
var jsonNotes = []testkit.Note{
	{After: `"files": [`, Contains: `"name": "results.csv"`,
		Text: "two CKAN resources named results.csv have the same name and path; only their order (by FileStore path) tells them apart (plan-output-json.md, open point 1)."},
}

func TestJSONGolden(t *testing.T) {
	f := testkit.Build()
	out, err := jsonformatter.Render(report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	ordered, err := testkit.OrderedJSON(out)
	if err != nil {
		t.Fatal(err)
	}
	testkit.Golden(t, "testdata/report.golden", string(ordered), jsonNotes)
}

func TestJSONEmptyRun(t *testing.T) {
	cet := time.Date(2026, 11, 27, 11, 0, 0, 0, time.FixedZone("CET", 3600))
	r := report.Build(nil, nil, nil, nil, nil, cet)
	out, err := jsonformatter.RenderCompact(r)
	if err != nil {
		t.Fatal(err)
	}
	indented, err := jsonformatter.Render(r)
	if err != nil {
		t.Fatal(err)
	}
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, indented); err != nil {
		t.Fatal(err)
	}
	if compacted.String() != string(out) {
		t.Errorf("Render and RenderCompact differ:\n%s\n%s", compacted.String(), out)
	}
	const want = `{"timestamp":"2026-11-27T10:00:00Z","summary":{"files":0,"files_with_findings":0,"file_findings":0,` +
		`"repository_findings":0,"metadata_findings":0,"files_skipped":0,"files_incomplete":0,"by_priority":[` +
		`{"priority":"must","findings":0},{"priority":"should","findings":0},{"priority":"recommended","findings":0}]},` +
		`"files":[],"repository":{"findings":[],"skipped":[],"incomplete":[]},"metadata":[],"checks":[],"rules":[],` +
		`"pdf_files":[],"errors":[],"warnings":[]}`
	if string(out) != want {
		t.Errorf("got  %s\nwant %s", out, want)
	}
}
