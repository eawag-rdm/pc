package json_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/model"
	jsonformatter "github.com/eawag-rdm/pc/output/json"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/outputtest"
)

// The JSON contract: the goldens pin the report document for the fixture.
// Rewrite the golden with `go test ./output/json -run TestJSONGolden -update`.

// jsonNotes name the known flaws where the golden shows them.
var jsonNotes = []outputtest.Note{
	{After: `"files": [`, Contains: `"name": "results.csv"`,
		Text: "two CKAN resources named results.csv have the same name and path; only their order (by FileStore path) tells them apart (plan-output-json.md, open point 1)."},
}

var now = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

func fixtureJSON(t *testing.T) []byte {
	t.Helper()
	f := outputtest.Build()
	out, err := jsonformatter.Render(report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, now))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestJSONGolden pins the CLI's JSON document for the fixture, in its own
// order, the timestamp masked.
func TestJSONGolden(t *testing.T) {
	ordered, err := outputtest.OrderedJSON(fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	outputtest.Golden(t, "testdata/report.golden", string(ordered), jsonNotes)
}

// TestRenderCompact pins that the compact form is the same document.
func TestRenderCompact(t *testing.T) {
	f := outputtest.Build()
	compact, err := jsonformatter.RenderCompact(report.Build(f.Messages, f.Diagnostics, f.Files, f.PDFs, f.Rules, now))
	if err != nil {
		t.Fatal(err)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, compact, "", "  "); err != nil {
		t.Fatal(err)
	}
	if indented.String() != string(fixtureJSON(t)) {
		t.Errorf("compact and indented documents differ")
	}
	if bytes.ContainsAny(compact, "\n") {
		t.Errorf("compact document is indented")
	}
}

// TestJSONSchema pins every key path of the document with its JSON type. A
// key that only some elements carry is marked omitempty. Beside the fixture,
// a part scan and a repository note without a check.
func TestJSONSchema(t *testing.T) {
	file := model.File{Path: "/scan/a.tar", Name: "a.tar", RelPath: "a.tar", DisplayName: "a.tar"}
	notes := []model.Message{model.NewWarning(file, model.NameChecks, model.Cause{Reason: model.ReasonListStopped}),
		model.NewSkip(model.Repository{}, model.AllChecks, model.Cause{Reason: model.ReasonNoFiles})}
	extra, err := jsonformatter.Render(report.Build(notes, nil, []model.File{file}, nil, nil, now))
	if err != nil {
		t.Fatal(err)
	}
	s := schema{types: map[string]map[string]bool{}, objects: map[string]int{}, present: map[string]int{}}
	for _, raw := range [][]byte{fixtureJSON(t), extra} {
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		s.walk("", doc)
	}
	var got []string
	for path, types := range s.types {
		var names []string
		for name := range types {
			names = append(names, name)
		}
		slices.Sort(names)
		line := path + ": " + strings.Join(names, "|")
		if n, isKey := s.present[path]; isKey && n < s.objects[path[:strings.LastIndex(path, ".")]] {
			line += " (omitempty)"
		}
		got = append(got, line)
	}
	slices.Sort(got)
	want := []string{
		".checks: array",
		".checks[].check: string",
		".checks[].findings: number",
		".checks[]: object",
		".errors: array",
		".errors[].message: string",
		".errors[].name: string (omitempty)",
		".errors[].path: string (omitempty)",
		".errors[].timestamp: string",
		".errors[]: object",
		".files: array",
		".files[].archive: string (omitempty)",
		".files[].findings: array",
		".files[].findings[].check: string",
		".files[].findings[].message: string",
		".files[].findings[].priority: string",
		".files[].findings[].rules: array",
		".files[].findings[].rules[]: string",
		".files[].findings[]: object",
		".files[].incomplete: array",
		".files[].incomplete[].check: string (omitempty)",
		".files[].incomplete[].reason: string",
		".files[].incomplete[].type: string",
		".files[].incomplete[]: object",
		".files[].name: string",
		".files[].path: string",
		".files[].skipped: array",
		".files[].skipped[].check: string (omitempty)",
		".files[].skipped[].reason: string",
		".files[].skipped[].type: string",
		".files[].skipped[]: object",
		".files[]: object",
		".metadata: array",
		".metadata[].findings: array",
		".metadata[].findings[].check: string",
		".metadata[].findings[].message: string",
		".metadata[].findings[].priority: string",
		".metadata[].findings[]: object",
		".metadata[].kind: string",
		".metadata[].name: string",
		".metadata[]: object",
		".pdf_files: array",
		".pdf_files[].archive: string (omitempty)",
		".pdf_files[].name: string",
		".pdf_files[].path: string",
		".pdf_files[]: object",
		".repository.findings: array",
		".repository.findings[].check: string",
		".repository.findings[].message: string",
		".repository.findings[].priority: string",
		".repository.findings[].rules: array",
		".repository.findings[].rules[]: string",
		".repository.findings[]: object",
		".repository.incomplete: array",
		".repository.skipped: array",
		".repository.skipped[].check: string (omitempty)",
		".repository.skipped[].reason: string",
		".repository.skipped[].type: string",
		".repository.skipped[]: object",
		".repository: object",
		".rules: array",
		".rules[].check: string",
		".rules[].findings: number",
		".rules[].message: string (omitempty)",
		".rules[].priority: string",
		".rules[].rule: string",
		".rules[]: object",
		".summary.by_priority: array",
		".summary.by_priority[].findings: number",
		".summary.by_priority[].priority: string",
		".summary.by_priority[]: object",
		".summary.file_findings: number",
		".summary.files: number",
		".summary.files_incomplete: number",
		".summary.files_skipped: number",
		".summary.files_with_findings: number",
		".summary.metadata_findings: number",
		".summary.repository_findings: number",
		".summary: object",
		".timestamp: string",
		".warnings: array",
		".warnings[].message: string",
		".warnings[].name: string (omitempty)",
		".warnings[].path: string (omitempty)",
		".warnings[].timestamp: string",
		".warnings[]: object",
	}
	if !slices.Equal(got, want) {
		t.Errorf("schema changed:\n got: %s\nwant: %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
	}
}

// TestJSONEmptyArraysNotNull pins that a run with nothing in it serializes every list as [],
// never null, and leaves out the omitempty keys.
func TestJSONEmptyArraysNotNull(t *testing.T) {
	out, err := jsonformatter.Render(report.Build(nil, nil, nil, nil, nil, now))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"files", "metadata", "checks", "rules", "pdf_files", "errors", "warnings"} {
		if got := string(doc[key]); got != "[]" {
			t.Errorf("%s = %s, want []", key, got)
		}
	}
	var repo map[string]json.RawMessage
	if err := json.Unmarshal(doc["repository"], &repo); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"findings", "skipped", "incomplete"} {
		if got := string(repo[key]); got != "[]" {
			t.Errorf("repository.%s = %s, want []", key, got)
		}
	}
	if len(doc) != 10 {
		t.Errorf("empty document has %d keys, want 10", len(doc))
	}
	// The summary lists every level, most urgent first, even with nothing to
	// count.
	var summary map[string]json.RawMessage
	if err := json.Unmarshal(doc["summary"], &summary); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := json.Compact(&got, summary["by_priority"]); err != nil {
		t.Fatal(err)
	}
	if got, want := got.String(), `[{"priority":"must","findings":0},{"priority":"should","findings":0},{"priority":"recommended","findings":0}]`; got != want {
		t.Errorf("summary.by_priority = %s, want %s", got, want)
	}
}

// TestJSONEmptyFileLists pins [] for a file's empty findings and skips, and
// that a finding without rules leaves the key out and has the default
// priority.
func TestJSONEmptyFileLists(t *testing.T) {
	file := model.File{Path: "/scan/a.txt", Name: "a.txt", RelPath: "a.txt", DisplayName: "a.txt"}
	msgs := []model.Message{{Source: file, TestName: "IsValidName", Content: "bad"}}
	out, err := jsonformatter.RenderCompact(report.Build(msgs, nil, []model.File{file}, nil, nil, now))
	if err != nil {
		t.Fatal(err)
	}
	if want := `"files":[{"name":"a.txt","path":"a.txt","findings":[{"check":"IsValidName","priority":"should","message":"bad"}],"skipped":[],"incomplete":[]}]`; !bytes.Contains(out, []byte(want)) {
		t.Errorf("got %s, want it to contain %s", out, want)
	}
}

// schema collects the key paths of a decoded document.
type schema struct {
	types   map[string]map[string]bool // path -> JSON types seen
	objects map[string]int             // path of an object -> how many there are
	present map[string]int             // path of a key -> how many objects carry it
}

func (s schema) walk(path string, v any) {
	add := func(kind string) {
		if s.types[path] == nil {
			s.types[path] = map[string]bool{}
		}
		s.types[path][kind] = true
	}
	switch v := v.(type) {
	case map[string]any:
		if path != "" {
			add("object")
		}
		s.objects[path]++
		for k, val := range v {
			s.present[path+"."+k]++
			s.walk(path+"."+k, val)
		}
	case []any:
		add("array")
		for _, e := range v {
			s.walk(path+"[]", e)
		}
	case string:
		add("string")
	case float64:
		add("number")
	case bool:
		add("bool")
	case nil:
		add("null")
	default:
		panic(fmt.Sprintf("unexpected JSON value %T", v))
	}
}
