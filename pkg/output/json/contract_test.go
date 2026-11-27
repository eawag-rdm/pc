package json_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/outputtest"
	jsonformatter "github.com/eawag-rdm/pc/pkg/output/json"
)

// The JSON contract as it is today: the goldens pin it, known flaws included,
// before the output model replaces the code that builds it. Rewrite the golden
// with `go test ./pkg/output/json -run TestJSONGolden -update`.

// jsonNotes name today's known flaws where the golden shows them. Each is
// fixed by grouping subjects by identity, not by display name.
var jsonNotes = []outputtest.Note{
	{After: `"scanned": [`, Contains: `"filename": "notes.txt"`,
		Text: "a/notes.txt and b/notes.txt are one entry; their counts are summed."},
	{After: `"scanned": [`, Contains: `"filename": "data.zip \u003e readme.txt"`,
		Text: "the readme.txt members of a/data.zip and b/data.zip are one entry."},
	{After: `"scanned": [`, Contains: `"filename": "data.zip"`,
		Text: "a/data.zip and b/data.zip are one entry; their counts are summed."},
	{After: `"scanned": [`, Contains: `"filename": "results.csv"`,
		Text: "two CKAN resources named results.csv are one entry."},
	{After: `"skipped": [`, Contains: `"filename": "repository"`,
		Text: "a file named repository and the repository itself share the filename \"repository\"; only path tells them apart."},
	{After: `"details_subject_focused": [`, Contains: `"subject": "data.zip"`,
		Text: "the two data.zip archives are one subject with the path of the last one seen."},
	{After: `"details_subject_focused": [`, Contains: `"subject": "notes.txt"`,
		Text: "a/notes.txt and b/notes.txt are one subject with the path of the last one seen."},
	{After: `"details_subject_focused": [`, Contains: `"subject": "readme.txt"`,
		Text: "the readme.txt members of a/data.zip and b/data.zip are one subject with the container path of the last one seen."},
	{After: `"details_subject_focused": [`, Contains: `"subject": "repository"`,
		Text: "the file named repository and the repository are one subject; its path is the last one seen (here the repository's, empty)."},
	{After: `"details_subject_focused": [`, Contains: `"subject": "results.csv"`,
		Text: "two CKAN resources named results.csv are one subject with the path of the last one seen."},
	{After: `"rule": "keywords",`, Contains: `"subject": "notes.txt"`,
		Text: "rule subjects are merged by display name as in the subject view: notes.txt, readme.txt (two archives) and results.csv each count 2 under the path of the last one seen."},
	{After: `"rule": "names",`, Contains: `"subject": "data.zip"`,
		Text: "the two data.zip archives are one rule subject; the file named repository is the subject \"repository\" with an empty path."},
}

func fixtureJSON(t *testing.T) string {
	t.Helper()
	f := outputtest.Build()
	out, err := jsonformatter.NewJSONFormatter().FormatResults("/scan", "LocalCollector", f.Messages, f.TotalFiles, f.PDFFiles, f.Diagnostics)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestJSONGolden pins the CLI's JSON document for the fixture, arrays sorted
// canonically and the timestamp masked.
func TestJSONGolden(t *testing.T) {
	canon, err := outputtest.CanonicalJSON([]byte(fixtureJSON(t)))
	if err != nil {
		t.Fatal(err)
	}
	outputtest.Golden(t, "testdata/report.golden", string(canon), jsonNotes)
}

// TestJSONSchema pins every key path of the document with its JSON type. A
// key that only some elements carry is marked omitempty.
func TestJSONSchema(t *testing.T) {
	var doc any
	if err := json.Unmarshal([]byte(fixtureJSON(t)), &doc); err != nil {
		t.Fatal(err)
	}
	s := schema{types: map[string]map[string]bool{}, objects: map[string]int{}, present: map[string]int{}}
	s.walk("", doc)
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
		".details_check_focused: array",
		".details_check_focused[].checkname: string",
		".details_check_focused[].issues: array",
		".details_check_focused[].issues[].archive_name: string (omitempty)",
		".details_check_focused[].issues[].message: string",
		".details_check_focused[].issues[].path: string",
		".details_check_focused[].issues[].subject: string",
		".details_check_focused[].issues[]: object",
		".details_check_focused[]: object",
		".details_metadata: array",
		".details_metadata[].issues: array",
		".details_metadata[].issues[].checkname: string",
		".details_metadata[].issues[].message: string",
		".details_metadata[].issues[]: object",
		".details_metadata[].kind: string",
		".details_metadata[].name: string",
		".details_metadata[]: object",
		".details_rule_focused: array",
		".details_rule_focused[].checkname: string",
		".details_rule_focused[].issue_count: number",
		".details_rule_focused[].rule: string",
		".details_rule_focused[].subjects: array",
		".details_rule_focused[].subjects[].archive_name: string (omitempty)",
		".details_rule_focused[].subjects[].issue_count: number",
		".details_rule_focused[].subjects[].path: string",
		".details_rule_focused[].subjects[].subject: string",
		".details_rule_focused[].subjects[]: object",
		".details_rule_focused[]: object",
		".details_subject_focused: array",
		".details_subject_focused[].archive_name: string (omitempty)",
		".details_subject_focused[].issues: array",
		".details_subject_focused[].issues[].checkname: string",
		".details_subject_focused[].issues[].message: string",
		".details_subject_focused[].issues[]: object",
		".details_subject_focused[].path: string",
		".details_subject_focused[].subject: string",
		".details_subject_focused[]: object",
		".errors: array",
		".errors[].level: string",
		".errors[].message: string",
		".errors[].subject: string (omitempty)",
		".errors[].timestamp: string",
		".errors[]: object",
		".pdf_files: array",
		".pdf_files[]: string",
		".scanned: array",
		".scanned[].filename: string",
		".scanned[].issues: array",
		".scanned[].issues[].checkname: string",
		".scanned[].issues[].issue_count: number",
		".scanned[].issues[]: object",
		".scanned[]: object",
		".skipped: array",
		".skipped[].checkname: string",
		".skipped[].filename: string",
		".skipped[].path: string",
		".skipped[].reason: string",
		".skipped[]: object",
		".timestamp: string",
		".warnings: array",
		".warnings[].level: string",
		".warnings[].message: string",
		".warnings[].subject: string (omitempty)",
		".warnings[].timestamp: string",
		".warnings[]: object",
	}
	if !slices.Equal(got, want) {
		t.Errorf("schema changed:\n got: %s\nwant: %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
	}
}

// TestJSONEmptyArraysNotNull pins that a run with nothing in it serializes
// every array as [], never null - including a nil PDF list and nil
// diagnostics, which is what both frontends pass for an empty run.
func TestJSONEmptyArraysNotNull(t *testing.T) {
	out, err := jsonformatter.NewJSONFormatter().FormatResults("", "", nil, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"scanned", "skipped", "details_subject_focused", "details_check_focused", "details_rule_focused", "details_metadata", "pdf_files", "errors", "warnings"} {
		if got := string(doc[key]); got != "[]" {
			t.Errorf("%s = %s, want []", key, got)
		}
	}
	if len(doc) != 10 {
		t.Errorf("empty document has %d keys, want 10 (the nine arrays and timestamp)", len(doc))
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
