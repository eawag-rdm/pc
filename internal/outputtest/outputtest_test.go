package outputtest

import (
	"strings"
	"testing"
)

// TestCanonicalJSON pins the canonical form: key order kept, arrays sorted at
// every depth except the ordered ones, only the top-level timestamp masked, and strings written the
// way encoding/json writes them (so ">" becomes \u003e, as in the formatter).
func TestCanonicalJSON(t *testing.T) {
	in := `{"timestamp":"2026-01-01T00:00:00Z","b":[3,1,2],"a":[{"z":"b>c","timestamp":"kept"},{"z":"a","y":[]}],"e":{},"pdf_files":["b","a"]}`
	got, err := CanonicalJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "timestamp": "<masked>",
  "b": [
    1,
    2,
    3
  ],
  "a": [
    {
      "z": "a",
      "y": []
    },
    {
      "z": "b\u003ec",
      "timestamp": "kept"
    }
  ],
  "e": {},
  "pdf_files": [
    "b",
    "a"
  ]
}
`
	if string(got) != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestOrderedJSON pins the ordered form: indented, every array in its own
// order, only the top-level timestamp masked.
func TestOrderedJSON(t *testing.T) {
	in := `{"timestamp":"2026-01-01T00:00:00Z","b":[3,1,2],"a":{"timestamp":"kept","z":"b>c"}}`
	got, err := OrderedJSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "timestamp": "<masked>",
  "b": [
    3,
    1,
    2
  ],
  "a": {
    "timestamp": "kept",
    "z": "b\u003ec"
  }
}
`
	if string(got) != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestAnnotate pins where a note goes, and that a note whose line is gone is
// an error rather than silently dropped.
func TestAnnotate(t *testing.T) {
	text := "x\nsection\nx\ny"
	got, err := Annotate(text, []Note{{After: "section", Contains: "x", Text: "n"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "x\nsection\n" + Prefix + "n\nx\ny"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if _, err := Annotate(text, []Note{{After: "section", Contains: "missing", Text: "n"}}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("a note without its line: err = %v, want an error naming it", err)
	}
}
