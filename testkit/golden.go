package testkit

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files instead of comparing against them")

// Note names a known flaw in a golden. It is written as its own line, Prefix
// first, before the first line containing Contains that follows the first
// line containing After (After "" means from the top).
type Note struct {
	After, Contains, Text string
}

// Prefix starts every note line in a golden.
const Prefix = ">>> KNOWN FLAW: "

// Annotate inserts the notes into text. A note whose line is not found is an
// error, but that catches a fix only when it removes the anchored line.
func Annotate(text string, notes []Note) (string, error) {
	lines := strings.Split(text, "\n")
	insert := make(map[int][]string)
	for _, n := range notes {
		at := -1
		started := n.After == ""
		for i, line := range lines {
			if !started {
				started = strings.Contains(line, n.After)
				continue
			}
			if strings.Contains(line, n.Contains) {
				at = i
				break
			}
		}
		if at < 0 {
			return "", fmt.Errorf("note %q: no line containing %q after %q", n.Text, n.Contains, n.After)
		}
		insert[at] = append(insert[at], Prefix+n.Text)
	}
	var out []string
	for i, line := range lines {
		out = append(out, insert[i]...)
		out = append(out, line)
	}
	return strings.Join(out, "\n"), nil
}

// Golden compares got with the file at path, or rewrites the file under
// -update. The notes are inserted first, so the file carries them.
func Golden(t *testing.T, path, got string, notes []Note) {
	t.Helper()
	got, err := Annotate(got, notes)
	if err != nil {
		t.Fatal(err)
	}
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update to create it): %v", err)
	}
	if got == string(want) {
		return
	}
	gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := 0; i < max(len(gl), len(wl)); i++ {
		var g, w string
		if i < len(gl) {
			g = gl[i]
		}
		if i < len(wl) {
			w = wl[i]
		}
		if g != w {
			t.Fatalf("%s differs at line %d (run with -update to accept):\n got: %q\nwant: %q", path, i+1, g, w)
		}
	}
	t.Fatalf("%s differs", path)
}

// jsonNode is a parsed JSON value that keeps the key order of its objects.
type jsonNode struct {
	keys   []string
	vals   []*jsonNode
	elems  []*jsonNode
	scalar json.RawMessage
	kind   byte // '{', '[' or 0 for a scalar
}

// OrderedJSON returns data indented, in its own order, with the top-level
// "timestamp" masked: the stable form of a document whose order is fixed by
// the code (the report document).
func OrderedJSON(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	root, err := parseJSON(dec)
	if err != nil {
		return nil, err
	}
	maskTimestamp(root)
	var buf bytes.Buffer
	writeJSON(&buf, root, "")
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func maskTimestamp(root *jsonNode) {
	if root.kind == '{' {
		for i, k := range root.keys {
			if k == "timestamp" {
				root.vals[i] = &jsonNode{scalar: json.RawMessage(`"<masked>"`)}
			}
		}
	}
}

func parseJSON(dec *json.Decoder) (*jsonNode, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		n := &jsonNode{kind: '{'}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := parseJSON(dec)
			if err != nil {
				return nil, err
			}
			n.keys = append(n.keys, kt.(string))
			n.vals = append(n.vals, v)
		}
		_, err := dec.Token()
		return n, err
	case json.Delim('['):
		n := &jsonNode{kind: '[', elems: []*jsonNode{}}
		for dec.More() {
			v, err := parseJSON(dec)
			if err != nil {
				return nil, err
			}
			n.elems = append(n.elems, v)
		}
		_, err := dec.Token()
		return n, err
	}
	raw, err := json.Marshal(tok)
	return &jsonNode{scalar: raw}, err
}

// write renders n indented.
func writeJSON(buf *bytes.Buffer, n *jsonNode, indent string) {
	nl := func(ind string) {
		buf.WriteByte('\n')
		buf.WriteString(ind)
	}
	inner := indent + "  "
	switch n.kind {
	case '{':
		if len(n.keys) == 0 {
			buf.WriteString("{}")
			return
		}
		buf.WriteByte('{')
		for i, k := range n.keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			nl(inner)
			key, _ := json.Marshal(k)
			buf.Write(key)
			buf.WriteString(": ")
			writeJSON(buf, n.vals[i], inner)
		}
		nl(indent)
		buf.WriteByte('}')
	case '[':
		if len(n.elems) == 0 {
			buf.WriteString("[]")
			return
		}
		buf.WriteByte('[')
		for i, e := range n.elems {
			if i > 0 {
				buf.WriteByte(',')
			}
			nl(inner)
			writeJSON(buf, e, inner)
		}
		nl(indent)
		buf.WriteByte(']')
	default:
		buf.Write(n.scalar)
	}
}
