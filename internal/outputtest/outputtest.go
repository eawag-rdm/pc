// Package outputtest holds what the output goldens share: one fixture message
// set, a canonical form for the legacy map-ordered JSON, an ordered form for
// the report document, and the golden file helper. Only _test.go files import
// it.
//
// The goldens pin TODAY's output, known flaws included; each flaw is named in
// the golden by a Note, so the diff that fixes one shows the note going with
// the lines it explained.
package outputtest

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/structs"
)

var update = flag.Bool("update", false, "rewrite the golden files instead of comparing against them")

// Fixture is one run's output as the frontends receive it.
type Fixture struct {
	Messages    []structs.Message
	Diagnostics []structs.Diagnostic
	// Files is the collected file list the messages refer to: TotalFiles()
	// files plus the directory entries the local collector lists beside them.
	Files []structs.File
	// PDFs is the run's PDF list: a top-level file and an archive member.
	PDFs []structs.File
	// RuleMessages is the rules' messages by rule name, as the compiled plan
	// gives them: every rule of the fixture but "secrets" has one.
	RuleMessages map[string]string
}

// TotalFiles is the number of collected files without directories, the count
// the legacy outputs are handed.
func (f Fixture) TotalFiles() int {
	n := 0
	for _, file := range f.Files {
		if !file.IsDir {
			n++
		}
	}
	return n
}

// The fixture's files. Local files live under /scan, CKAN resources under
// /store; base names repeat on purpose.
var (
	notesA     = local("a/notes.txt")
	notesB     = local("b/notes.txt")
	zipA       = local("a/data.zip")
	zipB       = local("b/data.zip")
	repoFile   = local("repository")
	readmeTop  = local("readme.txt")
	bigXLSX    = local("tables/big.xlsx")
	resultsOne = ckan("/store/resources/abc/def/0123456789", "results.csv")
	resultsTwo = ckan("/store/resources/fed/cba/9876543210", "results.csv")
	manualPDF  = local("manual.pdf")
	license    = local("LICENSE")
	cleanCSV   = local("tables/clean.csv")
)

func dir(rel string) structs.File {
	f := local(rel)
	f.IsDir = true
	return f
}

func local(rel string) structs.File {
	name := filepath.Base(rel)
	return structs.File{
		Path:        "/scan/" + rel,
		Name:        name,
		RelPath:     rel,
		DisplayName: name,
		Suffix:      filepath.Ext(name),
		IsArchive:   filepath.Ext(name) == ".zip",
	}
}

func ckan(path, name string) structs.File {
	return structs.File{Path: path, Name: name, RelPath: name, DisplayName: name, Suffix: filepath.Ext(name)}
}

func finding(src structs.Source, check, content string, rules ...string) structs.Message {
	return structs.Message{Content: content, Source: src, TestName: check, Rules: rules}
}

func skip(src structs.Source, check, reason string, transient bool) structs.Message {
	m := structs.Skip(src, reason)
	m.TestName = check
	m.Transient = transient
	return m
}

// Build returns the fixture. It covers: one base name in two folders
// (notes.txt), two same-named archives with a same-named member (data.zip >
// readme.txt) and a top-level file of the member's name, two same-named CKAN
// resources (results.csv), a file named "repository" beside the repository,
// archive members, metadata, skips, rules and diagnostics; and for the secrets
// scan: one file with both a content-scan and a secrets-scan acknowledgement,
// the repository-level size skip, and a secrets finding on an archive member.
// Messages are in a fixed order, so the one order-dependent value today (the
// path a merged subject keeps) is fixed.
func Build() Fixture {
	md := &metadata.Metadata{}
	md.Entity("package", "pkg-one").Field("author", nil, metadata.Required())
	md.Entity("resource", "results.csv").Field("restricted_level", []string{"private"}, metadata.Required(), metadata.Equals("public"))
	msgs := metadata.RunChecks(md)

	repo := structs.Repository{}
	readmeA := structs.NewMember(zipA, "readme.txt", 10)
	readmeB := structs.NewMember(zipB, "readme.txt", 12)
	envB := structs.NewMember(zipB, "config/.env", 40)
	secretA := structs.NewMember(zipA, "secret.txt", 8)

	msgs = append(msgs,
		finding(notesA, "IsFreeOfKeywords", "Found keyword 'password' in line 3", "keywords"),
		finding(notesA, "IsValidName", "File name 'notes.txt' does not follow the naming convention", "names"),
		finding(notesB, "IsFreeOfKeywords", "Found keyword 'secret' in line 7", "keywords"),
		finding(zipA, "IsValidName", "File name 'data.zip' is too generic", "names"),
		finding(zipB, "IsValidName", "File name 'data.zip' is too generic", "names"),
		finding(readmeA, "IsFreeOfKeywords", "Found keyword 'password' in line 1", "keywords"),
		finding(readmeB, "IsFreeOfKeywords", "Found keyword 'token' in line 2", "keywords", "keywords-strict"),
		finding(readmeTop, "IsFreeOfKeywords", "Found keyword 'todo' in line 5", "keywords"),
		finding(envB, "IsFreeOfSecrets", "Possible secret(s) detected: generic-api-key (line 1)", "secrets"),
		finding(resultsOne, "IsFreeOfKeywords", "Found keyword 'confidential' in line 4", "keywords"),
		finding(resultsTwo, "IsFreeOfKeywords", "Found keyword 'internal' in line 9", "keywords"),
		finding(repoFile, "IsValidName", "File name 'repository' has no extension", "names"),
		finding(repo, "HasReadme", "No ReadMe file found in the package.", "readme"),

		skip(bigXLSX, "IsFreeOfKeywords", "Skipped content scan of file: container could not be parsed.", false),
		skip(bigXLSX, "IsFreeOfSecrets", "Skipped secrets scan of file: container could not be parsed.", false),
		skip(repo, "IsFreeOfSecrets", "Skipped secrets scan of 1 file(s): file size exceeds maximum (1000 bytes).", false),
		skip(secretA, "IsFreeOfKeywords", "Skipped content scan of archive member: member is encrypted.", false),
		skip(notesB, "IsFreeOfKeywords", "Skipped content scan of file: file could not be read.", true),
		skip(repoFile, "IsFreeOfKeywords", "Binary file detected", false),
	)

	return Fixture{
		Messages: msgs,
		Diagnostics: []structs.Diagnostic{
			{Level: structs.DiagError, Message: "open /store/resources/abc/def/0123456789: permission denied", Timestamp: "2026-11-26T10:00:00Z", Subject: "results.csv", File: &resultsOne},
			{Level: structs.DiagError, Message: "Secrets scan could not start the scanner", Timestamp: "2026-11-26T10:00:00Z"},
			{Level: structs.DiagWarning, Message: "a/notes.txt: invalid UTF-8, scanned as binary", Timestamp: "2026-11-26T10:00:01Z", Subject: "notes.txt", File: &notesA},
			{Level: structs.DiagWarning, Message: "b/notes.txt: invalid UTF-8, scanned as binary", Timestamp: "2026-11-26T10:00:02Z", Subject: "notes.txt", File: &notesB},
			{Level: structs.DiagWarning, Message: "CKAN answered slowly", Timestamp: "2026-11-26T10:00:03Z"},
			{Level: structs.DiagInfo, Message: "PDF pool started", Timestamp: "2026-11-26T10:00:04Z"},
		},
		Files: []structs.File{
			dir("a"), notesA, zipA, dir("b"), notesB, zipB, repoFile, readmeTop,
			dir("tables"), bigXLSX, cleanCSV, manualPDF, license, resultsOne, resultsTwo,
		},
		PDFs: []structs.File{manualPDF, structs.NewMember(zipA, "docs/guide.pdf", 100)},
		RuleMessages: map[string]string{
			"keywords":        "Sensitive words were found. Remove or anonymise them before you publish.",
			"keywords-strict": "These words must never appear in a published file.",
			"names":           "Use descriptive file names, e.g. 2024_lake_temperature.csv instead of data.csv.",
			"readme":          "Every package needs a readme at the top level that explains its files.",
		},
	}
}

// Note names a known flaw in a golden. It is written as its own line, Prefix
// first, before the first line containing Contains that follows the first
// line containing After (After "" means from the top).
type Note struct {
	After, Contains, Text string
}

// Prefix starts every note line in a golden.
const Prefix = ">>> KNOWN FLAW: "

// Annotate inserts the notes into text. A note whose line is not found is an
// error, but that catches a fix only when it removes the anchored line; after a
// grouping fix, review the KNOWN FLAW notes by hand.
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
	if *update {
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

// node is a parsed JSON value that keeps the key order of its objects.
type node struct {
	keys   []string
	vals   []*node
	elems  []*node
	scalar json.RawMessage
	kind   byte // '{', '[' or 0 for a scalar
}

// CanonicalJSON returns data indented, with every array except those in
// ordered sorted by the compact form of its (canonical) elements and the
// top-level "timestamp" masked. Object key order is kept: it is part of today's
// bytes. Today's other arrays are filled in map order, so this is the only
// stable form of them.
func CanonicalJSON(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	root, err := parse(dec)
	if err != nil {
		return nil, err
	}
	maskTimestamp(root)
	canon(root, "")
	var buf bytes.Buffer
	write(&buf, root, "")
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// OrderedJSON returns data indented, in its own order, with the top-level
// "timestamp" masked: the stable form of a document whose order is fixed by
// the code (the report document).
func OrderedJSON(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	root, err := parse(dec)
	if err != nil {
		return nil, err
	}
	maskTimestamp(root)
	var buf bytes.Buffer
	write(&buf, root, "")
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func maskTimestamp(root *node) {
	if root.kind == '{' {
		for i, k := range root.keys {
			if k == "timestamp" {
				root.vals[i] = &node{scalar: json.RawMessage(`"<masked>"`)}
			}
		}
	}
}

func parse(dec *json.Decoder) (*node, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		n := &node{kind: '{'}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			v, err := parse(dec)
			if err != nil {
				return nil, err
			}
			n.keys = append(n.keys, kt.(string))
			n.vals = append(n.vals, v)
		}
		_, err := dec.Token()
		return n, err
	case json.Delim('['):
		n := &node{kind: '[', elems: []*node{}}
		for dec.More() {
			v, err := parse(dec)
			if err != nil {
				return nil, err
			}
			n.elems = append(n.elems, v)
		}
		_, err := dec.Token()
		return n, err
	}
	raw, err := json.Marshal(tok)
	return &node{scalar: raw}, err
}

// ordered names the arrays whose order the code documents, so they are kept as
// they come: pdf_files (top-level files, then archive members) and the
// diagnostics (drained ones first, then the engine's).
var ordered = map[string]bool{".pdf_files": true, ".errors": true, ".warnings": true}

func canon(n *node, path string) {
	for i, v := range n.vals {
		canon(v, path+"."+n.keys[i])
	}
	for _, e := range n.elems {
		canon(e, path+"[]")
	}
	if n.kind == '[' && !ordered[path] {
		sort.SliceStable(n.elems, func(i, j int) bool {
			return compact(n.elems[i]) < compact(n.elems[j])
		})
	}
}

func compact(n *node) string {
	var buf bytes.Buffer
	write(&buf, n, "\x00")
	return buf.String()
}

// write renders n; indent "\x00" means compact.
func write(buf *bytes.Buffer, n *node, indent string) {
	nl := func(ind string) {
		if indent != "\x00" {
			buf.WriteByte('\n')
			buf.WriteString(ind)
		}
	}
	inner := indent + "  "
	if indent == "\x00" {
		inner = indent
	}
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
			buf.WriteByte(':')
			if indent != "\x00" {
				buf.WriteByte(' ')
			}
			write(buf, n.vals[i], inner)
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
			write(buf, e, inner)
		}
		nl(indent)
		buf.WriteByte(']')
	default:
		buf.Write(n.scalar)
	}
}
