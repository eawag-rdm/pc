// Package testkit holds the builders the tests of several packages share:
// files and archives written into a temporary directory, the bare rules a
// config needs to compile, and a fake CKAN with a FileStore. Only _test.go
// files import it.
package testkit

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
)

// Member is one archive entry, {name, content}. Archives hold their members
// in the order given. It is an array, not a struct, so a test may write the
// pair unkeyed.
type Member [2]string

// Zip is a zip of members.
func Zip(t testing.TB, members ...Member) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.Create(m[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, m[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// DeclaredZip is a zip of one deflated entry whose index declares declared
// bytes while it stores 8: the declared-size bomb the OOXML gate refuses
// before parsing.
func DeclaredZip(t testing.TB, name string, declared uint64) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Deflate, UncompressedSize64: declared, CompressedSize64: 8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte{0x07, 0xff, 0xff, 0xff, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Tar is a tar of members, each a regular file.
func Tar(t testing.TB, members ...Member) []byte {
	t.Helper()
	var buf bytes.Buffer
	writeTar(t, &buf, members)
	return buf.Bytes()
}

// TarGz is a tar.gz of members, each a regular file.
func TarGz(t testing.TB, members ...Member) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	writeTar(t, gz, members)
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Archive is an archive of members in format "zip", "tar" or "tar.gz".
func Archive(t testing.TB, format string, members ...Member) []byte {
	t.Helper()
	switch format {
	case "zip":
		return Zip(t, members...)
	case "tar":
		return Tar(t, members...)
	case "tar.gz":
		return TarGz(t, members...)
	}
	t.Fatalf("testkit: no archive format %q", format)
	return nil
}

func writeTar(t testing.TB, out io.Writer, members []Member) {
	t.Helper()
	tw := tar.NewWriter(out)
	for _, m := range members {
		typ := byte(tar.TypeReg)
		if strings.HasSuffix(m[0], "/") {
			typ = tar.TypeDir // a folder entry; archive/tar refuses a file named so
		}
		if err := tw.WriteHeader(&tar.Header{Name: m[0], Mode: 0o600, Size: int64(len(m[1])), Typeflag: typ}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, m[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
}

// PDF is a valid single-font PDF with one page per text. Object offsets are
// recorded while writing, so the xref table is always correct: PDFium silently
// rebuilds a broken one, so a stale hand-written fixture still parses but
// exercises the recovery path. Texts must not contain (, ) or backslashes.
func PDF(texts ...string) []byte {
	var buf bytes.Buffer
	offsets := []int{0} // object 0 is the free head
	writeObj := func(body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%s\n", body)
	}
	buf.WriteString("%PDF-1.4\n")
	n := len(texts)
	fontObj := 3 + 2*n
	kids := make([]string, n)
	for i := range texts {
		kids[i] = fmt.Sprintf("%d 0 R", 3+2*i)
	}
	writeObj("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj")
	writeObj(fmt.Sprintf("2 0 obj << /Type /Pages /Kids [%s] /Count %d >> endobj", strings.Join(kids, " "), n))
	for i, text := range texts {
		pageObj := 3 + 2*i
		contentObj := pageObj + 1
		writeObj(fmt.Sprintf("%d 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >> endobj", pageObj, contentObj, fontObj))
		stream := fmt.Sprintf("BT /F1 12 Tf 72 720 Td (%s) Tj ET", text)
		writeObj(fmt.Sprintf("%d 0 obj << /Length %d >> stream\n%s\nendstream endobj", contentObj, len(stream), stream))
	}
	writeObj(fmt.Sprintf("%d 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj", fontObj))
	xrefStart := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xrefStart)
	return buf.Bytes()
}

// WriteFile writes data to path, creating its directory, and returns path.
func WriteFile(t testing.TB, path string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// WriteZip writes a zip of members to path and returns path.
func WriteZip(t testing.TB, path string, members ...Member) string {
	t.Helper()
	return WriteFile(t, path, Zip(t, members...))
}

// WriteTarGz writes a tar.gz of members to path and returns path.
func WriteTarGz(t testing.TB, path string, members ...Member) string {
	t.Helper()
	return WriteFile(t, path, TarGz(t, members...))
}

// WithAnchors returns rules plus a bare enabled rule, named after its check,
// for every check in anchored that rules configure no rule for. Compile
// refuses a config that leaves an anchored check undeclared, so a fixture
// that configures only the check under test stays complete. The caller
// passes checks.AnchoredChecks(); the kit cannot import checks, whose own
// tests use it.
func WithAnchors(rules []config.RuleSpec, anchored []string) []config.RuleSpec {
	filled := slices.Clip(slices.Clone(rules))
	for _, check := range anchored {
		if !slices.ContainsFunc(rules, func(r config.RuleSpec) bool { return r.Check == check }) {
			filled = append(filled, config.RuleSpec{Name: check, Check: check, Enabled: true})
		}
	}
	return filled
}

// SilentSecretsRule is an enabled IsFreeOfSecrets rule whose scanner is a
// stand-in script, written under the test's temporary directory, that reports
// no finding.
func SilentSecretsRule(t testing.TB) config.RuleSpec {
	t.Helper()
	scanner := filepath.Join(t.TempDir(), "fake-betterleaks")
	if err := os.WriteFile(scanner, []byte("#!/bin/sh\necho '[]'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return config.RuleSpec{
		Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true,
		Params: []map[string]interface{}{{"binary": scanner}},
	}
}

// MemberRule is one [[rule]] of the keyword check in the archive-member
// scope, matched against the member path, as the config surface produces it.
func MemberRule(name string, include []string, ignoreCase bool) config.RuleSpec {
	return config.RuleSpec{
		Name:       name,
		Check:      "IsFreeOfKeywords",
		Scope:      []string{"archive-member"},
		Enabled:    true,
		IgnoreCase: ignoreCase,
		Include:    include,
		Subject:    "path",
		Params:     []map[string]interface{}{{"keywords": []string{"password"}, "info": "found"}},
	}
}

// ChildEnv names, in a child process RunInChild started, the test it runs.
// A TestMain whose setup the child does not need skips it when ChildEnv is
// set.
const ChildEnv = "PC_TEST_CHILD"

// RunInChild reports whether this process is the child that runs the calling
// test. In the parent it runs the test alone in a fresh copy of the test
// binary, fails when the child fails or does not run it, and returns false.
// A test whose body leaves process-wide state behind (a signal handler, a
// latch) starts with `if !testkit.RunInChild(t) { return }`, so the state
// dies with the child and -count or -cpu repeats start clean. The child
// writes its coverage into the parent's coverage directory.
func RunInChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(ChildEnv) == t.Name() {
		return true
	}
	args := []string{"-test.run=^" + regexp.QuoteMeta(t.Name()) + "$", "-test.count=1", "-test.cpu=1", "-test.v"}
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "-test.gocoverdir=") {
			args = append(args, a)
		}
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), ChildEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child run of %s failed: %v\n%s", t.Name(), err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: "+t.Name()+" ")) {
		t.Fatalf("child did not run %s:\n%s", t.Name(), out)
	}
	return false
}

// requireToolsEnv set to 1 turns a missing external tool into a failure
// instead of a skip. CI sets it in the job that installs the tools.
const requireToolsEnv = "PC_REQUIRE_TOOLS"

// Tool returns the path of the program name on PATH. Without it the test is
// skipped, or fails when PC_REQUIRE_TOOLS is 1.
func Tool(t testing.TB, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		if os.Getenv(requireToolsEnv) == "1" {
			t.Fatalf("%s is not on PATH, and %s=1 requires it", name, requireToolsEnv)
		}
		t.Skipf("%s is not on PATH", name)
	}
	return path
}

// AckGolden is one line of the acknowledgement table the parsers and the
// checks tests share (testdata/acks.golden): the subject ("archive",
// "member:" plus the member path, "file" or "repository"), whether the
// acknowledgement is transient, and its sentence.
type AckGolden struct {
	Subject   string
	Transient bool
	Content   string
}

// LoadAckGolden reads the acknowledgement table at path, by id. Each line is
// id, subject, "transient" or "cached", and the sentence, tab-separated;
// empty lines and lines starting with # are skipped.
func LoadAckGolden(t testing.TB, path string) map[string]AckGolden {
	t.Helper()
	out := map[string]AckGolden{}
	for id, cols := range LoadTable(t, path) {
		if len(cols) != 3 || (cols[1] != "transient" && cols[1] != "cached") {
			t.Fatalf("%s: malformed line for %q: %q", path, id, cols)
		}
		out[id] = AckGolden{Subject: cols[0], Transient: cols[1] == "transient", Content: cols[2]}
	}
	return out
}

// LoadTable reads a tab-separated table keyed by its first column (such as
// the typed-skip table testdata/acks_skips.golden): by id, the other columns
// of its line. Empty lines and lines starting with # are skipped; a repeated
// id fails the test.
func LoadTable(t testing.TB, path string) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if _, dup := out[cols[0]]; dup {
			t.Fatalf("%s: duplicate id %q", path, cols[0])
		}
		out[cols[0]] = cols[1:]
	}
	return out
}

// Upload is one uploaded resource of a fake CKAN package.
type Upload struct {
	ID   string // at least 7 characters: the FileStore shards by its prefix
	Name string
	Data []byte
}

// FakeCKAN serves package_show for one package of uploads, each stored in a
// FileStore under storage the way CKAN lays it out
// (resources/<id[:3]>/<id[3:6]>/<id[6:]>). extra is spliced into the result
// object as further fields (e.g. `"metadata_modified":"..."`), empty for
// none. package_search answers search verbatim when it is not empty; every
// other request gets the package_show answer. The server is closed when the
// test ends.
func FakeCKAN(t testing.TB, storage, pkgName, extra, search string, uploads ...Upload) *httptest.Server {
	t.Helper()
	resources := make([]string, 0, len(uploads))
	for _, u := range uploads {
		WriteFile(t, filepath.Join(storage, "resources", u.ID[:3], u.ID[3:6], u.ID[6:]), u.Data)
		url := fmt.Sprintf("https://ckan.example.org/dataset/x/resource/%s/download/%s", u.ID, u.Name)
		resources = append(resources, fmt.Sprintf(`{"url_type":"upload","url":%q,"name":%q,"size":%d}`, url, u.Name, len(u.Data)))
	}
	if extra != "" {
		extra = "," + extra
	}
	show := fmt.Sprintf(`{"success":true,"result":{"name":%q%s,"resources":[%s]}}`, pkgName, extra, strings.Join(resources, ","))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if search != "" && strings.HasSuffix(r.URL.Path, "/package_search") {
			io.WriteString(w, search)
			return
		}
		io.WriteString(w, show)
	}))
	t.Cleanup(srv.Close)
	return srv
}
