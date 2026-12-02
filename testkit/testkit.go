// Package testkit holds the builders the tests of several packages share: files
// and archives written into a temporary directory, the bare rules a config
// needs to compile, a fake CKAN with a FileStore, and for the output goldens
// one report fixture and the golden-file compare.
package testkit

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"maps"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// PDF is a valid single-font PDF with one page per text, with a correct xref
// (PDFium silently repairs a broken one). Texts must not contain (, ) or backslashes.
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

// DOCXDocument is the main document part of a docx.
const DOCXDocument = "word/document.xml"

// DOCXBody wraps body in a minimal w:document.
func DOCXBody(body string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` +
		body + `</w:body></w:document>`
}

// DOCXPara is a document part holding one paragraph per text.
func DOCXPara(texts ...string) string {
	var body strings.Builder
	for _, text := range texts {
		body.WriteString(`<w:p><w:r><w:t>` + text + `</w:t></w:r></w:p>`)
	}
	return DOCXBody(body.String())
}

// XLSX assembles an in-memory xlsx whose entries use method, with one worksheet part per
// sheetData entry and nEntries sheet entries cycling over them. sst == "" omits sharedStrings.
func XLSX(t *testing.T, method uint16, sst string, sheetData []string, nEntries int) []byte {
	t.Helper()
	const ns = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`
	parts := map[string]string{"xl/styles.xml": `<styleSheet ` + ns + `/>`}
	var wb, rels strings.Builder
	wb.WriteString(`<workbook ` + ns + ` xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>`)
	rels.WriteString(`<Relationships>`)
	for i, data := range sheetData {
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Target="worksheets/sheet%d.xml"/>`, i, i)
		if data != "" {
			data = `<worksheet ` + ns + `><sheetData>` + data + `</sheetData></worksheet>`
		}
		parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", i)] = data
	}
	for i := 0; i < nEntries; i++ {
		fmt.Fprintf(&wb, `<sheet name="S%d" r:id="rId%d"/>`, i, i%len(sheetData))
	}
	wb.WriteString(`</sheets></workbook>`)
	rels.WriteString(`</Relationships>`)
	parts["xl/workbook.xml"] = wb.String()
	parts["xl/_rels/workbook.xml.rels"] = rels.String()
	if sst != "" {
		parts["xl/sharedStrings.xml"] = sst
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(parts)) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		require.NoError(t, err)
		_, err = w.Write([]byte(parts[name]))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// AmplifiedXLSX rebuilds the xlsx at path with one 2 KB shared string referenced by 200
// cells: each zip entry stays small, but the extracted text is ~400 KB, which the text cap stops.
func AmplifiedXLSX(t *testing.T, path string) []byte {
	t.Helper()
	src, err := zip.OpenReader(path)
	assert.NoError(t, err)
	defer src.Close()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range src.File {
		if f.Name == "xl/worksheets/sheet1.xml" || f.Name == "xl/sharedStrings.xml" {
			continue
		}
		w, err := zw.Create(f.Name)
		assert.NoError(t, err)
		rc, err := f.Open()
		assert.NoError(t, err)
		_, err = io.Copy(w, rc)
		rc.Close()
		assert.NoError(t, err)
	}

	big := strings.Repeat("A", 2048)
	w, err := zw.Create("xl/sharedStrings.xml")
	assert.NoError(t, err)
	_, err = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1"><si><t>` + big + `</t></si></sst>`))
	assert.NoError(t, err)

	var sheet bytes.Buffer
	sheet.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&sheet, `<row r="%d"><c r="A%d" t="s"><v>0</v></c></row>`, i, i)
	}
	sheet.WriteString(`</sheetData></worksheet>`)
	w, err = zw.Create("xl/worksheets/sheet1.xml")
	assert.NoError(t, err)
	_, err = w.Write(sheet.Bytes())
	assert.NoError(t, err)
	assert.NoError(t, zw.Close())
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
// for every check in anchored that rules configure no rule for.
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
// test. A test that leaves process-wide state (a signal handler) starts with
// `if !testkit.RunInChild(t) { return }`, so the state dies with the child.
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

// Upload is one uploaded resource of a fake CKAN package.
type Upload struct {
	ID   string // at least 7 characters: the FileStore shards by its prefix
	Name string
	Data []byte
}

// FakeCKAN serves package_show for one package of uploads.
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
