package parsers

import (
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/testkit"
)

// TestMain asserts the lazy-init guarantee before any test runs, so -shuffle and -run cannot
// hide it: a run that never sees a PDF must never start the wasm runtime.
func TestMain(m *testing.M) {
	// The pool starts workers by re-executing this binary: the child must run a worker loop.
	pdf.RunWorker()
	if pdf.Started() {
		fmt.Fprintln(os.Stderr, "FAIL: PDF runtime initialized before any test ran - lazy-init guarantee broken (package-level init touched the pool)")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

var testMemberLimits = config.Limits{
	MaxFileSize:           10 * 1024 * 1024,
	MaxUnpackedSize:       100 * 1024 * 1024,
	MaxMemory:             1 << 30,
	MaxArchiveMemberCount: 1000,
	MaxPDFPages:           500,
	MaxPDFFileSize:        5 * 1024 * 1024,
}

// drainMembers walks u to its end and returns the yielded member names keyed
// to their content.
func drainMembers(u *walker) map[string][]byte {
	got := map[string][]byte{}
	for _, m := range u.drain(nil) {
		got[m.Name] = m.Content
	}
	return got
}

// writeFlatePDF builds a single-page PDF whose content stream is
// FlateDecode-compressed, so the extracted text can vastly exceed the file's
// declared size (the shape the member text cap exists for).
func writeFlatePDF(t *testing.T, text string) []byte {
	t.Helper()
	raw := fmt.Sprintf("BT /F1 12 Tf 72 720 Td (%s) Tj ET", text)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, err := zw.Write([]byte(raw))
	assert.NoError(t, err)
	assert.NoError(t, zw.Close())

	var buf bytes.Buffer
	offsets := []int{0}
	writeObj := func(body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%s\n", body)
	}
	buf.WriteString("%PDF-1.4\n")
	writeObj("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj")
	writeObj("2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj")
	writeObj("3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj")
	offsets = append(offsets, buf.Len())
	fmt.Fprintf(&buf, "4 0 obj << /Length %d /Filter /FlateDecode >> stream\n", zbuf.Len())
	buf.Write(zbuf.Bytes())
	buf.WriteString("\nendstream endobj\n")
	writeObj("5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj")

	xrefStart := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xrefStart)
	return buf.Bytes()
}

// densePDF holds 180 KB of text on one page in a small member: past the
// 128 KiB read of a page. \xd0 is an em dash (3 bytes, fewer glyphs to lay out); a Tj string stops at 32767.
func densePDF(t *testing.T) []byte {
	return writeFlatePDF(t, strings.Repeat(strings.Repeat("\xd0", 20000)+") Tj (", 3))
}

func TestPDFMemberExtractedInZip(t *testing.T) {
	pdf := testkit.PDF("clean cover", "archived secret token here")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"docs/report.pdf", string(pdf)},
		{"readme.txt", "plain text\n"}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.Contains(t, got, "docs/report.pdf")
	assert.Contains(t, string(got["docs/report.pdf"]), "archived secret token")
	assert.Contains(t, got, "readme.txt")
	assert.Empty(t, u.skips)
	// Each member counts its bytes, and the PDF also the text extracted from it.
	assert.Equal(t, int64(len(pdf)+len(got["docs/report.pdf"])+len("plain text\n")), u.unpacked.used)
}

// TestPDFMemberSizeLimitIsInclusive pins MaxPDFFileSize as the largest PDF
// member read: one exactly at it is extracted, one byte over it is skipped.
func TestPDFMemberSizeLimitIsInclusive(t *testing.T) {
	pdf := testkit.PDF("archived secret token here")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"doc.pdf", string(pdf)}}...)
	for _, tc := range []struct {
		name  string
		limit int64
		want  []model.Cause
	}{
		{"at the limit", int64(len(pdf)), nil},
		{"one byte over", int64(len(pdf)) - 1, []model.Cause{{Reason: model.ReasonPDFTooLarge, Level: model.CauseMember, Member: "doc.pdf", Size: int64(len(pdf)), Limit: int64(len(pdf)) - 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := testMemberLimits
			limits.MaxPDFFileSize = tc.limit
			u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
			_, read := drainMembers(u)["doc.pdf"]
			if read != (tc.want == nil) {
				t.Errorf("doc.pdf read = %v at a limit of %d for %d bytes", read, tc.limit, len(pdf))
			}
			assert.Equal(t, tc.want, u.skips)
		})
	}
}

func TestPDFMemberCancelledScanStaysSilent(t *testing.T) {
	// The caller gave up before this archive was walked: the PDF member is neither decompressed
	// nor extracted, and must not be blamed for it. The walk ends, so the text member behind it
	// is not yielded either.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"doc.pdf", string(testkit.PDF("archived secret token here"))},
		{"readme.txt", "plain text\n"}}...)
	u := newWalker(ctx, nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	assert.Empty(t, drainMembers(u), "a cancelled scan must yield nothing from the PDF member on")
	assert.Empty(t, u.skips, "an extractable PDF member skipped for cancellation adds no ack")
}

func TestPDFMemberCancelledZipWalkStops(t *testing.T) {
	// The index loop has to leave when the member handler ended the walk, or
	// it opens, decompresses, counts and yields the member behind it for
	// nobody.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pdf := testkit.PDF("archived secret token here")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"doc.pdf", string(pdf)},
		{"readme.txt", "plain text\n"}}...)

	u := newWalker(ctx, nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	assert.Empty(t, drainMembers(u), "the member behind the cancellation point must not be yielded")
	assert.Equal(t, int64(len(pdf)), u.unpacked.used, "nor counted toward the unpack limit")
}

func TestPDFMemberCancelledTarGzWalkStops(t *testing.T) {
	// Same cancellation, streamed shape: the tar walk decompresses member by
	// member, so the loop has to leave on the ended iteration instead of
	// pulling the next member's body through the gzip reader for nobody.
	path := filepath.Join(t.TempDir(), "cancelled.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{
		{"a.txt", "plain text\n"},
		{"doc.pdf", string(testkit.PDF("archived secret token here"))},
		{"big.txt", strings.Repeat("t", 1024*1024)}}...)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u := newWalker(ctx, nil, archiveAt(path, "cancelled.tar.gz"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.Len(t, got, 1, "the member behind the cancellation point must not be yielded")
	assert.Contains(t, got, "a.txt", "the member before the cancellation point stays scanned")
	assert.Less(t, u.unpacked.used, int64(64*1024), "nor decompressed")
	assert.Empty(t, u.skips, "an extractable PDF member skipped for cancellation adds no ack")
}

func TestPDFMemberWallClockBudgetBreaker(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"a.pdf", string(testkit.PDF("first pdf"))},
		{"keep.txt", "still scanned\n"},
		{"b.pdf", string(testkit.PDF("second pdf"))}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	u.pdfTime = config.ArchivePDFTime // budget already exhausted
	got := drainMembers(u)
	assert.NotContains(t, got, "a.pdf")
	assert.NotContains(t, got, "b.pdf")
	assert.Contains(t, got, "keep.txt", "non-PDF members must keep scanning")

	msgs := u.skips
	require.Len(t, msgs, 1, "exactly one archive-level ack, then silence")
	assert.Equal(t, model.ReasonPDFTime, msgs[0].Reason, "budget ack is archive-level")
	assert.False(t, msgs[0].Transient, "an exhausted PDF time budget is cached like any other cap")
}

func TestPDFMemberImageOnlyNotYielded(t *testing.T) {
	// Three pages, no text: placeholder pages must not merge into a member
	// of bare newlines.
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"scan.pdf", string(testkit.PDF("", "", ""))},
		{"readme.txt", "plain text\n"}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.NotContains(t, got, "scan.pdf")
	assert.Contains(t, got, "readme.txt")

	// Must be acknowledged, not silently dropped: an unscanned scan is not
	// the same report as a scanned-and-clean document.
	msgs := u.skips
	assert.Len(t, msgs, 1)
	assert.Equal(t, model.ReasonPDFNoText, msgs[0].Reason)
}

func TestContentRoutedPDFMemberScanned(t *testing.T) {
	// The extension is the attacker's to choose: a genuine PDF named
	// without .pdf must still be extracted, not dropped as binary.
	pdf := testkit.PDF(strings.Repeat("filler ", 3000), "secret token in a renamed pdf")
	require.Greater(t, len(pdf), config.TextSniff, "bytes past the sniff must reach the reader")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"attachment", string(pdf)},
		{"report.pdf ", string(pdf)}, // trailing space: extractors normalize it away
	}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	for _, name := range []string{"attachment", "report.pdf "} {
		assert.Equal(t, 3000, strings.Count(string(got[name]), "filler"), name)
		assert.Contains(t, string(got[name]), "secret token", name)
	}
}

// TestIteratorExtracted pins what Extracted tells the caller: true for text pc extracted from
// a PDF or an OOXML container, false for a member's own bytes, misnamed ones included.
func TestIteratorExtracted(t *testing.T) {
	pdf := testkit.PDF("text of a pdf")
	docx := testkit.Zip(t, testkit.Member{"word/document.xml", testkit.DOCXPara("text of a docx")})
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"doc.pdf", string(pdf)},
		{"attachment", string(pdf)},
		{"notes.pdf", "plain text misnamed pdf\n"},
		{"magic-late.pdf", strings.Repeat("filler line\n", 200) + "see %PDF-1.4 spec\n" + strings.Repeat("filler line\n", 50)},
		{"fake.docx", "plain text misnamed docx\n"},
		{"plain.txt", "plain text\n"},
		{"real.docx", string(docx)}}...)
	want := map[string]bool{"doc.pdf": true, "attachment": true, "notes.pdf": false, "magic-late.pdf": false, "fake.docx": false, "plain.txt": false, "real.docx": true}
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := map[string]bool{}
	for _, m := range u.drain(nil) {
		got[m.Name] = m.Extracted
	}
	assert.Equal(t, want, got)
	assert.Empty(t, u.skips)
}

func TestContentRoutedNonPDFSkippedAsBinary(t *testing.T) {
	// Binary member that merely contains the magic bytes: routed, fails to
	// parse, and is skipped as binary like any other binary member.
	junk := append(bytes.Repeat([]byte{0x00, 0x13}, 64), []byte("%PDF-1.4 not really")...)
	junk = append(junk, bytes.Repeat([]byte{0x42, 0x00}, 512)...)
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"blob.bin", string(junk)}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.NotContains(t, got, "blob.bin")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonBinary, Level: model.CauseMember, Member: "blob.bin", Size: int64(len(junk))}}, u.skips,
		"a content-routed non-PDF is a binary member, not a PDF that failed")
}

func TestPDFMemberMisnamedBinarySkippedAsBinary(t *testing.T) {
	junk := bytes.Repeat([]byte{0x00, 0x13, 0x42, 0x99}, 2048) // no magic, not text
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"fake.pdf", string(junk)},
		{"readme.txt", "plain text\n"}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.NotContains(t, got, "fake.pdf")
	assert.Contains(t, got, "readme.txt")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonBinary, Level: model.CauseMember, Member: "fake.pdf", Size: int64(len(junk))}}, u.skips)
}

func TestPDFMemberMisnamedTextBuffered(t *testing.T) {
	text := []byte("plain text with a secret keyword inside\n" + strings.Repeat("filler line\n", 200))
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"notes.pdf", string(text)}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.Equal(t, text, got["notes.pdf"], "text member misnamed .pdf must be raw-buffered in full")
}

func TestPDFMemberTextCapTruncates(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	pdf := densePDF(t)
	limits := testMemberLimits
	limits.MaxPDFPages = 1
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"dense.pdf", string(pdf)}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
	got := drainMembers(u)
	assert.Contains(t, got, "dense.pdf")
	assert.Equal(t, config.PDFPageText, len(got["dense.pdf"]), "member text must stop at the cap")

	// No room for the text: the walk stops, with no note on text never scanned.
	limits.MaxUnpackedSize = int64(len(pdf)) + config.PDFPageText/2
	u = newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
	assert.Empty(t, drainMembers(u))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: limits.MaxUnpackedSize}}, u.skips)
}

// TestPDFMemberCountsTowardUnpackLimit: a PDF member counts its own
// declared size, so the member behind it may pass the limit.
func TestPDFMemberCountsTowardUnpackLimit(t *testing.T) {
	pdf := testkit.PDF("member secret text")
	bigText := bytes.Repeat([]byte("x"), 64)
	limits := testMemberLimits
	limits.MaxUnpackedSize = int64(len(pdf) + 63)
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"doc.pdf", string(pdf)},
		{"big.txt", string(bigText)}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
	got := drainMembers(u)
	assert.Contains(t, got, "doc.pdf")
	assert.NotContains(t, got, "big.txt", "the PDF's bytes must shrink what is left")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: limits.MaxUnpackedSize}}, u.skips)
}

// A closed pool fails every job with pdf.ErrRuntime; in a child, so the closed pool dies with it.
func TestPDFEngineDownIsOneArchiveNote(t *testing.T) {
	if !testkit.RunInChild(t) {
		return
	}
	doc := string(testkit.PDF("text"))
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "one.zip"), testkit.Member{"a.pdf", doc})
	require.Contains(t, drainMembers(newWalker(context.Background(), nil, archiveAt(path, "one.zip"), WalkRequest{Limits: testMemberLimits})), "a.pdf")
	pdf.Close()
	path = testkit.WriteZip(t, filepath.Join(t.TempDir(), "two.zip"), testkit.Member{"a.pdf", doc}, testkit.Member{"b.pdf", doc})
	u := newWalker(context.Background(), nil, archiveAt(path, "two.zip"), WalkRequest{Limits: testMemberLimits})
	assert.Empty(t, drainMembers(u))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonPDFEngineMembers, Level: model.CauseArchive, Transient: true}}, u.skips)
}

// TestZeroPDFArchiveKeepsRuntimeLazy re-executes itself in a child process that has never
// touched a PDF: an in-process check is worthless, since an earlier test may have initialised the pool.
func TestZeroPDFArchiveKeepsRuntimeLazy(t *testing.T) {
	if os.Getenv("PC_LAZY_PDF_CHILD") == "1" {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
			{"readme.txt", "plain text\n"},
			{"data.csv", "a,b\n1,2\n"}}...)
		u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
		got := drainMembers(u)
		assert.Len(t, got, 2)
		if pdf.Started() {
			t.Fatal("PDF-free archive iteration must not initialize the wasm runtime")
		}
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestZeroPDFArchiveKeepsRuntimeLazy", "-test.v")
	cmd.Env = append(os.Environ(), "PC_LAZY_PDF_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child run failed: %v\n%s", err, out)
	}
}

// TestBinaryMembersSkippedAsBinary pins that every member dropped as binary gets the one binary
// skip, whichever route found it binary, and text members are still yielded.
func TestBinaryMembersSkippedAsBinary(t *testing.T) {
	junk := string(bytes.Repeat([]byte{0x00, 0x13, 0x42, 0x99}, 64))
	pdfJunk := "%PDF-1.4" + junk
	// A real PDF named as OOXML: its start is printable, so only the PDF
	// marker keeps it from being read as text.
	paper := string(testkit.PDF("a paper"))
	limits := testMemberLimits
	limits.MaxPDFFileSize = int64(len(pdfJunk)) - 1
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"a.bin", junk},
		{"fake.docx", junk},
		{"paper.docx", paper},
		{"fake.pdf", junk},
		{"routed", pdfJunk},
		{"notes.txt", "plain text\n"}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
	assert.Equal(t, []string{"notes.txt"}, memberNames(u.drain(nil)))
	sizes := map[string]int{"routed": len(pdfJunk), "paper.docx": len(paper)}
	var want []model.Cause
	for _, name := range []string{"a.bin", "fake.docx", "paper.docx", "fake.pdf", "routed"} {
		size, ok := sizes[name]
		if !ok {
			size = len(junk)
		}
		want = append(want, model.Cause{Reason: model.ReasonBinary, Level: model.CauseMember, Member: name, Size: int64(size)})
	}
	assert.Equal(t, want, u.skips)
}
