package parsers

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/testkit"
)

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
// declared size (the shape the member text cap exists for). Text must not
// contain (, ) or backslashes.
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

// densePDF holds 1.08 MB of text on one page in a small member: past PDFTextCap
// at maxPDFPages 1. \xd0 is an em dash (3 bytes, fewer glyphs to lay out); a Tj string stops at 32767.
func densePDF(t *testing.T) []byte {
	return writeFlatePDF(t, strings.Repeat(strings.Repeat("\xd0", 20000)+") Tj (", 18))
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
		want  []Skip
	}{
		{"at the limit", int64(len(pdf)), nil},
		{"one byte over", int64(len(pdf)) - 1, []Skip{{Kind: SkipPDFTooLarge, Level: SkipMember, Member: "doc.pdf", Size: int64(len(pdf)), Limit: int64(len(pdf)) - 1}}},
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

func TestPDFMemberZeroPageLimitFailsClosed(t *testing.T) {
	limits := testMemberLimits
	limits.MaxPDFPages = 0
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"doc.pdf", string(testkit.PDF("hidden text"))},
		{"readme.txt", "plain text\n"}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
	got := drainMembers(u)
	assert.NotContains(t, got, "doc.pdf", "PDF member must fail closed without a page limit")
	assert.Contains(t, got, "readme.txt")
	assert.Empty(t, u.skips, "fail-closed skip is silent")
}

func TestPDFMemberCancelledScanStaysSilent(t *testing.T) {
	// The caller gave up before this archive was walked, so the PDF member is
	// neither decompressed nor extracted - and must not be blamed for it: "PDF
	// could not be parsed" would accuse a perfectly readable document of the
	// caller's own cancellation. The walk ends with it, so the text member
	// behind it (which TestPDFMemberExtractedInZip yields from the same shape)
	// is not yielded either; that it is not even opened is
	// TestPDFMemberCancelledZipWalkStops' subject.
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

func TestPDFMemberTimeoutClampedToRemainingBudget(t *testing.T) {
	// With almost no budget left the member's own timeout must shrink to
	// what remains, so MaxArchivePDFTime is a ceiling and not a floor that
	// the last member overshoots by a full defaultPDFTimeout. One nanosecond is
	// spent before the worker reaches its first deadline check, so the clamp
	// shows up as a timed-out member however fast the machine is - where a
	// member handed the full defaultPDFTimeout extracts this document.
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"slow.pdf", string(testkit.PDF("some text"))}}...)
	// A warm worker first: what the clamp does to the extraction is the
	// subject, not what starting a process costs.
	warm := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	assert.Contains(t, drainMembers(warm), "slow.pdf")

	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	u.pdfTime = MaxArchivePDFTime - time.Nanosecond
	assert.NotContains(t, drainMembers(u), "slow.pdf", "a member clamped to a nanosecond cannot extract")

	msgs := u.skips
	require.Len(t, msgs, 1, "the clamped member is acknowledged, not silently dropped")
	assert.Equal(t, SkipPDFTimeout, msgs[0].Kind)
	assert.False(t, msgs[0].Transient, "a timeout is deterministic enough to cache")
}

func TestPDFMemberEngineUnavailableTransient(t *testing.T) {
	savePDFRuntime(t)
	resetPDFRuntime()
	pdfInitCooldown = 10 * time.Second
	initFn = func() (*pdfWorkerPool, error) { return nil, errors.New("wasm init failed") }

	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"doc.pdf", string(testkit.PDF("some text"))}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	assert.NotContains(t, drainMembers(u), "doc.pdf")

	msgs := u.skips
	require.Len(t, msgs, 1)
	assert.Equal(t, SkipPDFEngine, msgs[0].Kind)
	assert.True(t, msgs[0].Transient, "an engine that failed to start may start on retry")
}

func TestPDFMemberWorkerCrashIsMemberLevel(t *testing.T) {
	// A crash is a verdict on one document: the member is acknowledged like a
	// timeout, cacheably, and the next PDF member still gets a worker.
	stubWorkerPool(t, stubDieMidJob)

	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"a.pdf", string(testkit.PDF("first pdf"))},
		{"b.pdf", string(testkit.PDF("second pdf"))}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.NotContains(t, got, "a.pdf")
	assert.NotContains(t, got, "b.pdf")

	msgs := u.skips
	require.Len(t, msgs, 2, "one member-level ack per crashed member, extraction not stopped")
	for i, name := range []string{"a.pdf", "b.pdf"} {
		assert.Equal(t, SkipPDFCrashed, msgs[i].Kind)
		assert.False(t, msgs[i].Transient, "a crash is deterministic enough to cache")
		assert.Equal(t, name, msgs[i].Member, "the crash ack names the member")
	}
}

func TestPDFMemberWallClockBudgetBreaker(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"a.pdf", string(testkit.PDF("first pdf"))},
		{"keep.txt", "still scanned\n"},
		{"b.pdf", string(testkit.PDF("second pdf"))}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	u.pdfTime = MaxArchivePDFTime // budget already exhausted
	got := drainMembers(u)
	assert.NotContains(t, got, "a.pdf")
	assert.NotContains(t, got, "b.pdf")
	assert.Contains(t, got, "keep.txt", "non-PDF members must keep scanning")

	msgs := u.skips
	require.Len(t, msgs, 1, "exactly one archive-level ack, then silence")
	assert.Equal(t, SkipPDFTime, msgs[0].Kind, "budget ack is archive-level")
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
	assert.Equal(t, SkipPDFNoText, msgs[0].Kind)
}

func TestContentRoutedPDFMemberScanned(t *testing.T) {
	// The extension is the attacker's to choose: a genuine PDF named
	// without .pdf must still be extracted, not dropped as binary.
	pdf := testkit.PDF("secret token in a renamed pdf")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"attachment", string(pdf)},
		{"report.pdf ", string(pdf)}, // trailing space: extractors normalize it away
	}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.Contains(t, string(got["attachment"]), "secret token")
	assert.Contains(t, string(got["report.pdf "]), "secret token")
}

// TestIteratorExtracted pins what Extracted tells the caller per member: true
// for text pc extracted from a PDF (by name or by content) or an OOXML
// container, false for a member's own bytes - a text member, and text
// members misnamed .pdf or .docx included.
func TestIteratorExtracted(t *testing.T) {
	pdf := testkit.PDF("text of a pdf")
	docx := testkit.Zip(t, testkit.Member{"word/document.xml", docxPara("text of a docx")})
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"doc.pdf", string(pdf)},
		{"attachment", string(pdf)},
		{"notes.pdf", "plain text misnamed pdf\n"},
		{"fake.docx", "plain text misnamed docx\n"},
		{"plain.txt", "plain text\n"},
		{"real.docx", string(docx)}}...)
	want := map[string]bool{"doc.pdf": true, "attachment": true, "notes.pdf": false, "fake.docx": false, "plain.txt": false, "real.docx": true}
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := map[string]bool{}
	for _, m := range u.drain(nil) {
		got[m.Name] = m.Extracted
	}
	assert.Equal(t, want, got)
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
	assert.Equal(t, []Skip{{Kind: SkipBinary, Level: SkipMember, Member: "blob.bin", Size: int64(len(junk))}}, u.skips,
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
	assert.Equal(t, []Skip{{Kind: SkipBinary, Level: SkipMember, Member: "fake.pdf", Size: int64(len(junk))}}, u.skips)
}

func TestPDFMemberMisnamedTextBuffered(t *testing.T) {
	text := []byte("plain text with a secret keyword inside\n" + strings.Repeat("filler line\n", 200))
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"notes.pdf", string(text)}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.Equal(t, text, got["notes.pdf"], "text member misnamed .pdf must be raw-buffered in full")
}

func TestPDFMemberTextCapTruncates(t *testing.T) {
	pdf := densePDF(t)
	limits := testMemberLimits
	limits.MaxPDFPages = 1
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"dense.pdf", string(pdf)}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
	got := drainMembers(u)
	assert.Contains(t, got, "dense.pdf")
	assert.LessOrEqual(t, len(got["dense.pdf"]), 1<<20+4, "member text must stop at the cap (UTF-8 slack)")

	msgs := u.skips
	assert.Len(t, msgs, 1)
	assert.Equal(t, SkipPDFTruncated, msgs[0].Kind)

	// No room for the text: the walk stops, with no note on text never scanned.
	limits.MaxUnpackedSize = 1 << 20
	u = newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits})
	assert.Empty(t, drainMembers(u))
	assert.Equal(t, []Skip{{Kind: SkipUnpackLimit, Level: SkipArchive, Limit: 1 << 20}}, u.skips)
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
	assert.Equal(t, []Skip{{Kind: SkipUnpackLimit, Level: SkipArchive, Limit: limits.MaxUnpackedSize}}, u.skips)
}

// writeLyingZip stores members whose header over-declares the uncompressed
// size by one byte - extractors hand the recipient the complete file, so a
// silent skip here would be pure scan evasion.
func writeLyingZip(t *testing.T, members []testkit.Member) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name:               m[0],
			Method:             zip.Store,
			CRC32:              crc32.ChecksumIEEE([]byte(m[1])),
			CompressedSize64:   uint64(len(m[1])),
			UncompressedSize64: uint64(len(m[1])) + 1,
		})
		assert.NoError(t, err)
		_, err = w.Write([]byte(m[1]))
		assert.NoError(t, err)
	}
	assert.NoError(t, zw.Close())
	path := filepath.Join(t.TempDir(), "lying.zip")
	assert.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
	return path
}

func TestOverDeclaredMembersStillScanned(t *testing.T) {
	xlsx, err := os.ReadFile("../testdata/test.xlsx")
	assert.NoError(t, err)

	path := writeLyingZip(t, []testkit.Member{
		{"report.pdf", string(testkit.PDF("archived secret token here"))},
		{"sheet.xlsx", string(xlsx)},
		{"notes.txt", "plain secret text\n"}})
	u := newWalker(context.Background(), nil, archiveAt(path, "lying.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)

	// Every member's real bytes are intact; over-declaring must not hide them.
	assert.Contains(t, string(got["report.pdf"]), "archived secret token")
	assert.Contains(t, strings.ToLower(string(got["sheet.xlsx"])), "column2")
	assert.Contains(t, string(got["notes.txt"]), "plain secret text")
}

// TestZeroPDFArchiveKeepsRuntimeLazy re-executes itself in a child process
// so the assertion runs in a process that has NEVER touched a PDF. Checking
// the flag in-process is worthless: any earlier test in the package has
// already initialized the pool, which silently turned the previous version
// of this test into a no-op.
func TestZeroPDFArchiveKeepsRuntimeLazy(t *testing.T) {
	if os.Getenv("PC_LAZY_PDF_CHILD") == "1" {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
			{"readme.txt", "plain text\n"},
			{"data.csv", "a,b\n1,2\n"}}...)
		u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits})
		got := drainMembers(u)
		assert.Len(t, got, 2)
		if pdfRuntimeInitialized() {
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

// TestBinaryMembersSkippedAsBinary: every member the walk drops for being
// binary gets the one binary skip, whichever route found it binary - the
// sniff, a misnamed .docx or .pdf, or a content-routed PDF over the PDF size
// limit - in archive order, and text members are still yielded.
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
	var want []Skip
	for _, name := range []string{"a.bin", "fake.docx", "paper.docx", "fake.pdf", "routed"} {
		size, ok := sizes[name]
		if !ok {
			size = len(junk)
		}
		want = append(want, Skip{Kind: SkipBinary, Level: SkipMember, Member: name, Size: int64(size)})
	}
	assert.Equal(t, want, u.skips)
}
