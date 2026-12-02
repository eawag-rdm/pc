package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/testkit"
)

// ackRun is what one producer hands back: the skips of one walk, and the
// member's size where it is the length of a compressed fixture.
type ackRun struct {
	skips       []model.Cause
	fixtureSize int64
}

// walkAcks walks the archive at path with the given limits and returns its
// skips.
func walkAcks(path, name string, limits config.Limits) ackRun {
	u := newWalker(context.Background(), nil, archiveAt(path, name), WalkRequest{Limits: limits})
	drainMembers(u)
	return ackRun{skips: u.skips}
}

// walkMember is walkAcks over a zip holding the one member, whose bytes come
// from a compressor: their length is the member size the skip carries.
func walkMember(t *testing.T, name string, data []byte, limits config.Limits) ackRun {
	run := walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{name, string(data)}), "a.zip", limits)
	run.fixtureSize = int64(len(data))
	return run
}

// smallLimits are distinct small numbers, so every limit a sentence names
// shows which field it came from.
var smallLimits = config.Limits{
	MaxFileSize:           1000,
	MaxUnpackedSize:       3000,
	MaxMemory:             120000, // containers: 10000 declared bytes
	MaxArchiveMemberCount: 7,
	MaxPDFPages:           5,
	MaxPDFFileSize:        64 * 1024,
}

// readerAckProducers produce each acknowledgement the archive iterator builds.
// Every producer yields exactly one acknowledgement.
var readerAckProducers = map[string]func(t *testing.T) ackRun{
	"archive-unreadable": func(t *testing.T) ackRun {
		return walkAcks(filepath.Join(t.TempDir(), "missing.zip"), "missing.zip", smallLimits)
	},
	"archive-corrupt": func(t *testing.T) ackRun {
		path := filepath.Join(t.TempDir(), "bad.zip")
		require.NoError(t, os.WriteFile(path, []byte("not a zip archive"), 0o600))
		return walkAcks(path, "bad.zip", smallLimits)
	},
	"archive-damaged": func(t *testing.T) ackRun {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, name := range []string{"a.txt", "b.txt"} {
			require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 10, Typeflag: tar.TypeReg}))
			_, err := tw.Write([]byte("0123456789"))
			require.NoError(t, err)
		}
		require.NoError(t, tw.Close())
		path := filepath.Join(t.TempDir(), "cut.tar")
		// The first member whole, the second header cut in half.
		require.NoError(t, os.WriteFile(path, buf.Bytes()[:1024+256], 0o600))
		return walkAcks(path, "cut.tar", smallLimits)
	},
	// One unpack limit, one sentence, for every archive type.
	"archive-unpack-limit": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), // over 3000 at d.txt
			testkit.Member{"a.txt", strings.Repeat("a", 900)},
			testkit.Member{"b.txt", strings.Repeat("b", 900)},
			testkit.Member{"c.txt", strings.Repeat("c", 900)},
			testkit.Member{"d.txt", strings.Repeat("d", 900)},
		), "a.zip", smallLimits)
	},
	"archive-unpack-limit-tar-gz": func(t *testing.T) ackRun {
		path := filepath.Join(t.TempDir(), "flood.tar.gz")
		testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", strings.Repeat("x", 13000)}}...) // over 3000
		return walkAcks(path, "flood.tar.gz", smallLimits)
	},
	"archive-member-count": func(t *testing.T) ackRun {
		var members []testkit.Member
		for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
			members = append(members, testkit.Member{n + ".txt", string([]byte("text " + n + "\n"))})
		}
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), members...), "many.zip", smallLimits)
	},

	"archive-pdf-time": func(t *testing.T) ackRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"a.pdf", string(testkit.PDF("text"))})
		u := newWalker(context.Background(), nil, archiveAt(path, "pdfs.zip"), WalkRequest{Limits: testMemberLimits})
		u.pdfTime = config.ArchivePDFTime
		drainMembers(u)
		return ackRun{skips: u.skips}
	},

	"member-pool": func(t *testing.T) ackRun {
		// A text member held whole needs 4 x 900 bytes.
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"big.txt", strings.Repeat("x", 900)})
		u := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: smallLimits, Pool: NewMemoryPool(3599)})
		drainMembers(u)
		return ackRun{skips: u.skips}
	},
	"member-size": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)}), "a.zip", smallLimits)
	},
	"member-binary": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"),
			testkit.Member{"raw/blob.bin", "\x00\x01\x02\x00\xff\xfe"}), "a.zip", smallLimits)
	},
	"member-nameless": func(t *testing.T) ackRun {
		return walkAcks(namelessArchive(t, ".zip"), "nameless.zip", smallLimits)
	},
	"member-overrun": func(t *testing.T) ackRun {
		// Defense in depth against library bugs: no archive reaches it, so the
		// recording path is driven directly.
		u := newWalker(context.Background(), nil, archiveAt("/data/a.zip", "a.zip"), WalkRequest{Limits: smallLimits})
		u.skipMember(model.ReasonOverrun, "m.txt", 77, 0)
		return ackRun{skips: u.skips}
	},
	"member-unreadable": func(t *testing.T) ackRun {
		// A stored member with one data byte flipped fails its checksum.
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "a.txt", Method: zip.Store})
		require.NoError(t, err)
		_, err = w.Write([]byte("plain member text\n"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		data := buf.Bytes()
		i := bytes.Index(data, []byte("plain member text"))
		require.GreaterOrEqual(t, i, 0)
		data[i] = 'P'
		path := filepath.Join(t.TempDir(), "crc.zip")
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return walkAcks(path, "crc.zip", smallLimits)
	},
	"member-unreadable-transient": func(t *testing.T) ackRun {
		// A failed read a retry may clear: no fixture fails that way on demand.
		u := newWalker(context.Background(), nil, archiveAt("/data/a.tar", "a.tar"), WalkRequest{Limits: smallLimits})
		u.recordReadSkip("m.txt", 5, &fs.PathError{Op: "read", Path: "/data/a.tar", Err: syscall.EIO})
		return ackRun{skips: u.skips}
	},
	"member-ooxml-unparsable": func(t *testing.T) ackRun {
		doc := testkit.Member{testkit.DOCXDocument, testkit.DOCXBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`)}
		return walkMember(t, "dup.docx", testkit.Zip(t, doc, doc), testMemberLimits)
	},
	"member-ooxml-incomplete-workbook": func(t *testing.T) ackRun {
		bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
		xlsx := testkit.XLSX(t, zip.Deflate, `<sst><si><t>alpha</t></si></sst>`, []string{bad}, 1)
		return walkMember(t, "bad.xlsx", xlsx, testMemberLimits)
	},
	"member-ooxml-incomplete-document": func(t *testing.T) ackRun {
		docx := testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("password")}, testkit.Member{"word/header1.xml", ""})
		return walkMember(t, "report.docx", docx, testMemberLimits)
	},
	"member-ooxml-truncated": func(t *testing.T) ackRun {
		return walkMember(t, "big.xlsx", testkit.AmplifiedXLSX(t, "../testdata/test.xlsx"), testMemberLimits)
	},
	"member-pdf-too-large": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFFileSize = 100
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"big.pdf", string(testkit.PDF("text"))}), "a.zip", limits)
	},
	"archive-pdf-time-cut": func(t *testing.T) ackRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"slow.pdf", string(testkit.PDF("some text"))})
		warm := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits})
		require.Contains(t, drainMembers(warm), "slow.pdf")
		u := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits})
		u.pdfTime = config.ArchivePDFTime - time.Nanosecond
		drainMembers(u)
		return ackRun{skips: u.skips}
	},
	"member-pdf-timeout": func(t *testing.T) ackRun {
		u := newWalker(context.Background(), nil, archiveAt("/data/a.zip", "a.zip"), WalkRequest{Limits: testMemberLimits})
		u.pdfFailed(pdf.ErrTimeout, pdf.Limits{Timeout: config.PDFTimeout}, "slow.pdf", 584, true)
		return ackRun{skips: u.skips}
	},
	"member-pdf-crashed": func(t *testing.T) ackRun {
		// The pdf tests pin that a worker dying on the job is pdf.ErrCrashed.
		u := newWalker(context.Background(), nil, archiveAt("/data/a.zip", "a.zip"), WalkRequest{Limits: testMemberLimits})
		u.pdfFailed(fmt.Errorf("%w: unexpected EOF", pdf.ErrCrashed), pdf.Limits{}, "a.pdf", 579, true)
		return ackRun{skips: u.skips}
	},
	"member-pdf-pages": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"two.pdf", string(testkit.PDF("one", "two"))}), "a.zip", limits)
	},
	"member-pdf-unparsable": func(t *testing.T) ackRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"bad.pdf", "%PDF-1.4\nthis is not a pdf body\n"})
		var logger model.Logger
		u := newWalker(context.Background(), &logger, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits})
		drainMembers(u)
		diags := logger.Drain()
		require.Len(t, diags, 1)
		require.NotNil(t, diags[0].File)
		assert.Equal(t, "a.zip > bad.pdf", diags[0].File.ArchiveName+" > "+diags[0].File.RelPath, "the diagnostic names the member")
		return ackRun{skips: u.skips}
	},
	"member-pdf-no-text": func(t *testing.T) ackRun {
		return walkAcks(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"scan.pdf", string(testkit.PDF("", ""))}), "a.zip", testMemberLimits)
	},
	"member-pdf-truncated": func(t *testing.T) ackRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkMember(t, "dense.pdf", densePDF(t), limits)
	},
}

// readerAckWants is the one cause each producer's walk records; a fixture
// producer's Size is the fixture's length.
var readerAckWants = map[string]model.Cause{
	"archive-corrupt":                  {Reason: model.ReasonCorrupt, Level: model.CauseArchive},
	"archive-damaged":                  {Reason: model.ReasonDamaged, Level: model.CauseArchive},
	"archive-member-count":             {Reason: model.ReasonMemberCountStop, Level: model.CauseArchive, Limit: 7},
	"archive-pdf-time":                 {Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: 120},
	"archive-pdf-time-cut":             {Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: 120},
	"archive-unpack-limit":             {Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 3000},
	"archive-unpack-limit-tar-gz":      {Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 3000},
	"archive-unreadable":               {Reason: model.ReasonUnreadable, Level: model.CauseArchive, Transient: true},
	"member-binary":                    {Reason: model.ReasonBinary, Level: model.CauseMember, Member: "raw/blob.bin", Size: 6},
	"member-nameless":                  {Reason: model.ReasonNameless, Level: model.CauseMember, Size: 16},
	"member-ooxml-incomplete-document": {Reason: model.ReasonDocumentIncomplete, Level: model.CauseMember, Member: "report.docx"},
	"member-ooxml-incomplete-workbook": {Reason: model.ReasonWorkbookIncomplete, Level: model.CauseMember, Member: "bad.xlsx"},
	"member-ooxml-truncated":           {Reason: model.ReasonTextTruncated, Level: model.CauseMember, Member: "big.xlsx", Limit: 31588},
	"member-ooxml-unparsable":          {Reason: model.ReasonOOXMLUnparsable, Level: model.CauseMember, Member: "dup.docx"},
	"member-overrun":                   {Reason: model.ReasonOverrun, Level: model.CauseMember, Member: "m.txt", Size: 77},
	"member-pdf-crashed":               {Reason: model.ReasonPDFCrashed, Level: model.CauseMember, Member: "a.pdf", Size: 579},
	"member-pdf-no-text":               {Reason: model.ReasonPDFNoText, Level: model.CauseMember, Member: "scan.pdf", Size: 828},
	"member-pdf-pages":                 {Reason: model.ReasonPDFPages, Level: model.CauseMember, Member: "two.pdf", Size: 834, Limit: 1},
	"member-pdf-timeout":               {Reason: model.ReasonPDFTimeout, Level: model.CauseMember, Member: "slow.pdf", Size: 584, Limit: 30},
	"member-pdf-too-large":             {Reason: model.ReasonPDFTooLarge, Level: model.CauseMember, Member: "big.pdf", Size: 579, Limit: 100},
	"member-pdf-truncated":             {Reason: model.ReasonPDFTruncated, Level: model.CauseMember, Member: "dense.pdf", Limit: config.PDFPageText, Page: 1},
	"member-pdf-unparsable":            {Reason: model.ReasonPDFUnparsable, Level: model.CauseMember, Member: "bad.pdf", Size: 32},
	"member-pool":                      {Reason: model.ReasonPool, Level: model.CauseMember, Member: "big.txt", Size: 900, Limit: 3599},
	"member-size":                      {Reason: model.ReasonSize, Level: model.CauseMember, Member: "dir/big.txt", Size: 1500, Limit: 1000},
	"member-unreadable":                {Reason: model.ReasonUnreadable, Level: model.CauseMember, Member: "a.txt", Size: 18},
	"member-unreadable-transient":      {Reason: model.ReasonUnreadable, Level: model.CauseMember, Member: "m.txt", Size: 5, Transient: true},
}

// TestReaderAcks pins the one cause the archive iterator records for each
// fixture.
func TestReaderAcks(t *testing.T) {
	require.Len(t, readerAckProducers, len(readerAckWants))
	for id, produce := range readerAckProducers {
		t.Run(id, func(t *testing.T) {
			want, ok := readerAckWants[id]
			require.True(t, ok, "no expected cause for %q", id)
			run := produce(t)
			require.Len(t, run.skips, 1, "%+v", run.skips)
			if run.fixtureSize != 0 {
				want.Size = run.fixtureSize
			}
			assert.Equal(t, want, run.skips[0])
		})
	}
}

func TestReadPDFTextCapPerPage(t *testing.T) {
	long := "word " + strings.Repeat("filler ", 50)
	data := testkit.PDF("intro", long, "secret on page three", long)
	limits := pdf.Limits{MaxFileBytes: 5 * 1024 * 1024, MaxPages: 500, MaxPageText: 24, Timeout: 30 * time.Second}
	pages, cut, err := pdf.Read(context.Background(), nil, data, limits)
	require.NoError(t, err)
	assert.Equal(t, pdf.Cut{First: 2, Pages: 2}, cut)
	s, _ := pdfTextSkip(totalTextLen(pages), cut, limits)
	assert.Equal(t, model.Cause{Reason: model.ReasonPDFPagesTruncated, Limit: 24, Page: 2, More: 1}, s)
	require.Len(t, pages, 4)
	assert.Len(t, pages[1], 24, "the long page is read up to the cap")
	assert.Contains(t, string(pages[2]), "secret on page three", "the pages after a cut one are read")
}

// poolLimits are testMemberLimits with a 4 KiB maxMemory and 10 PDF pages.
var poolLimits = func() config.Limits {
	l := testMemberLimits
	l.MaxMemory = 4096
	l.MaxPDFPages = 10
	return l
}()

// TestWalkReservesPerMember: each kind of member needs exactly its 3.2 amount plus
// the zip's file list (one byte less is the pool note) and holds kept while yield
// runs: a PDF only its text's copies. A file list as large as the pool ends the walk.
func TestWalkReservesPerMember(t *testing.T) {
	text := strings.Repeat("plain text line\n", 40)
	four := func(s int64) int64 { return 4 * s }
	body := testkit.DOCXBody(`<w:p><w:r><w:t>pw</w:t></w:r></w:p>`)
	docx := func(s int64) int64 { return s + 3*int64(len(body)) }
	for _, m := range []struct {
		name, content string
		need          func(s int64) int64
		kept          func(s int64) int64
	}{
		{"a.txt", text, four, four},
		{"doc.docx", string(testkit.Zip(t, testkit.Member{testkit.DOCXDocument, body})), docx, docx},
		{"misnamed.xlsx", text, four, four},
		{"doc.pdf", string(testkit.PDF("pdf text")), poolLimits.PDFNeed, func(int64) int64 { return 3 * int64(len("pdf text")) }},
		{"misnamed.pdf", text, four, four},
	} {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{m.name, m.content})
		need := m.need(int64(len(m.content))) + config.ZipIndexEntry
		pool := NewMemoryPool(need)
		var held []int64
		WalkArchive(t.Context(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: poolLimits, Pool: pool}, func(Member) bool {
			held = append(held, pool.Used())
			return true
		})
		assert.Equal(t, []int64{m.kept(int64(len(m.content))) + config.ZipIndexEntry}, held, m.name)
		assert.Zero(t, pool.Used(), m.name)
		short := WalkArchive(t.Context(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: poolLimits, Pool: NewMemoryPool(need - 1)}, func(Member) bool { return true })
		assert.Equal(t, []model.Cause{{Reason: model.ReasonPool, Level: model.CauseMember, Member: m.name, Size: int64(len(m.content)), Limit: need - 1}}, short, m.name)
	}
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.txt", text})
	index := WalkArchive(t.Context(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: poolLimits, Pool: NewMemoryPool(config.ZipIndexEntry)}, func(Member) bool { return true })
	assert.Equal(t, []model.Cause{{Reason: model.ReasonPool, Level: model.CauseArchive, Limit: config.ZipIndexEntry}}, index)
}

// TestWalkCancelledWhileWaiting: a walk waiting on a full pool ends silently
// when its ctx is cancelled: the binary member after it is never met.
func TestWalkCancelledWhileWaiting(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.txt", "text\n"}, testkit.Member{"b.bin", "\x00\x01\x02"})
	pool := NewMemoryPool(1 << 20)
	other, _ := pool.Reserve(t.Context(), 1<<20)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := newWalker(ctx, nil, archiveAt(path, "a.zip"), WalkRequest{Limits: poolLimits, Pool: pool})
	assert.Empty(t, w.drain(nil))
	assert.Empty(t, w.skips, "a cancelled walk records nothing")
	other.Release()
	assert.Zero(t, pool.Used())
}

// TestExtractTextReserves: a top-level container holds its 3.2 amount until the
// caller releases it (a PDF its full need first, then only its text's copies);
// one that fails after its reservation holds nothing.
func TestExtractTextReserves(t *testing.T) {
	docx, pdf := testkit.DOCXBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`), testkit.PDF("pdf text")
	for _, c := range []struct {
		name string
		data []byte
		need int64
	}{
		{"a.docx", testkit.Zip(t, testkit.Member{testkit.DOCXDocument, docx}, testkit.Member{"docProps/app.xml", "<x/>"}), 3 * int64(len(docx))}, // docProps is not read
		{"a.pdf", pdf, 3 * int64(len("pdf text"))},
		{"bad.pdf", []byte("%PDF-1.4\nno body\n"), 0},
		{"dup.docx", testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXBody("")}, testkit.Member{testkit.DOCXDocument, testkit.DOCXBody("")}), 0},
	} {
		pool := NewMemoryPool(1 << 30)
		file := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), c.name), c.data), Name: c.name}
		_, held, _, ok := ExtractText(t.Context(), nil, file, poolLimits, pool)
		assert.True(t, ok, c.name)
		assert.Equal(t, c.need, pool.Used(), c.name)
		held.Release()
		assert.Zero(t, pool.Used(), c.name)
	}
	for name, c := range map[string]struct {
		data []byte
		need int64
	}{"a.pdf": {pdf, poolLimits.PDFNeed(int64(len(pdf)))}, "a.docx": {testkit.Zip(t, testkit.Member{testkit.DOCXDocument, docx}), 3 * int64(len(docx))}} {
		file := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), name), c.data), Name: name}
		text, held, skips, _ := ExtractText(t.Context(), nil, file, poolLimits, NewMemoryPool(c.need))
		held.Release()
		assert.True(t, len(text) > 0 && len(skips) == 0, "%s fits a pool of its need: %+v", name, skips)
		_, _, skips, _ = ExtractText(t.Context(), nil, file, poolLimits, NewMemoryPool(c.need-1))
		assert.Equal(t, []model.Cause{{Reason: model.ReasonPool, Limit: c.need - 1}}, skips, "%s reserves its whole need before it is read", name)
	}
}

func TestExtractTextPDFOverReaderInput(t *testing.T) {
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "huge.pdf"), []byte("%PDF-1.4\n"))
	require.NoError(t, os.Truncate(path, config.PDFInputMax+1<<20)) // sparse: nothing is read
	limits := smallLimits
	limits.MaxPDFFileSize = 1 << 30
	_, held, skips, ok := ExtractText(t.Context(), nil, model.File{Path: path, Name: "huge.pdf"}, limits, nil)
	held.Release()
	require.True(t, ok)
	assert.Equal(t, []model.Cause{{Reason: model.ReasonPDFInputMax, Limit: 512 << 20}}, skips)
}

// TestExtractTextCauses pins the causes of a top-level container that no
// other test reaches at file level.
func TestExtractTextCauses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir.pdf")
	require.NoError(t, os.Mkdir(dir, 0o700))
	long := testkit.XLSX(t, zip.Deflate, `<sst><si><t>`+strings.Repeat("words ", 400)+`</t></si></sst>`,
		[]string{strings.Repeat(`<row><c t="s"><v>0</v></c></row>`, 20)}, 1)
	onePage := smallLimits
	onePage.MaxPDFPages, onePage.MaxPDFFileSize = 1, 1<<20
	for name, tt := range map[string]struct {
		file   model.File
		limits config.Limits
		want   model.Reason
	}{
		"a directory is unreadable on every retry": {model.File{Path: dir, Name: "dir.pdf"}, smallLimits, model.ReasonUnreadable},
		"xlsx text past its parts is cut":          {model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), "long.xlsx"), long), Name: "long.xlsx"}, smallLimits, model.ReasonTextTruncated},
		"PDF text past its cap is cut":             {model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), "long.pdf"), densePDF(t)), Name: "long.pdf"}, onePage, model.ReasonPDFTruncated},
	} {
		t.Run(name, func(t *testing.T) {
			_, held, skips, ok := ExtractText(t.Context(), nil, tt.file, tt.limits, nil)
			held.Release()
			require.True(t, ok)
			require.Len(t, skips, 1, "%+v", skips)
			assert.Equal(t, tt.want, skips[0].Reason)
			assert.False(t, skips[0].Transient)
		})
	}
}
