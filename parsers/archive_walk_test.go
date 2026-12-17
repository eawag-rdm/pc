package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// walkAll returns the members a full walk handed over, in order, and its causes.
func walkAll(ctx context.Context, archive model.File, lim config.Limits, admit *config.Selector) ([]Member, []model.Cause) {
	w := newWalker(ctx, nil, archive, WalkRequest{Limits: lim, Admit: admit, Pool: testPool()})
	return w.drain(nil), w.causes
}

// drain runs w to its end, filling names, and returns the members it handed over, in order.
func (w *walker) drain(names *model.MemberList) []Member {
	var got []Member
	w.walk(names, func(m Member) bool {
		got = append(got, m)
		return true
	})
	return got
}

func zipWalker(t *testing.T, lim config.Limits, members ...testkit.Member) *walker {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), members...)
	return newWalker(t.Context(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: lim, Pool: testPool()})
}

func memberNames(members []Member) []string {
	names := make([]string, len(members))
	for i, m := range members {
		names[i] = m.Name
	}
	return names
}

// memberSpec is a member filter over the full path, ignoring case.
func memberSpec(include, exclude []string) config.SelectorSpec {
	return config.SelectorSpec{Rule: "test", Subject: "path", IgnoreCase: true, Include: include, Exclude: exclude}
}

func mustMemberFilter(t *testing.T, spec config.SelectorSpec) *config.Selector {
	t.Helper()
	sel, err := config.CompileSelector(spec)
	require.NoError(t, err)
	return &sel
}

func TestArchiveMemberFilter(t *testing.T) {
	members := []namedText{{"sub/notes.txt", "member text\n"}, {"sub/data.csv", "a,b\n"}}
	for _, format := range []string{"zip", "tar", "7z"} {
		t.Run(format, func(t *testing.T) {
			path := sevenZipSolid(t, members)
			if format != "7z" {
				var tm []testkit.Member
				for _, m := range members {
					tm = append(tm, testkit.Member{m.name, m.text})
				}
				path = testkit.WriteFile(t, filepath.Join(t.TempDir(), "a."+format), testkit.Archive(t, format, tm...))
			}
			walk := func(subject string, include ...string) []string {
				got, _ := walkAll(context.Background(), archiveAt(path, "a."+format), testLimits(1024),
					mustMemberFilter(t, config.SelectorSpec{Rule: "member", Subject: subject, Include: include}))
				names := memberNames(got)
				sort.Strings(names)
				return names
			}
			assert.Equal(t, []string{"sub/data.csv", "sub/notes.txt"}, walk("path", "sub/"), "subject path sees the folder")
			assert.Empty(t, walk("name", "sub/"), "subject name never sees the folder")
			assert.Equal(t, []string{"sub/notes.txt"}, walk("name", "notes"), "subject name matches the base name")
		})
	}
}

func TestEmptyMembersAndFoldersYieldNothing(t *testing.T) {
	for _, format := range []string{"zip", "tar"} {
		path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "a."+format), testkit.Archive(t, format,
			testkit.Member{"dir/", ""}, testkit.Member{"dir/empty.txt", ""}))
		members, causes := walkAll(context.Background(), archiveAt(path, "a."+format), testLimits(1024), nil)
		assert.Empty(t, members, format)
		assert.Empty(t, causes, format)
	}
}

func TestMemberSizeLimit(t *testing.T) {
	for _, name := range []string{"test.zip", "test.tar", "test.7z"} {
		t.Run(name, func(t *testing.T) {
			archive := archiveAt("../testdata/archives/"+name, name)
			members, causes := walkAll(context.Background(), archive, testLimits(6), nil)
			assert.Equal(t, []string{"test/file1.txt"}, memberNames(members), "6 bytes at a limit of 6")
			assert.Empty(t, causes)
			members, causes = walkAll(context.Background(), archive, testLimits(5), nil)
			assert.Empty(t, members)
			assert.Equal(t, []model.Cause{{Reason: model.ReasonSize, Level: model.CauseMember, Member: "test/file1.txt", Size: 6, Limit: 5}}, causes)
		})
	}
}

// sniffTrapReader fails the test on a read past its data.
type sniffTrapReader struct {
	t    *testing.T
	data []byte
	pos  int
}

func (r *sniffTrapReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		r.t.Fatal("read past the sample of a binary member")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func TestBinaryMemberReadOnlyForItsSample(t *testing.T) {
	// The rest of a binary member is not unpacked, so it does not count toward maxUnpackedSize.
	w := newWalker(context.Background(), nil, archiveAt("x", "x.zip"), WalkRequest{Limits: testLimits(10 * 1024 * 1024), Pool: testPool()})
	isText, content, _, err := w.sniffThenRead(&sniffTrapReader{t: t, data: make([]byte, config.TextSniff)}, "m", 1<<20)
	assert.NoError(t, err)
	assert.False(t, isText)
	assert.Nil(t, content)
}

func TestSevenZipUnpackLimit(t *testing.T) {
	// Opening a 7z member decodes, and counts, what lies before it in its folder.
	members := []namedText{{"a.txt", strings.Repeat("a", 100)}, {"big.txt", strings.Repeat("b", 2000)}, {"c.txt", strings.Repeat("c", 100)}}
	walk := func(path, name string, limit int64) ([]string, []model.Cause, int64) {
		w := newWalker(context.Background(), nil, archiveAt(path, name),
			WalkRequest{Limits: config.Limits{MaxFileSize: 1500, MaxUnpackedSize: limit, MaxArchiveMemberCount: 1000}, Pool: testPool()})
		return memberNames(w.drain(nil)), w.causes, w.unpacked.used
	}
	sizeCause := model.Cause{Reason: model.ReasonSize, Level: model.CauseMember, Member: "big.txt", Size: 2000, Limit: 1500}

	solid := sevenZipSolid(t, members)
	names, causes, used := walk(solid, "a.7z", 2200)
	assert.Equal(t, []string{"a.txt", "c.txt"}, names, "exactly at the limit")
	assert.Equal(t, []model.Cause{sizeCause}, causes)
	assert.Equal(t, int64(2200), used, "the skipped member counts when c.txt is opened")

	names, causes, _ = walk(solid, "a.7z", 2199)
	assert.Equal(t, []string{"a.txt"}, names, "one byte short: the walk stops before c.txt")
	assert.Equal(t, []model.Cause{sizeCause, {Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 2199}}, causes)

	names, causes, _ = walk(sevenZipSolid(t, members[:2]), "a.7z", 100)
	assert.Equal(t, []string{"a.txt"}, names, "a member after the last one opened is never decoded")
	assert.Equal(t, []model.Cause{sizeCause}, causes)

	// The unread rest of a binary member counts when the next member of its folder is opened.
	bin := namedText{"bin.dat", strings.Repeat("\x00", config.TextSniff+688)}
	w := newWalker(context.Background(), nil, archiveAt(sevenZipSolid(t, []namedText{members[0], bin, members[2]}), "a.7z"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1 << 20, MaxUnpackedSize: 1 << 20, MaxArchiveMemberCount: 1000}, Pool: testPool()})
	assert.Equal(t, []string{"a.txt", "c.txt"}, memberNames(w.drain(nil)))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonBinary, Level: model.CauseMember, Member: "bin.dat", Size: int64(len(bin.text))}}, w.causes)
	assert.Equal(t, int64(200+len(bin.text)), w.unpacked.used, "sniffed 8 KiB, the other 688 when c.txt is opened")
}

func TestWholeMemberTurnedAwayBeforeRead(t *testing.T) {
	plain := testkit.Member{"plain.txt", strings.Repeat("p", 100)}
	for name, data := range map[string][]byte{
		"a.xlsx": testkit.XLSX(t, zip.Deflate, "", []string{strings.Repeat(`<row/>`, 2000)}, 1),
		"a.pdf":  testkit.PDF(strings.Repeat("x", 10000)),
	} {
		t.Run(name, func(t *testing.T) {
			if name == "a.pdf" {
				require.Greater(t, len(data), config.TextSniff, "larger than the prefix read before the rest")
			}
			path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), plain, testkit.Member{name, string(data)})
			lim := testMemberLimits
			lim.MaxUnpackedSize = 100 + int64(len(data)) - 1
			w := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: lim, Pool: testPool()})
			assert.Equal(t, []string{"plain.txt"}, memberNames(w.drain(nil)))
			assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: lim.MaxUnpackedSize}}, w.causes)
			assert.LessOrEqual(t, w.unpacked.used, lim.MaxUnpackedSize, "the member was not read")
		})
	}
}

func TestUnpackLimitEachFormat(t *testing.T) {
	for _, ext := range []string{".zip", ".tar", ".7z"} {
		t.Run(ext, func(t *testing.T) {
			archive := archiveAt("../testdata/archives/ten_valid_files"+ext, "ten_valid_files"+ext)
			lim := testLimits(1024 * 1024)
			w := newWalker(context.Background(), nil, archive, WalkRequest{Limits: lim, Pool: testPool()})
			all := w.drain(nil)
			require.Len(t, all, 10)
			var sum int64
			for _, m := range all {
				sum += int64(len(m.Content))
			}
			assert.Equal(t, sum, w.unpacked.used)

			lim.MaxUnpackedSize = sum
			got, causes := walkAll(context.Background(), archive, lim, nil)
			assert.Len(t, got, 10)
			assert.Empty(t, causes)

			lim.MaxUnpackedSize = sum - 1
			got, causes = walkAll(context.Background(), archive, lim, nil)
			assert.Equal(t, memberNames(all[:9]), memberNames(got))
			assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: sum - 1}}, causes)
		})
	}
}

func TestSparseTarMembersCountTheirHoles(t *testing.T) {
	// The holes are stored as a map, not as data, but are handed on as zeros.
	lim := config.Limits{MaxFileSize: 2 << 20, MaxUnpackedSize: 1536 << 10, MaxArchiveMemberCount: 1000}
	w := newWalker(context.Background(), nil, archiveAt("../testdata/archives/sparse_gnu.tar", "sparse_gnu.tar"), WalkRequest{Limits: lim, Pool: testPool()})
	members := w.drain(nil)
	require.Equal(t, []string{"s1.txt"}, memberNames(members))
	assert.Len(t, members[0].Content, 1<<20, "the holes are handed on as zeros")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 1536 << 10}}, w.causes)
	assert.LessOrEqual(t, w.unpacked.used, lim.MaxUnpackedSize)
}

func TestTarGzExactFitHasNoNote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "two.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", "x"}, {"b.txt", "y"}}...)

	// a.txt: header 512 + 1 byte, its padding 511, b.txt: header 512 + 1 byte.
	const exact = 512 + 1 + 511 + 512 + 1
	w := newWalker(context.Background(), nil, archiveAt(path, "two.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: exact, MaxArchiveMemberCount: 1000}, Pool: testPool()})
	assert.Equal(t, []string{"a.txt", "b.txt"}, memberNames(w.drain(nil)))
	assert.Empty(t, w.causes)
	assert.Greater(t, w.unpacked.used, int64(exact), "the trailer was read and counted")

	w = newWalker(context.Background(), nil, archiveAt(path, "two.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: exact - 1, MaxArchiveMemberCount: 1000}, Pool: testPool()})
	assert.Equal(t, []string{"a.txt"}, memberNames(w.drain(nil)))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: exact - 1}}, w.causes)
}

func TestDamagedMemberReadPaths(t *testing.T) {
	// Each member breaks on a different read path.
	corrupt := func(zw *zip.Writer, name string, prefix []byte, declared int) {
		var raw bytes.Buffer
		fw, err := flate.NewWriter(&raw, flate.BestSpeed)
		require.NoError(t, err)
		_, err = fw.Write(prefix)
		require.NoError(t, err)
		require.NoError(t, fw.Flush())
		raw.WriteByte(0xff) // final block of reserved type 3: corrupt input
		w, err := zw.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Deflate, CRC32: 1,
			CompressedSize64: uint64(raw.Len()), UncompressedSize64: uint64(declared)})
		require.NoError(t, err)
		_, err = w.Write(raw.Bytes())
		require.NoError(t, err)
	}
	badCRC := func(zw *zip.Writer, name string, data []byte) {
		w, err := zw.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(data) ^ 1,
			CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data))})
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	xlsx, err := os.ReadFile("../testdata/test.xlsx")
	require.NoError(t, err)
	long := bytes.Repeat([]byte("plain text\n"), config.TextSniff/5) // past the 8 KiB sample
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	badCRC(zw, "crc.txt", long)
	badCRC(zw, "crc.xlsx", xlsx)
	corrupt(zw, "sheet.xlsx", nil, 4096)
	corrupt(zw, "prefix.pdf", nil, 4096)
	corrupt(zw, "rest.pdf", append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte("x"), 2*config.TextSniff)...), 4*config.TextSniff)
	w, err := zw.Create("good.txt")
	require.NoError(t, err)
	_, err = w.Write([]byte("plain text\n"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	pool := NewMemoryPool(1 << 40)
	u := newWalker(t.Context(), nil, archiveAt(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a.zip"), buf.Bytes()), "a.zip"),
		WalkRequest{Limits: testMemberLimits, Pool: pool})
	assert.Equal(t, []string{"good.txt"}, memberNames(u.drain(nil)))
	assert.Zero(t, pool.Used(), "every failure gives its memory back")
	var want []model.Cause
	for name, size := range map[string]int{"crc.txt": len(long), "crc.xlsx": len(xlsx), "sheet.xlsx": 4096, "prefix.pdf": 4096, "rest.pdf": 4 * config.TextSniff} {
		want = append(want, model.Cause{Reason: model.ReasonUnreadable, Level: model.CauseMember, Member: name, Size: int64(size)})
	}
	for i := range u.causes {
		assert.Error(t, u.causes[i].Err, u.causes[i].Member)
		u.causes[i].Err = nil
	}
	assert.ElementsMatch(t, want, u.causes)
}

func TestTarGzMemberNamesMatchFileList(t *testing.T) {
	archive := model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"}
	want, stop, err := ListArchive(t.Context(), archive, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 100 * 1024 * 1024}, nil, testPool())
	require.NoError(t, err)
	require.Zero(t, stop)

	collector := model.NewMemberList(1000)
	nfi := newWalker(context.Background(), nil, archive,
		WalkRequest{Limits: testLimits(1024 * 1024), Pool: testPool()})
	nfi.drain(collector)

	names, ok := collector.Result()
	assert.True(t, ok, "a walk that reached the end of the archive must yield the member list")
	// Every header, so the directory and the zero-size member are in there too -
	// the name checks must see exactly what the file-list walk shows them.
	assert.Equal(t, want, names)
}

func TestTarGzMemberNamesTruncatedStreamYieldsNoList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cut.tar.gz")
	text := []byte(strings.Repeat("line\n", 200))
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", string(text)}, {"b.txt", string(text)}, {"c.txt", string(text)}}...)
	// A truncated upload: the compressed stream stops mid-archive, so the walk
	// runs out of data instead of reaching the end-of-archive marker.
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.NoError(t, os.Truncate(path, info.Size()-40))

	collector := model.NewMemberList(1000)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "cut.tar.gz"),
		WalkRequest{Limits: testLimits(1024 * 1024), Pool: testPool()})
	nfi.drain(collector)

	_, ok := collector.Result()
	assert.False(t, ok, "a stream that ends short of the archive leaves a partial list, not a member list")
}

func TestTarGzMemberNamesIncludeTheMemberPastTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "budget.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", "small\n"}, {"big.txt", strings.Repeat("x", 8192)}, {"c.txt", "small\n"}}...)

	collector := model.NewMemberList(1000)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "budget.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: 4 * 1024, MaxArchiveMemberCount: 1000}, Pool: testPool()})
	nfi.drain(collector)

	names, ok := collector.Result()
	assert.False(t, ok, "a walk the limit stopped leaves a partial list")
	var got []string
	for _, n := range names {
		got = append(got, n.Name)
	}
	assert.Equal(t, []string{"a.txt", "big.txt"}, got)
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 4 * 1024}}, nfi.causes)
}

func TestOOXMLMemberExtraction(t *testing.T) {
	docx, err := os.ReadFile("../testdata/test.docx")
	require.NoError(t, err)
	got := drainMembers(zipWalker(t, testLimits(10<<20),
		testkit.Member{"report.xlsx", string(testkit.AmplifiedXLSX(t, "../testdata/test.xlsx"))},
		testkit.Member{"notes.docx", string(docx)},
		testkit.Member{"plain.txt", "ordinary text content\n"}))
	assert.Len(t, got, 3)
	assert.Contains(t, string(got["report.xlsx"]), "AAAA")
	assert.Contains(t, string(got["notes.docx"]), "PAGE 1")
	assert.Equal(t, "ordinary text content\n", string(got["plain.txt"]))
}

func TestOOXMLMemberCancelledContext(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"report.xlsx", string(testkit.AmplifiedXLSX(t, "../testdata/test.xlsx"))}}...)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	nfi := newWalker(ctx, nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 * 1024 * 1024), Pool: testPool()})
	assert.Empty(t, nfi.drain(nil), "a cancelled walk must not parse or yield the member")
	assert.Empty(t, nfi.causes, "cancellation must not be noted as a member cause")
}

func TestOOXMLMemberCountsInnerParts(t *testing.T) {
	inner := func(data []byte) int64 {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		var sum int64
		for _, f := range zr.File {
			sum += int64(f.UncompressedSize64)
		}
		return sum
	}
	writeZip := func(members ...testkit.Member) string {
		return testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), members...)
	}
	walk := func(path string, limit int64) (map[string]string, []model.Cause, int64) {
		nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
			WalkRequest{Limits: config.Limits{MaxFileSize: 1 << 20, MaxUnpackedSize: limit, MaxMemory: 1 << 30, MaxArchiveMemberCount: 1000}, Pool: testPool()})
		got := map[string]string{}
		for _, m := range nfi.drain(nil) {
			got[m.Name] = string(m.Content)
		}
		return got, nfi.causes, nfi.unpacked.used
	}
	plain := testkit.Member{"plain.txt", "ordinary text content\n"}

	// A text-less workbook counts like one with text.
	empty := testkit.XLSX(t, zip.Deflate, "", []string{strings.Repeat(`<row/>`, 2000)}, 1)
	withText := testkit.XLSX(t, zip.Deflate, `<sst><si><t>SECRETWORD</t></si></sst>`, []string{`<row r="1"><c t="s"><v>0</v></c></row>`}, 1)
	path := writeZip(testkit.Member{"empty.xlsx", string(empty)}, testkit.Member{"text.xlsx", string(withText)}, plain)
	got, _, _ := walk(path, 1<<20)
	text := int64(len(got["text.xlsx"]))
	require.Positive(t, text)
	upToInner := int64(len(empty)) + inner(empty) + int64(len(withText)) + inner(withText)
	exact := upToInner + text + int64(len(plain[1]))

	got, causes, used := walk(path, exact)
	assert.Contains(t, got["text.xlsx"], "SECRETWORD")
	assert.Contains(t, got, "plain.txt")
	assert.Empty(t, causes)
	assert.Equal(t, exact, used)

	got, causes, _ = walk(path, upToInner-1)
	assert.Empty(t, got, "the inner parts of text.xlsx pass the limit: nothing after empty.xlsx")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: upToInner - 1}}, causes)

	// A docx counts only the parts its reader decompresses: its image does not.
	report := testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("password")},
		testkit.Member{"word/media/image1.png", strings.Repeat("x", 6000)})
	path = writeZip(testkit.Member{"r1.docx", string(report)}, plain)
	got, causes, used = walk(path, 1<<20)
	assert.Contains(t, got["r1.docx"], "password")
	assert.Empty(t, causes)
	assert.Equal(t, int64(len(report)+len(testkit.DOCXPara("password"))+len(got["r1.docx"])+len(plain[1])), used)
}

func TestOOXMLMemberExtractedTextCounts(t *testing.T) {
	xlsx := testkit.AmplifiedXLSX(t, "../testdata/test.xlsx")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), testkit.Member{"big.xlsx", string(xlsx)}, testkit.Member{"plain.txt", "after\n"})
	walk := func(limit int64) ([]Member, []model.Cause, int64) {
		w := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
			WalkRequest{Limits: config.Limits{MaxFileSize: 10 << 20, MaxUnpackedSize: limit, MaxMemory: 1 << 30, MaxArchiveMemberCount: 1000}, Pool: testPool()})
		return w.drain(nil), w.causes, w.unpacked.used
	}
	members, _, used := walk(1 << 30) // the text stops at the declared size of its parts
	require.Len(t, members, 2)
	text := int64(len(members[0].Content))
	require.Greater(t, text, 2*int64(len(xlsx)), "the text must outgrow the container")

	limit := used - text - int64(len("after\n")) + text/2
	members, causes, _ := walk(limit)
	assert.Empty(t, members, "the text does not fit: neither it nor the member behind it is handed on")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: limit}}, causes, "no note on text never scanned")
}

func TestOOXMLMemberIncomplete(t *testing.T) {
	sst := `<sst><si><t>alpha</t></si></sst>`
	bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
	u := zipWalker(t, testLimits(10<<20),
		testkit.Member{"mixed.xlsx", string(testkit.XLSX(t, zip.Deflate, sst, []string{`<row r="1"><c r="A1" t="s"><v>0</v></c></row>` + bad}, 1))},
		testkit.Member{"report.docx", string(testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("password")},
			testkit.Member{"word/header1.xml", ""}, testkit.Member{"word/footer1.xml", testkit.DOCXPara("footer")}))},
		testkit.Member{"plain.txt", "ordinary text content\n"})
	got := drainMembers(u)
	assert.Equal(t, map[string][]byte{"mixed.xlsx": []byte("alpha \n"), "report.docx": []byte("password\nfooter"),
		"plain.txt": []byte("ordinary text content\n")}, got)
	type note struct {
		member string
		reason model.Reason
	}
	var notes []note
	for _, s := range u.causes {
		notes = append(notes, note{s.Member, s.Reason})
	}
	assert.Equal(t, []note{{"mixed.xlsx", model.ReasonWorkbookIncomplete}, {"report.docx", model.ReasonDocumentIncomplete}}, notes)
}

func TestMemberCountLimitScansTheFirstMembers(t *testing.T) {
	for _, ext := range []string{".zip", ".tar"} {
		t.Run(ext, func(t *testing.T) {
			walk := func(limit int) ([]string, []model.Cause) {
				lim := config.Limits{MaxFileSize: 1024 * 1024, MaxUnpackedSize: 100 * 1024 * 1024, MaxArchiveMemberCount: limit}
				members, causes := walkAll(context.Background(), archiveAt("../testdata/archives/ten_valid_files"+ext, "ten_valid_files"+ext), lim, nil)
				return memberNames(members), causes
			}
			all, causes := walk(10)
			require.Len(t, all, 10)
			assert.Empty(t, causes)

			names, causes := walk(5)
			assert.Equal(t, all[:5], names, "the first five in archive order")
			assert.Equal(t, []model.Cause{{Reason: model.ReasonMemberCountStop, Level: model.CauseArchive, Limit: 5}}, causes)
		})
	}
}

func TestMemberCountSkipsFilteredAndFolders(t *testing.T) {
	members := []testkit.Member{{"d1/", ""}, {"d2/", ""}}
	for i := range 10 {
		name := fmt.Sprintf("m%d.txt", i)
		if i >= 4 {
			name = fmt.Sprintf("m%d.blst", i)
		}
		members = append(members, testkit.Member{name, "plain text content\n"})
	}
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), members...)
	got, causes := walkAll(t.Context(), archiveAt(path, "a.zip"), config.Limits{MaxFileSize: 1 << 20, MaxUnpackedSize: 1 << 20, MaxArchiveMemberCount: 4},
		mustMemberFilter(t, memberSpec(nil, []string{`\.blst`})))
	assert.Len(t, got, 4)
	assert.Empty(t, causes)
}

func TestCausePrecedence(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"),
		testkit.Member{"a.txt", strings.Repeat("a", 1024)},
		testkit.Member{"skip.blst", strings.Repeat("a", 4096)}, // filtered: silent, though oversized
		testkit.Member{"big.txt", strings.Repeat("a", 4096)},   // over maxFileSize: size note, not the unpack limit
		testkit.Member{"c.txt", strings.Repeat("a", 2048)})     // over what is left: the archive stops
	got, causes := walkAll(t.Context(), archiveAt(path, "a.zip"), config.Limits{MaxFileSize: 2048, MaxUnpackedSize: 2560, MaxArchiveMemberCount: 1000},
		mustMemberFilter(t, memberSpec(nil, []string{`\.blst`})))
	assert.Equal(t, []string{"a.txt"}, memberNames(got))
	assert.Equal(t, []model.Cause{
		{Reason: model.ReasonSize, Level: model.CauseMember, Member: "big.txt", Size: 4096, Limit: 2048},
		{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 2560},
	}, causes)
}

func TestTruncatedTarMemberYieldsTruncatedContent(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	full := []byte(strings.Repeat("text line\n", 400)) // 4000 bytes declared
	assert.NoError(t, tw.WriteHeader(&tar.Header{Name: "cut.txt", Mode: 0o600, Size: int64(len(full)), Typeflag: tar.TypeReg}))
	_, err := tw.Write(full)
	assert.NoError(t, err)
	assert.NoError(t, tw.Close())

	path := filepath.Join(t.TempDir(), "cut.tar")
	// Truncate mid-member: header block (512) + 2048 content bytes.
	assert.NoError(t, os.WriteFile(path, buf.Bytes()[:512+2048], 0o600))

	nfi := newWalker(context.Background(), nil, archiveAt(path, "cut.tar"),
		WalkRequest{Limits: testLimits(1024 * 1024), Pool: testPool()})
	count := 0
	for _, m := range nfi.drain(nil) {
		name, content := m.Name, m.Content
		assert.Equal(t, "cut.txt", name)
		assert.Equal(t, full[:2048], content, "truncated member must yield exactly the bytes present")
		count++
	}
	assert.Equal(t, 1, count)
	msgs := nfi.causes
	if assert.Len(t, msgs, 1) {
		assert.Equal(t, model.ReasonDamaged, msgs[0].Reason)
		assert.False(t, msgs[0].Transient)
	}
}

func TestWalkStopsWhenYieldReturnsFalse(t *testing.T) {
	for _, ext := range []string{".zip", ".tar"} {
		t.Run(ext, func(t *testing.T) {
			w := newWalker(context.Background(), nil, archiveAt("../testdata/archives/ten_valid_files"+ext, "ten_valid_files"+ext),
				WalkRequest{Limits: testLimits(1024 * 1024), Pool: testPool()})
			calls := 0
			var first Member
			w.walk(nil, func(m Member) bool {
				calls++
				first = m
				return false
			})
			assert.Equal(t, 1, calls, "the walk must stop at the member yield refused")
			assert.Equal(t, int64(len(first.Content)), w.unpacked.used, "nothing behind it may be counted")
		})
	}
}

type namedText struct{ name, text string }

// 7z header property IDs.
const (
	szEnd              = 0x00
	szHeader           = 0x01
	szMainStreams      = 0x04
	szFilesInfo        = 0x05
	szPackInfo         = 0x06
	szUnpackInfo       = 0x07
	szSubStreams       = 0x08
	szSize             = 0x09
	szCRC              = 0x0a
	szFolder           = 0x0b
	szCodersUnpackSize = 0x0c
	szNumUnpackStream  = 0x0d
	szName             = 0x11
	szInline           = 0x00 // "not external"
	szAllDefined       = 0x01
)

// sevenZipSolid writes members as a stored 7z of one folder: opening a member decodes those before it.
func sevenZipSolid(t *testing.T, members []namedText) string {
	t.Helper()
	var body, h, names bytes.Buffer
	for _, m := range members {
		body.WriteString(m.text)
	}
	total := sevenZipNumber(uint64(body.Len()))
	h.Write([]byte{szHeader, szMainStreams, szPackInfo})
	h.Write(sevenZipNumber(0))
	h.Write(sevenZipNumber(1))
	h.WriteByte(szSize)
	h.Write(total)
	h.Write([]byte{szEnd, szUnpackInfo, szFolder, 1, szInline})
	h.Write([]byte{0x01, 0x01, 0x00}) // one coder: simple, 1-byte id, Copy
	h.WriteByte(szCodersUnpackSize)
	h.Write(total)
	h.Write([]byte{szEnd, szSubStreams, szNumUnpackStream})
	h.Write(sevenZipNumber(uint64(len(members))))
	h.WriteByte(szSize) // all sizes but the last
	for _, m := range members[:len(members)-1] {
		h.Write(sevenZipNumber(uint64(len(m.text))))
	}
	h.Write([]byte{szCRC, szAllDefined})
	for _, m := range members {
		h.Write(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(m.text))))
	}
	h.Write([]byte{szEnd, szEnd})
	names.WriteByte(szInline)
	for _, m := range members {
		for _, r := range m.name {
			names.Write([]byte{byte(r), 0})
		}
		names.Write([]byte{0, 0})
	}
	h.WriteByte(szFilesInfo)
	h.Write(sevenZipNumber(uint64(len(members))))
	h.WriteByte(szName)
	h.Write(sevenZipNumber(uint64(names.Len())))
	h.Write(names.Bytes())
	h.Write([]byte{szEnd, szEnd})
	return writeSevenZip(t, body.Bytes(), h.Bytes())
}

// sevenZipNumber encodes v as a 7z variable-length number.
func sevenZipNumber(v uint64) []byte {
	for l := 0; l < 8; l++ {
		if hi := v >> (8 * l); hi < 1<<(7-l) {
			b := []byte{byte(0xff<<(8-l)) | byte(hi)}
			for i := 0; i < l; i++ {
				b = append(b, byte(v>>(8*i)))
			}
			return b
		}
	}
	return binary.LittleEndian.AppendUint64([]byte{0xff}, v)
}

// writeSevenZip writes signature header, packed body and next header.
func writeSevenZip(t *testing.T, body, next []byte) string {
	t.Helper()
	start := binary.LittleEndian.AppendUint64(nil, uint64(len(body)))
	start = binary.LittleEndian.AppendUint64(start, uint64(len(next)))
	start = binary.LittleEndian.AppendUint32(start, crc32.ChecksumIEEE(next))
	out := []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(start))
	out = append(append(append(out, start...), body...), next...)
	path := filepath.Join(t.TempDir(), "built.7z")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

func drainMembers(u *walker) map[string][]byte {
	got := map[string][]byte{}
	for _, m := range u.drain(nil) {
		got[m.Name] = m.Content
	}
	return got
}

func TestPDFMemberExtractedInZip(t *testing.T) {
	pdf := testkit.PDF("clean cover", "archived secret token here")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"docs/report.pdf", string(pdf)},
		{"readme.txt", "plain text\n"}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
	got := drainMembers(u)
	assert.Contains(t, got, "docs/report.pdf")
	assert.Contains(t, string(got["docs/report.pdf"]), "archived secret token")
	assert.Contains(t, got, "readme.txt")
	assert.Empty(t, u.causes)
	assert.Equal(t, int64(len(pdf)+len(got["docs/report.pdf"])+len("plain text\n")), u.unpacked.used)
	assert.Positive(t, u.pdfTime, "the extraction time is charged to the archive's PDF time")
}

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
			u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits, Pool: testPool()})
			_, read := drainMembers(u)["doc.pdf"]
			if read != (tc.want == nil) {
				t.Errorf("doc.pdf read = %v at a limit of %d for %d bytes", read, tc.limit, len(pdf))
			}
			assert.Equal(t, tc.want, u.causes)
		})
	}
}

func TestPDFMemberCancelledZipWalk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pdf := testkit.PDF("archived secret token here")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"doc.pdf", string(pdf)},
		{"readme.txt", "plain text\n"}}...)
	u := newWalker(ctx, nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
	assert.Empty(t, drainMembers(u))
	assert.Empty(t, u.causes)
	assert.Equal(t, int64(len(pdf)), u.unpacked.used)
}

func TestPDFMemberCancelledTarGzWalkStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cancelled.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{
		{"a.txt", "plain text\n"},
		{"doc.pdf", string(testkit.PDF("archived secret token here"))},
		{"big.txt", strings.Repeat("t", 1024*1024)}}...)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u := newWalker(ctx, nil, archiveAt(path, "cancelled.tar.gz"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
	got := drainMembers(u)
	assert.Equal(t, []string{"a.txt"}, slices.Collect(maps.Keys(got)))
	assert.Less(t, u.unpacked.used, int64(64*1024), "the member behind is not decompressed")
	assert.Empty(t, u.causes)
}

func TestPDFMemberWallClockBudgetBreaker(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"a.pdf", string(testkit.PDF("first pdf"))},
		{"keep.txt", "still scanned\n"},
		{"b.pdf", string(testkit.PDF("second pdf"))}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
	u.pdfTime = config.ArchivePDFTime // budget already used up
	assert.Equal(t, []string{"keep.txt"}, slices.Collect(maps.Keys(drainMembers(u))))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: int64(config.ArchivePDFTime / time.Second)}}, u.causes)
}

func TestPDFMembersOverlapAndKeepTheirOrder(t *testing.T) {
	junk := "\x00\x01\x02\x00\xff\xfe"
	big := testkit.PDF(strings.Repeat("filler ", 400))
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{
		{"a.pdf", string(testkit.PDF("first pdf"))},
		{"b.pdf", string(testkit.PDF("second pdf"))},
		{"c.pdf", string(testkit.PDF(""))},
		{"big.pdf", string(big)},
		{"d.bin", junk},
		{"e.pdf", string(testkit.PDF("third pdf"))},
		{"notes.pdf", "misnamed text\n"},
		{"h.pdf", string(testkit.PDF("fourth pdf"))},
		{"f.txt", "plain text\n"}}...)
	limits := testMemberLimits
	limits.MaxPDFPages = 10
	limits.MaxPDFFileSize = int64(len(big)) - 1
	limits.MaxArchiveMemberCount = 8
	pool := NewMemoryPool(1 << 30)
	u := newWalker(t.Context(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits, Pool: pool})
	var names []string
	var causes []int
	var behind int
	u.walk(nil, func(m Member) bool {
		if m.Name == "a.pdf" {
			behind = u.pdfs
		}
		names, causes = append(names, m.Name), append(causes, m.Causes)
		return true
	})
	assert.Equal(t, []string{"a.pdf", "b.pdf", "e.pdf", "notes.pdf", "h.pdf"}, names)
	assert.Equal(t, []int{0, 0, 3, 3, 3}, causes)
	assert.Equal(t, []model.Cause{
		{Reason: model.ReasonPDFNoText, Level: model.CauseMember, Member: "c.pdf", Size: int64(len(testkit.PDF("")))},
		{Reason: model.ReasonPDFTooLarge, Level: model.CauseMember, Member: "big.pdf", Size: int64(len(big)), Limit: int64(len(big)) - 1},
		{Reason: model.ReasonBinary, Level: model.CauseMember, Member: "d.bin", Size: int64(len(junk))},
		{Reason: model.ReasonMemberCountStop, Level: model.CauseArchive, Limit: 8},
	}, u.causes)
	assert.Equal(t, 3, behind, "b.pdf, c.pdf and e.pdf behind d.bin were read while a.pdf was extracted")
	assert.Zero(t, pool.Used())
}

func TestPDFTextCountsBeforeTheNextMember(t *testing.T) {
	a, b := testkit.PDF("first pdf"), testkit.PDF("second pdf")
	text := drainMembers(zipWalker(t, testMemberLimits, testkit.Member{"a.pdf", string(a)}))["a.pdf"]
	big, blob := strings.Repeat("b", 9<<19), strings.Repeat("\x00", 9<<19)
	limit := func(next string) int64 { return int64(len(a)+len(text)+len(next)) - 1 }
	zip := func(next testkit.Member) string {
		return testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.pdf", string(a)}, next)
	}
	for _, tc := range []struct {
		path, name string
		limit      int64
	}{
		{zip(testkit.Member{"b.pdf", string(b)}), "a.zip", limit(string(b))},
		{zip(testkit.Member{"big.txt", big}), "a.zip", limit(big)},
		{sevenZipSolid(t, []namedText{{"a.pdf", string(a)}, {"blob.bin", blob}, {"c.txt", "c"}}), "a.7z", limit(blob)},
	} {
		limits := testMemberLimits
		limits.MaxPDFPages, limits.MaxUnpackedSize = 1, tc.limit
		u := newWalker(t.Context(), nil, archiveAt(tc.path, tc.name), WalkRequest{Limits: limits, Pool: testPool()})
		assert.Equal(t, []string{"a.pdf"}, memberNames(u.drain(nil)), tc.path)
		assert.Equal(t, model.Cause{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: tc.limit}, u.causes[len(u.causes)-1], tc.path)
	}
}

func TestTarGzNameAfterAPDFWaitsForItsText(t *testing.T) {
	a := testkit.PDF(strings.Repeat("word ", 400))
	text := drainMembers(zipWalker(t, testMemberLimits, testkit.Member{"a.pdf", string(a)}))["a.pdf"]
	path := filepath.Join(t.TempDir(), "a.tar.gz")
	testkit.WriteTarGz(t, path, testkit.Member{"a.pdf", string(a)}, testkit.Member{"b.txt", "text\n"})
	limits := testMemberLimits
	const tarHeader = 512
	limits.MaxUnpackedSize = tarHeader + int64(len(a)+len(text)) - 1
	names := model.NewMemberList(1000)
	newWalker(t.Context(), nil, archiveAt(path, "a.tar.gz"), WalkRequest{Limits: limits, Pool: testPool()}).drain(names)
	got, _ := names.Result()
	assert.Len(t, got, 1)
}

func TestPanicInYieldGivesTheMemoryBack(t *testing.T) {
	doc := string(testkit.PDF("text"))
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.pdf", doc}, testkit.Member{"b.txt", "text\n"}, testkit.Member{"c.pdf", doc})
	pool := NewMemoryPool(1 << 30)
	assert.Panics(t, func() {
		WalkArchive(t.Context(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: pool}, func(m Member) bool {
			if m.Name == "b.txt" {
				panic("consumer")
			}
			return true
		})
	})
	assert.Zero(t, pool.Used())
}

func TestUnpackLimitAmongBinaryMembersBehindAPDF(t *testing.T) {
	a := testkit.PDF("first pdf")
	members := []testkit.Member{{"a.pdf", string(a)}}
	for i := range 600 {
		members = append(members, testkit.Member{fmt.Sprintf("%03d.bin", i), string(make([]byte, config.TextSniff))})
	}
	limits := testMemberLimits
	limits.MaxPDFPages = 1
	limits.MaxUnpackedSize = int64(len(a)) + config.PDFPageText + config.HeaderSlack + 64<<10
	u := zipWalker(t, limits, members...)
	assert.Equal(t, []string{"a.pdf"}, memberNames(u.drain(nil)))
	assert.Equal(t, model.ReasonUnpackLimit, u.causes[len(u.causes)-1].Reason)
}

func TestPDFMembersInFlightStopWithTheWalk(t *testing.T) {
	pdfs := make([]testkit.Member, 6)
	for i := range pdfs {
		pdfs[i] = testkit.Member{fmt.Sprintf("%d.pdf", i), string(testkit.PDF("text"))}
	}
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), pdfs...)
	ctx, cancel := context.WithCancel(t.Context())
	pool := NewMemoryPool(1 << 30)
	var got []string
	causes := WalkArchive(ctx, nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits, Pool: pool}, func(m Member) bool {
		got = append(got, m.Name)
		cancel()
		return ctx.Err() == nil
	})
	assert.Equal(t, []string{"0.pdf"}, got)
	assert.Empty(t, causes)
	assert.Zero(t, pool.Used(), "the PDFs in flight are waited for and given back")
}

func TestPDFTimeUsedUpWhileMembersInFlight(t *testing.T) {
	a := testkit.PDF("first pdf")
	b := append(testkit.PDF("second pdf"), bytes.Repeat([]byte(" "), 4<<20+256<<10)...)
	limits := testMemberLimits
	limits.MaxPDFPages = 1
	limits.MaxUnpackedSize = int64(len(a)) + config.PDFPageText + config.HeaderSlack + 64<<10
	u := zipWalker(t, limits, testkit.Member{"a.pdf", string(a)}, testkit.Member{"b.pdf", string(b)}, testkit.Member{"keep.txt", "still scanned\n"})
	u.pdfTime = config.ArchivePDFTime - time.Nanosecond
	assert.Equal(t, []string{"keep.txt"}, memberNames(u.drain(nil)))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: int64(config.ArchivePDFTime / time.Second)}}, u.causes)
	assert.Equal(t, int64(len(a)+config.TextSniff+len("still scanned\n")), u.unpacked.used)
}

func TestWalkWaitsForMemoryOnlyWithNoPDFsInFlight(t *testing.T) {
	doc := string(testkit.PDF("same text"))
	limits := testMemberLimits
	limits.MaxPDFPages, limits.MaxFileSize = 1, 64<<20
	text := drainMembers(zipWalker(t, limits, testkit.Member{"a.pdf", doc}))["a.pdf"]
	index, need := 2*int64(config.ZipIndexEntry), limits.PDFNeed(int64(len(doc)))
	notes := strings.Repeat("x", int((need+index)/3))
	for _, tc := range []struct {
		next testkit.Member
		pool int64
	}{
		{testkit.Member{"b.pdf", doc}, need + 2*index + config.PDFTextCopies*int64(len(text)) - 1},
		{testkit.Member{"notes.docx", notes}, need + 2*index + int64(len(notes))},
	} {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.pdf", doc}, tc.next)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		var got []string
		WalkArchive(ctx, nil, archiveAt(path, "a.zip"), WalkRequest{Limits: limits, Pool: NewMemoryPool(tc.pool)}, func(m Member) bool {
			got = append(got, m.Name)
			return true
		})
		cancel()
		assert.Equal(t, []string{"a.pdf", tc.next[0]}, got)
	}
}

func TestNothingRecordedAfterTheWalkStops(t *testing.T) {
	doc := string(testkit.PDF("text"))
	nearLimit := int64(len(doc)) + config.PDFPageText + 1 + config.HeaderSlack + 4<<10
	for _, tc := range []struct {
		next     testkit.Member
		count    int
		unpacked int64
	}{{testkit.Member{"big.txt", doc + "x"}, 2, 1 << 30}, {testkit.Member{"x.txt", "x"}, 1, 1 << 30}, {testkit.Member{"d.bin", "\x00\x01"}, 2, nearLimit}} {
		limits := testMemberLimits
		limits.MaxFileSize, limits.MaxArchiveMemberCount, limits.MaxUnpackedSize, limits.MaxPDFPages = int64(len(doc)), tc.count, tc.unpacked, 1
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.pdf", doc}, tc.next)
		causes := WalkArchive(t.Context(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: limits, Pool: testPool()}, func(Member) bool { return false })
		assert.Empty(t, causes, tc.next[0])
	}
}

func TestContentRoutedPDFMemberScanned(t *testing.T) {
	pdf := testkit.PDF(strings.Repeat("filler ", 3000), "secret token in a renamed pdf")
	require.Greater(t, len(pdf), config.TextSniff)
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"attachment", string(pdf)})
	got := drainMembers(newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()}))
	assert.Equal(t, 3000, strings.Count(string(got["attachment"]), "filler"))
	assert.Contains(t, string(got["attachment"]), "secret token")
}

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
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
	got := map[string]bool{}
	for _, m := range u.drain(nil) {
		got[m.Name] = m.Extracted
	}
	assert.Equal(t, want, got)
	assert.Empty(t, u.causes)
}

func TestPDFMemberMisnamedTextBuffered(t *testing.T) {
	text := []byte("plain text with a secret keyword inside\n" + strings.Repeat("filler line\n", 200))
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), []testkit.Member{{"notes.pdf", string(text)}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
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
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits, Pool: testPool()})
	got := drainMembers(u)
	assert.Contains(t, got, "dense.pdf")
	assert.Equal(t, config.PDFPageText, len(got["dense.pdf"]), "member text must stop at the cap")

	// No room for the text: the walk stops, with no note on text never scanned.
	limits.MaxUnpackedSize = int64(len(pdf)) + config.PDFPageText/2
	u = newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits, Pool: testPool()})
	assert.Empty(t, drainMembers(u))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: limits.MaxUnpackedSize}}, u.causes)
}

func TestPDFEngineDownIsOneArchiveNote(t *testing.T) {
	// In a child process, so the closed PDF pool dies with it.
	if !testkit.RunInChild(t) {
		return
	}
	doc := string(testkit.PDF("text"))
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "one.zip"), testkit.Member{"a.pdf", doc})
	require.Contains(t, drainMembers(newWalker(context.Background(), nil, archiveAt(path, "one.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})), "a.pdf")
	pdf.Close()
	path = testkit.WriteZip(t, filepath.Join(t.TempDir(), "two.zip"), testkit.Member{"a.pdf", doc}, testkit.Member{"b.pdf", doc})
	u := newWalker(context.Background(), nil, archiveAt(path, "two.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
	assert.Empty(t, drainMembers(u))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonPDFEngineMembers, Level: model.CauseArchive, Transient: true}}, u.causes)
}

func TestBinaryMembersSkippedAsBinary(t *testing.T) {
	junk := string(bytes.Repeat([]byte{0x00, 0x13, 0x42, 0x99}, 64))
	pdfJunk := "%PDF-1.4" + junk
	// blob.bin holds the PDF marker, fails as a PDF and is binary.
	blob := string(bytes.Repeat([]byte{0x00, 0x13}, 16)) + "%PDF-1.4 not really" + string(bytes.Repeat([]byte{0x42, 0x00}, 64))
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
		{"blob.bin", blob},
		{"notes.txt", "plain text\n"}}...)
	u := newWalker(context.Background(), nil, archiveAt(path, "fixture.zip"), WalkRequest{Limits: limits, Pool: testPool()})
	assert.Equal(t, []string{"notes.txt"}, memberNames(u.drain(nil)))
	require.Less(t, len(blob), int(limits.MaxPDFFileSize), "blob.bin must be read as a PDF")
	sizes := map[string]int{"routed": len(pdfJunk), "paper.docx": len(paper), "blob.bin": len(blob)}
	var want []model.Cause
	for _, name := range []string{"a.bin", "fake.docx", "paper.docx", "fake.pdf", "routed", "blob.bin"} {
		size, ok := sizes[name]
		if !ok {
			size = len(junk)
		}
		want = append(want, model.Cause{Reason: model.ReasonBinary, Level: model.CauseMember, Member: name, Size: int64(size)})
	}
	assert.Equal(t, want, u.causes)
}

// causeRun holds a walk's causes and, for a compressed fixture, its length as the member size.
type causeRun struct {
	causes      []model.Cause
	fixtureSize int64
}

func walkCauses(path, name string, limits config.Limits) causeRun {
	u := newWalker(context.Background(), nil, archiveAt(path, name), WalkRequest{Limits: limits, Pool: testPool()})
	drainMembers(u)
	return causeRun{causes: u.causes}
}

// walkMember is walkCauses over a zip of one member whose length is the size the cause carries.
func walkMember(t *testing.T, name string, data []byte, limits config.Limits) causeRun {
	run := walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{name, string(data)}), "a.zip", limits)
	run.fixtureSize = int64(len(data))
	return run
}

func finishedPDF(spent, took time.Duration, err error) causeRun {
	u := newWalker(context.Background(), nil, archiveAt("/data/a.zip", "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
	u.pdfTime = spent
	p := &pending{name: "slow.pdf", declared: 584, byName: true, took: took, err: err, done: make(chan struct{})}
	close(p.done)
	u.finishPDF(p)
	return causeRun{causes: u.causes}
}

// readerCauseProducers each produce exactly one of the notes the walk writes.
var readerCauseProducers = map[string]func(t *testing.T) causeRun{
	"archive-unreadable": func(t *testing.T) causeRun {
		return walkCauses(filepath.Join(t.TempDir(), "missing.zip"), "missing.zip", smallLimits)
	},
	"archive-corrupt": func(t *testing.T) causeRun {
		path := filepath.Join(t.TempDir(), "bad.zip")
		require.NoError(t, os.WriteFile(path, []byte("not a zip archive"), 0o600))
		return walkCauses(path, "bad.zip", smallLimits)
	},
	"archive-corrupt-tar": func(t *testing.T) causeRun {
		path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "x.tar"), []byte(strings.Repeat("plain text, not a tar\n", 80)))
		return walkCauses(path, "x.tar", smallLimits)
	},
	"archive-damaged": func(t *testing.T) causeRun {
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
		return walkCauses(path, "cut.tar", smallLimits)
	},
	// One unpack limit, one sentence, for every archive type.
	"archive-unpack-limit": func(t *testing.T) causeRun {
		return walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), // over 3000 at d.txt
			testkit.Member{"a.txt", strings.Repeat("a", 900)},
			testkit.Member{"b.txt", strings.Repeat("b", 900)},
			testkit.Member{"c.txt", strings.Repeat("c", 900)},
			testkit.Member{"d.txt", strings.Repeat("d", 900)},
		), "a.zip", smallLimits)
	},
	"archive-unpack-limit-tar-gz": func(t *testing.T) causeRun {
		path := filepath.Join(t.TempDir(), "flood.tar.gz")
		testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", strings.Repeat("x", 13000)}}...) // over 3000
		return walkCauses(path, "flood.tar.gz", smallLimits)
	},
	"archive-member-count": func(t *testing.T) causeRun {
		var members []testkit.Member
		for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
			members = append(members, testkit.Member{n + ".txt", string([]byte("text " + n + "\n"))})
		}
		return walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), members...), "many.zip", smallLimits)
	},

	"archive-pdf-time": func(t *testing.T) causeRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"a.pdf", string(testkit.PDF("text"))})
		u := newWalker(context.Background(), nil, archiveAt(path, "pdfs.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
		u.pdfTime = config.ArchivePDFTime
		drainMembers(u)
		return causeRun{causes: u.causes}
	},

	"member-pool": func(t *testing.T) causeRun {
		// A text member held whole needs 4 x 900 bytes.
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"big.txt", strings.Repeat("x", 900)})
		u := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: smallLimits, Pool: NewMemoryPool(3599)})
		drainMembers(u)
		return causeRun{causes: u.causes}
	},
	"member-size": func(t *testing.T) causeRun {
		return walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"dir/big.txt", strings.Repeat("x", 1500)}), "a.zip", smallLimits)
	},
	"member-binary": func(t *testing.T) causeRun {
		return walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"),
			testkit.Member{"raw/blob.bin", "\x00\x01\x02\x00\xff\xfe"}), "a.zip", smallLimits)
	},
	"member-nameless": func(t *testing.T) causeRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "nameless.zip"),
			testkit.Member{"a.txt", "first member\n"}, testkit.Member{"", "nameless member\n"}, testkit.Member{"c.txt", "third member\n"})
		return walkCauses(path, "nameless.zip", smallLimits)
	},
	"member-unreadable": func(t *testing.T) causeRun {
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
		return walkCauses(path, "crc.zip", smallLimits)
	},
	"member-unopenable": func(t *testing.T) causeRun {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.CreateRaw(&zip.FileHeader{Name: "a.txt", Method: 12, CompressedSize64: 9, UncompressedSize64: 9}) // bzip2: Go cannot unpack it
		require.NoError(t, err)
		_, err = w.Write([]byte("123456789"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		return walkCauses(testkit.WriteFile(t, filepath.Join(t.TempDir(), "bz.zip"), buf.Bytes()), "bz.zip", smallLimits)
	},
	"member-unreadable-transient": func(t *testing.T) causeRun {
		// A failed read a retry may clear: no fixture fails that way on demand.
		u := newWalker(context.Background(), nil, archiveAt("/data/a.tar", "a.tar"), WalkRequest{Limits: smallLimits, Pool: testPool()})
		u.recordReadFailure("m.txt", 5, &fs.PathError{Op: "read", Path: "/data/a.tar", Err: syscall.EIO})
		return causeRun{causes: u.causes}
	},
	"member-ooxml-unparsable": func(t *testing.T) causeRun {
		doc := testkit.Member{testkit.DOCXDocument, testkit.DOCXBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`)}
		return walkMember(t, "dup.docx", testkit.Zip(t, doc, doc), testMemberLimits)
	},
	"member-ooxml-incomplete-workbook": func(t *testing.T) causeRun {
		bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
		xlsx := testkit.XLSX(t, zip.Deflate, `<sst><si><t>alpha</t></si></sst>`, []string{bad}, 1)
		return walkMember(t, "bad.xlsx", xlsx, testMemberLimits)
	},
	"member-ooxml-incomplete-document": func(t *testing.T) causeRun {
		docx := testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("password")}, testkit.Member{"word/header1.xml", ""})
		return walkMember(t, "report.docx", docx, testMemberLimits)
	},
	"member-ooxml-truncated": func(t *testing.T) causeRun {
		return walkMember(t, "big.xlsx", testkit.AmplifiedXLSX(t, "../testdata/test.xlsx"), testMemberLimits)
	},
	"member-pdf-too-large": func(t *testing.T) causeRun {
		limits := testMemberLimits
		limits.MaxPDFFileSize = 100
		return walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"big.pdf", string(testkit.PDF("text"))}), "a.zip", limits)
	},
	"archive-pdf-time-cut": func(t *testing.T) causeRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"slow.pdf", string(testkit.PDF("some text"))})
		warm := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
		require.Contains(t, drainMembers(warm), "slow.pdf")
		u := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
		u.pdfTime = config.ArchivePDFTime - time.Nanosecond
		drainMembers(u)
		return causeRun{causes: u.causes}
	},
	"archive-pdf-time-overrun": func(t *testing.T) causeRun {
		return finishedPDF(config.ArchivePDFTime-time.Second, 2*time.Second, nil)
	},
	"archive-pdf-time-used-in-flight": func(t *testing.T) causeRun {
		return finishedPDF(config.ArchivePDFTime, 0, pdf.ErrCrashed)
	},
	"member-pdf-timeout": func(t *testing.T) causeRun {
		u := newWalker(context.Background(), nil, archiveAt("/data/a.zip", "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
		u.pdfFailed(pdf.ErrTimeout, pdf.Limits{Timeout: config.PDFTimeout}, "slow.pdf", 584, true)
		return causeRun{causes: u.causes}
	},
	"member-pdf-crashed": func(t *testing.T) causeRun {
		// The pdf tests pin that a worker dying on the job is pdf.ErrCrashed.
		u := newWalker(context.Background(), nil, archiveAt("/data/a.zip", "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
		u.pdfFailed(fmt.Errorf("%w: unexpected EOF", pdf.ErrCrashed), pdf.Limits{}, "a.pdf", 579, true)
		return causeRun{causes: u.causes}
	},
	"member-pdf-pages": func(t *testing.T) causeRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"two.pdf", string(testkit.PDF("one", "two"))}), "a.zip", limits)
	},
	"member-pdf-unparsable": func(t *testing.T) causeRun {
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"bad.pdf", "%PDF-1.4\nthis is not a pdf body\n"})
		u := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: testMemberLimits, Pool: testPool()})
		drainMembers(u)
		return causeRun{causes: u.causes}
	},
	"member-pdf-no-text": func(t *testing.T) causeRun {
		return walkCauses(testkit.WriteZip(t, filepath.Join(t.TempDir(), "fixture.zip"), testkit.Member{"scan.pdf", string(testkit.PDF("", ""))}), "a.zip", testMemberLimits)
	},
	"member-pdf-truncated": func(t *testing.T) causeRun {
		limits := testMemberLimits
		limits.MaxPDFPages = 1
		return walkMember(t, "dense.pdf", densePDF(t), limits)
	},
}

// readerAckWants is the note each producer's walk records.
var readerAckWants = map[string]model.Cause{
	"archive-corrupt":                  {Reason: model.ReasonCorrupt, Level: model.CauseArchive},
	"archive-corrupt-tar":              {Reason: model.ReasonCorrupt, Level: model.CauseArchive},
	"archive-damaged":                  {Reason: model.ReasonDamaged, Level: model.CauseArchive},
	"archive-member-count":             {Reason: model.ReasonMemberCountStop, Level: model.CauseArchive, Limit: 7},
	"archive-pdf-time":                 {Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: 120},
	"archive-pdf-time-cut":             {Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: 120},
	"archive-pdf-time-overrun":         {Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: 120},
	"archive-pdf-time-used-in-flight":  {Reason: model.ReasonPDFTime, Level: model.CauseArchive, Limit: 120},
	"archive-unpack-limit":             {Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 3000},
	"archive-unpack-limit-tar-gz":      {Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 3000},
	"archive-unreadable":               {Reason: model.ReasonUnreadable, Level: model.CauseArchive, Transient: true},
	"member-binary":                    {Reason: model.ReasonBinary, Level: model.CauseMember, Member: "raw/blob.bin", Size: 6},
	"member-nameless":                  {Reason: model.ReasonNameless, Level: model.CauseMember, Size: 16},
	"member-ooxml-incomplete-document": {Reason: model.ReasonDocumentIncomplete, Level: model.CauseMember, Member: "report.docx"},
	"member-ooxml-incomplete-workbook": {Reason: model.ReasonWorkbookIncomplete, Level: model.CauseMember, Member: "bad.xlsx"},
	"member-ooxml-truncated":           {Reason: model.ReasonTextTruncated, Level: model.CauseMember, Member: "big.xlsx", Limit: 31588},
	"member-ooxml-unparsable":          {Reason: model.ReasonOOXMLUnparsable, Level: model.CauseMember, Member: "dup.docx"},
	"member-pdf-crashed":               {Reason: model.ReasonPDFCrashed, Level: model.CauseMember, Member: "a.pdf", Size: 579},
	"member-pdf-no-text":               {Reason: model.ReasonPDFNoText, Level: model.CauseMember, Member: "scan.pdf", Size: 828},
	"member-pdf-pages":                 {Reason: model.ReasonPDFPages, Level: model.CauseMember, Member: "two.pdf", Size: 834, Limit: 1},
	"member-pdf-timeout":               {Reason: model.ReasonPDFTimeout, Level: model.CauseMember, Member: "slow.pdf", Size: 584, Limit: 30},
	"member-pdf-too-large":             {Reason: model.ReasonPDFTooLarge, Level: model.CauseMember, Member: "big.pdf", Size: 579, Limit: 100},
	"member-pdf-truncated":             {Reason: model.ReasonPDFTruncated, Level: model.CauseMember, Member: "dense.pdf", Limit: config.PDFPageText, Page: 1},
	"member-pdf-unparsable":            {Reason: model.ReasonPDFUnparsable, Level: model.CauseMember, Member: "bad.pdf", Size: 32},
	"member-pool":                      {Reason: model.ReasonPool, Level: model.CauseMember, Member: "big.txt", Size: 900, Limit: 3599},
	"member-size":                      {Reason: model.ReasonSize, Level: model.CauseMember, Member: "dir/big.txt", Size: 1500, Limit: 1000},
	"member-unopenable":                {Reason: model.ReasonUnreadable, Level: model.CauseMember, Member: "a.txt", Size: 9},
	"member-unreadable":                {Reason: model.ReasonUnreadable, Level: model.CauseMember, Member: "a.txt", Size: 18},
	"member-unreadable-transient":      {Reason: model.ReasonUnreadable, Level: model.CauseMember, Member: "m.txt", Size: 5, Transient: true},
}

func TestReaderCauses(t *testing.T) {
	require.Len(t, readerCauseProducers, len(readerAckWants))
	for id, produce := range readerCauseProducers {
		t.Run(id, func(t *testing.T) {
			want, ok := readerAckWants[id]
			require.True(t, ok, "no expected cause for %q", id)
			run := produce(t)
			require.Len(t, run.causes, 1, "%+v", run.causes)
			if run.fixtureSize != 0 {
				want.Size = run.fixtureSize
			}
			got := run.causes[0]
			wantErr := strings.HasPrefix(id, "archive-corrupt") || strings.Contains(id, "unreadable") || strings.Contains(id, "unparsable") ||
				id == "archive-damaged" || id == "member-unopenable"
			assert.Equal(t, wantErr, got.Err != nil, "the system's error goes with a read failure")
			got.Err = nil
			assert.Equal(t, want, got)
		})
	}
}

func TestWalkReservesPerMember(t *testing.T) {
	// One byte less than a member's need is the pool note; a PDF keeps only its text's copies.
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

func TestWalkCancelledWhileWaiting(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Member{"a.txt", "text\n"}, testkit.Member{"b.bin", "\x00\x01\x02"})
	pool := NewMemoryPool(1 << 20)
	other, _ := pool.Reserve(t.Context(), 1<<20)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := newWalker(ctx, nil, archiveAt(path, "a.zip"), WalkRequest{Limits: poolLimits, Pool: pool})
	assert.Empty(t, w.drain(nil))
	assert.Empty(t, w.causes, "a cancelled walk records nothing")
	other.Release()
	assert.Zero(t, pool.Used())
}
