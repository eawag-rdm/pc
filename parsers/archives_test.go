package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadZipFileList(t *testing.T) {
	tests := []struct {
		filepath string
		expected []model.File
	}{
		{
			filepath: "../testdata/archives/test.zip",
			expected: []model.File{
				{Path: "../testdata/archives/test.zip", Name: "test/", RelPath: "test/", DisplayName: "test/", Size: 0, Suffix: "", ArchiveName: "test.zip"},
				{Path: "../testdata/archives/test.zip", Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", Size: 0, Suffix: "", ArchiveName: "test.zip"},
				{Path: "../testdata/archives/test.zip", Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: "test.zip"},
			},
		},
	}
	for _, test := range tests {
		actual, stop, err := readZipFileList(test.filepath, filepath.Base(test.filepath), 1000, nil)
		if err != nil {
			t.Errorf("Error: %v", err)
		}
		if stop != 0 {
			t.Errorf("unexpected truncation")
		}
		if !reflect.DeepEqual(actual, test.expected) {
			t.Errorf("Expected: %v, Actual: %v", test.expected, actual)
		}
	}
}

func TestReadTarFileList(t *testing.T) {
	tests := []struct {
		filepath string
		expected []model.File
	}{
		{
			filepath: "../testdata/archives/test.tar",
			expected: []model.File{
				{Path: "../testdata/archives/test.tar", Name: "test/", RelPath: "test/", DisplayName: "test/", Size: 0, Suffix: "", ArchiveName: "test.tar"},
				{Path: "../testdata/archives/test.tar", Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", Size: 0, Suffix: "", ArchiveName: "test.tar"},
				{Path: "../testdata/archives/test.tar", Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: "test.tar"},
			},
		},
	}
	for _, test := range tests {
		actual, stop, err := readTarFileList(test.filepath, filepath.Base(test.filepath), 1000, nil)
		if err != nil {
			t.Errorf("Error: %v", err)
		}
		if stop != 0 {
			t.Errorf("unexpected truncation")
		}
		if !reflect.DeepEqual(actual, test.expected) {
			t.Errorf("Expected: %v, Actual: %v", test.expected, actual)
		}
	}
}

func TestReadTarGzFileList(t *testing.T) {
	tests := []struct {
		filepath string
		expected []model.File
	}{
		{
			filepath: "../testdata/archives/test.tar.gz",
			expected: []model.File{
				{Path: "../testdata/archives/test.tar.gz", Name: "test/", RelPath: "test/", DisplayName: "test/", Size: 0, Suffix: "", ArchiveName: "test.tar.gz"},
				{Path: "../testdata/archives/test.tar.gz", Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", Size: 0, Suffix: "", ArchiveName: "test.tar.gz"},
				{Path: "../testdata/archives/test.tar.gz", Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: "test.tar.gz"},
			},
		},
	}
	for _, test := range tests {
		actual, stop, err := readTarGzFileList(test.filepath, filepath.Base(test.filepath), 1000, 100*1024*1024, nil)
		if err != nil {
			t.Errorf("Error: %v", err)
		}
		if stop != 0 {
			t.Errorf("unexpected truncation")
		}
		if !reflect.DeepEqual(actual, test.expected) {
			t.Errorf("Expected: %v, Actual: %v", test.expected, actual)
		}
	}
}
func TestReadArchiveFileList(t *testing.T) {
	tests := []struct {
		file     model.File
		expected []model.File
	}{
		{
			file: model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", DisplayName: "test.zip", Suffix: ".zip"},
			expected: []model.File{
				{Path: "../testdata/archives/test.zip", Name: "test/", RelPath: "test/", DisplayName: "test/", Size: 0, Suffix: "", ArchiveName: "test.zip"},
				{Path: "../testdata/archives/test.zip", Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", Size: 0, Suffix: "", ArchiveName: "test.zip"},
				{Path: "../testdata/archives/test.zip", Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: "test.zip"},
			},
		},
		{
			file: model.File{Path: "../testdata/archives/test.tar", Name: "test.tar", DisplayName: "test.tar", Suffix: ".tar"},
			expected: []model.File{
				{Path: "../testdata/archives/test.tar", Name: "test/", RelPath: "test/", DisplayName: "test/", Size: 0, Suffix: "", ArchiveName: "test.tar"},
				{Path: "../testdata/archives/test.tar", Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", Size: 0, Suffix: "", ArchiveName: "test.tar"},
				{Path: "../testdata/archives/test.tar", Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: "test.tar"},
			},
		},
		{
			file: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"},
			expected: []model.File{
				{Path: "../testdata/archives/test.tar.gz", Name: "test/", RelPath: "test/", DisplayName: "test/", Size: 0, Suffix: "", ArchiveName: "test.tar.gz"},
				{Path: "../testdata/archives/test.tar.gz", Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", Size: 0, Suffix: "", ArchiveName: "test.tar.gz"},
				{Path: "../testdata/archives/test.tar.gz", Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: "test.tar.gz"},
			},
		},
		{
			file:     model.File{Path: "../testdata/file.unsupported-suffix", Name: "config.toml.test", DisplayName: "config.toml.test", Suffix: ".test"},
			expected: []model.File{},
		},
	}
	for _, test := range tests {
		actual, stop, err := ReadArchiveFileList(test.file, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
		if err != nil {
			t.Errorf("Error: %v", err)
		}
		if stop != 0 {
			t.Errorf("unexpected truncation")
		}
		if !reflect.DeepEqual(actual, test.expected) {
			t.Errorf("Expected: %v, Actual: %v", test.expected, actual)
		}
	}
}

// TestIsStreamListArchiveMatchesDispatch keeps the predicate and
// ReadArchiveFileList's format dispatch in step: the unpack limit truncates
// the tar.gz reader alone, so a one-byte limit truncates exactly the
// walks that decompress a stream - and those are exactly the names the predicate
// must claim. It is an agreement check between the predicate and
// ReadArchiveFileList's dispatch for exactly the names listed below, no more.
func TestIsStreamListArchiveMatchesDispatch(t *testing.T) {
	fixtures := []struct {
		file    model.File
		members int // what a complete listing returns; 0 where the walk stops or the format is not listed
	}{
		{file: model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", DisplayName: "test.zip", Suffix: ".zip"}, members: 3},
		{file: model.File{Path: "../testdata/archives/test.tar", Name: "test.tar", DisplayName: "test.tar", Suffix: ".tar"}, members: 3},
		{file: model.File{Path: "../testdata/archives/test.7z", Name: "test.7z", DisplayName: "test.7z", Suffix: ".7z"}, members: 3},
		{file: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"}},
		// A bare .gz matches no branch of the dispatch, so the path behind the
		// name is never opened.
		{file: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.gz", DisplayName: "test.gz", Suffix: ".gz"}},
		// .tgz is a tar.gz: both the dispatch and the predicate claim it.
		{file: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tgz", DisplayName: "test.tgz", Suffix: ".tgz"}},
	}
	for _, test := range fixtures {
		t.Run(test.file.Name, func(t *testing.T) {
			list, stop, err := ReadArchiveFileList(test.file, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 1}, nil)
			assert.NoError(t, err)
			want := SkipKind(0)
			if IsStreamListArchive(test.file.Name) {
				want = SkipUnpackLimit
			}
			assert.Equal(t, want, stop,
				"a one-byte unpack limit must stop exactly the listings that decompress")
			assert.Len(t, list, test.members)
		})
	}
}

func TestArchiveNameClassification(t *testing.T) {
	tests := []struct {
		name      string
		supported bool
		stream    bool
	}{
		{"a.zip", true, false},
		{"B.ZIP", true, false},
		{"x.Zip", true, false},
		{"a.tar", true, false},
		{"A.7Z", true, false},
		{"data.TAR.GZ", true, true},
		{"data.Tar.Gz", true, true},
		{"data.tgz", true, true},
		{"DATA.TGZ", true, true},
		{"data.gz", false, false},
		{"data.txt", false, false},
		{"script.R", false, false},
		{"notes.cpp", false, false},
		{"data.npz", false, false},
		{"x.gz", false, false},
		{"7z", false, false},
		{"", false, false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.supported, IsSupportedArchive(tt.name), "IsSupportedArchive(%q)", tt.name)
		assert.Equal(t, tt.stream, IsStreamListArchive(tt.name), "IsStreamListArchive(%q)", tt.name)
	}
}

func TestRead7ZipFileList(t *testing.T) {
	tests := []struct {
		filepath string
		expected []model.File
	}{
		{
			filepath: "../testdata/archives/test.7z",
			expected: []model.File{
				{Path: "../testdata/archives/test.7z", Name: "test/", RelPath: "test/", DisplayName: "test/", Size: 0, Suffix: "", ArchiveName: "test.7z"},
				{Path: "../testdata/archives/test.7z", Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", Size: 0, Suffix: "", ArchiveName: "test.7z"},
				{Path: "../testdata/archives/test.7z", Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: "test.7z"},
			},
		},
	}
	for _, test := range tests {
		actual, stop, err := read7ZipFileList(test.filepath, filepath.Base(test.filepath), 1000, nil)
		if err != nil {
			t.Errorf("Error: %v", err)
		}
		if stop != 0 {
			t.Errorf("unexpected truncation")
		}
		if !reflect.DeepEqual(actual, test.expected) {
			assert.ElementsMatch(t, actual, test.expected)
		}
	}
}

// TestReadArchiveFileListMemberCap: every format stops the walk at maxMembers
// and reports it, and the fixtures list completely one member above the cap.
func TestReadArchiveFileListMemberCap(t *testing.T) {
	// Each fixture holds 3 entries.
	fixtures := []model.File{
		{Path: "../testdata/archives/test.zip", Name: "test.zip", DisplayName: "test.zip", Suffix: ".zip"},
		{Path: "../testdata/archives/test.tar", Name: "test.tar", DisplayName: "test.tar", Suffix: ".tar"},
		{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"},
		{Path: "../testdata/archives/test.7z", Name: "test.7z", DisplayName: "test.7z", Suffix: ".7z"},
	}
	for _, f := range fixtures {
		t.Run(f.Name, func(t *testing.T) {
			list, stop, err := ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: 2, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
			assert.NoError(t, err)
			assert.Equal(t, SkipMemberCount, stop, "3 members must bust a limit of 2")
			assert.Nil(t, list, "a truncated walk must not hand back a partial list")

			list, stop, err = ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: 3, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
			assert.NoError(t, err)
			assert.Zero(t, stop)
			assert.Len(t, list, 3)
		})
	}
}

// poisonedTar returns tar bytes holding memberCount members of payloadSize bytes
// each, with every byte past member intactMembers overwritten by 0xff. No tar
// header parses there, so a walk that reads that far ends in tar.ErrHeader
// instead of running to EOF.
func poisonedTar(t *testing.T, memberCount int, intactMembers int, payloadSize int) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	payload := bytes.Repeat([]byte("p"), payloadSize)
	poisonAt := 0
	for i := 0; i < memberCount; i++ {
		assert.NoError(t, tw.WriteHeader(&tar.Header{
			Name:     fmt.Sprintf("m%03d.txt", i),
			Mode:     0o600,
			Size:     int64(len(payload)),
			Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(payload)
		assert.NoError(t, err)
		if i == intactMembers-1 {
			// Flush pads the member out, so the offset is a block boundary.
			assert.NoError(t, tw.Flush())
			poisonAt = buf.Len()
		}
	}
	assert.NoError(t, tw.Close())
	raw := buf.Bytes()
	for i := poisonAt; i < len(raw); i++ {
		raw[i] = 0xff
	}
	return raw
}

// TestReadArchiveFileListStopsAtMemberCap: the member cap ENDS the walk, it does
// not filter a full read. The tar fixtures hold 100 members but turn to garbage
// one header past the cap, so nine tenths of the archive is bytes the walk must
// never touch. Collecting past the cap and running on to EOF reaches them and
// fails.
func TestReadArchiveFileListStopsAtMemberCap(t *testing.T) {
	const capMembers = 10

	dir := t.TempDir()
	raw := poisonedTar(t, 100, capMembers+1, 1024)
	tarPath := filepath.Join(dir, "capped.tar")
	assert.NoError(t, os.WriteFile(tarPath, raw, 0o600))

	tarGzPath := filepath.Join(dir, "capped.tar.gz")
	out, err := os.Create(tarGzPath)
	assert.NoError(t, err)
	gw := gzip.NewWriter(out)
	_, err = gw.Write(raw)
	assert.NoError(t, err)
	assert.NoError(t, gw.Close())
	assert.NoError(t, out.Close())

	fixtures := []model.File{
		{Path: tarPath, Name: "capped.tar", DisplayName: "capped.tar", Suffix: ".tar"},
		{Path: tarGzPath, Name: "capped.tar.gz", DisplayName: "capped.tar.gz", Suffix: ".gz"},
	}
	for _, f := range fixtures {
		t.Run(f.Name, func(t *testing.T) {
			list, stop, err := ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: capMembers, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
			assert.NoError(t, err, "the walk must stop at the cap, short of the unreadable tail")
			assert.Equal(t, SkipMemberCount, stop)
			assert.Nil(t, list)

			// A cap of 1000 never fires, so the same walk runs into the poisoned
			// tail and errors - that is what makes the NoError above meaningful.
			_, _, err = ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
			assert.ErrorIs(t, err, tar.ErrHeader)
		})
	}
}

// poisonedZip returns a zip of memberCount empty stored members whose central
// directory is overwritten with 0xff after its first record. archive/zip reads
// the whole directory before any count is known, so a read of it fails; the
// end-of-central-directory record (zip64 from 65535 members on) stays intact.
func poisonedZip(t *testing.T, memberCount int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	cdSize := 0
	for i := 0; i < memberCount; i++ {
		name := fmt.Sprintf("m%d", i)
		_, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		assert.NoError(t, err)
		cdSize += 46 + len(name)
	}
	assert.NoError(t, zw.Flush())
	cdStart := buf.Len()
	assert.NoError(t, zw.Close())
	raw := buf.Bytes()
	for i := cdStart + 46 + len("m0"); i < cdStart+cdSize; i++ {
		raw[i] = 0xff
	}
	return raw
}

// TestReadZipFileListChecksTheCountFirst: the zip member cap is checked against
// the entry count of the end-of-central-directory record, before the central
// directory is read. The fixtures' directories are garbage past the first
// record, so a list that reads them first fails instead of reporting the cap.
func TestReadZipFileListChecksTheCountFirst(t *testing.T) {
	// 70000 members take a zip64 end record; its 16-bit count reads 0xffff,
	// under the cap of 66000, so only the zip64 count trips the cap.
	for _, tt := range []struct{ n, cap int }{{100, 10}, {70000, 66000}} {
		n := tt.n
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "capped.zip")
			assert.NoError(t, os.WriteFile(path, poisonedZip(t, n), 0o600))
			f := model.File{Path: path, Name: "capped.zip", DisplayName: "capped.zip", Suffix: ".zip"}

			list, stop, err := ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: tt.cap, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
			assert.NoError(t, err, "the count must be checked before the directory is read")
			assert.Equal(t, SkipMemberCount, stop)
			assert.Nil(t, list)

			// Under the cap, the same list reads the directory and fails: that
			// is what makes the NoError above meaningful.
			_, _, err = ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: n, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
			assert.Error(t, err)
		})
	}
}

// TestReadZipFileListLyingCountIsCorrupt: an end record whose entry count
// cannot fit its directory is no evidence of size: the zip stays corrupt, as
// archive/zip finds it, and is not reported as over the cap.
func TestReadZipFileListLyingCountIsCorrupt(t *testing.T) {
	raw, err := os.ReadFile("../testdata/archives/test.zip")
	assert.NoError(t, err)
	end := bytes.LastIndex(raw, []byte("PK\x05\x06"))
	assert.Greater(t, end, 0)
	raw[end+8], raw[end+9] = 0x60, 0xea   // entries on this disk: 60000
	raw[end+10], raw[end+11] = 0x60, 0xea // total entries: 60000
	path := filepath.Join(t.TempDir(), "lying.zip")
	assert.NoError(t, os.WriteFile(path, raw, 0o600))

	f := model.File{Path: path, Name: "lying.zip", DisplayName: "lying.zip", Suffix: ".zip"}
	_, stop, err := ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: 10, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
	assert.Error(t, err)
	assert.Zero(t, stop)
}

// TestReadArchiveFileListFailsClosed: a non-positive limit means "nothing
// qualifies", never "unlimited".
func TestReadArchiveFileListFailsClosed(t *testing.T) {
	f := model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", DisplayName: "test.zip", Suffix: ".zip"}
	_, stop, err := ReadArchiveFileList(f, config.Limits{MaxArchiveMemberCount: 0, MaxUnpackedSize: 100 * 1024 * 1024}, nil)
	assert.NoError(t, err)
	assert.Equal(t, SkipMemberCount, stop)
}

// TestReadTarGzFileListUnpackLimit: a small .tar.gz whose members declare a
// huge expansion stops the walk on the unpack limit, before the member cap
// could ever fire - the gzip-bomb case a member count alone never catches.
func TestReadTarGzFileListUnpackLimit(t *testing.T) {
	members := []testkit.Member{}
	for _, name := range []string{"m1.txt", "m2.txt", "m3.txt", "m4.txt"} {
		members = append(members, testkit.Member{name, strings.Repeat("A", 100*1024)})
	}
	path := filepath.Join(t.TempDir(), "bomb.tar.gz")
	testkit.WriteTarGz(t, path, members...)

	// Limit 256 KiB: the third member's declared size passes it.
	list, stop, err := readTarGzFileList(path, "bomb.tar.gz", 1000, 256*1024, nil)
	assert.NoError(t, err)
	assert.Equal(t, SkipUnpackLimit, stop)
	assert.Nil(t, list)

	// Same archive, room for all of it: the walk completes.
	list, stop, err = readTarGzFileList(path, "bomb.tar.gz", 1000, 4*1024*1024, nil)
	assert.NoError(t, err)
	assert.Zero(t, stop)
	assert.Len(t, list, 4)
}

// writeTarGzHeaderOnly writes a .tar.gz holding one member HEADER that declares
// size bytes and no body at all (tw.Close is skipped on purpose - it would
// demand the missing bytes). Only a check on header.Size can end such a walk
// cleanly; draining the body hits an unexpected EOF instead.
func writeTarGzHeaderOnly(t *testing.T, path string, name string, size int64) {
	t.Helper()
	f, err := os.Create(path)
	assert.NoError(t, err)
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	assert.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, Typeflag: tar.TypeReg}))
	assert.NoError(t, gw.Close())
	assert.NoError(t, f.Close())
}

// writeTarGzPAXRun writes a .tar.gz of n back-to-back PAX 'x' headers of
// size bytes each, then one small member, or nothing at all when cut: tar.Next
// reads the whole run before it returns that member, or fails at the cut
// end. Go's writer will not write a bare 'x' header, so each is a regular
// header patched to type 'x'.
func writeTarGzPAXRun(t *testing.T, path string, n, size int, cut bool) {
	t.Helper()
	var hdr bytes.Buffer
	tw := tar.NewWriter(&hdr)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "pax", Mode: 0o600, Size: int64(size), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}))
	block := hdr.Bytes()[:512]
	block[156] = tar.TypeXHeader
	copy(block[148:156], "        ")
	sum := 0
	for _, b := range block {
		sum += int(b)
	}
	copy(block[148:156], fmt.Sprintf("%06o\x00 ", sum))
	value := strings.Repeat("v", size-len(fmt.Sprint(size))-len(" comment=\n"))
	record := fmt.Sprintf("%d comment=%s\n", size, value)
	require.Len(t, record, size)
	body := append([]byte(record), make([]byte, (512-size%512)%512)...)

	var raw bytes.Buffer
	for range n {
		raw.Write(block)
		raw.Write(body)
	}
	if !cut {
		tw = tar.NewWriter(&raw)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: 5, Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte("hello"))
		require.NoError(t, err)
		require.NoError(t, tw.Close())
	}

	f, err := os.Create(path)
	require.NoError(t, err)
	gw := gzip.NewWriter(f)
	_, err = gw.Write(raw.Bytes())
	require.NoError(t, err)
	require.NoError(t, gw.Close())
	require.NoError(t, f.Close())
}

// TestTarGzHeaderRunStops: a run of PAX headers is read inside one tar.Next,
// before any check of the walk; the gzip stream stops it once the count has
// passed the limit by headerSlack, in the listing and the content walk alike,
// instead of unpacking the whole run. The run is cut off at its end: a walk
// that read it all would end on the cut, not on the limit.
func TestTarGzHeaderRunStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "headers.tar.gz")
	const size = 64 << 10
	writeTarGzPAXRun(t, path, 2*headerSlack/size, size, true) // twice the slack
	const limit = 64 << 10
	bound := int64(limit + headerSlack + size + 1024)

	list, stop, err := readTarGzFileList(path, "headers.tar.gz", 1000, limit, nil)
	assert.NoError(t, err)
	assert.Equal(t, SkipUnpackLimit, stop)
	assert.Nil(t, list)

	w := newWalker(context.Background(), nil, archiveAt(path, "headers.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024, MaxUnpackedSize: limit, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, w.drain(nil))
	assert.Equal(t, []Skip{{Kind: SkipUnpackLimit, Level: SkipArchive, Limit: limit}}, w.skips)
	assert.LessOrEqual(t, w.unpacked.used, bound, "the run must stop within the slack, not be read to its end")

	// Control: a limit above the run reads it and reaches the member.
	writeTarGzPAXRun(t, path, 2*headerSlack/size, size, false)
	w = newWalker(context.Background(), nil, archiveAt(path, "headers.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024, MaxUnpackedSize: 3 * headerSlack, MaxArchiveMemberCount: 1000}})
	assert.Equal(t, []string{"a.txt"}, memberNames(w.drain(nil)))
	assert.Empty(t, w.skips)
}

// TestReadTarGzFileListHeaderPreCheck pins the pre-check that stops the walk on
// the DECLARED size: the member's body is absent, so the (stop, err) pair
// below is only reachable without pulling body bytes. Delete the pre-check and
// the drain fails with an unexpected EOF instead.
func TestReadTarGzFileListHeaderPreCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "declared.tar.gz")
	writeTarGzHeaderOnly(t, path, "huge.txt", 8*1024*1024)

	list, stop, err := readTarGzFileList(path, "declared.tar.gz", 1000, 256*1024, nil)
	assert.NoError(t, err)
	assert.Equal(t, SkipUnpackLimit, stop)
	assert.Nil(t, list)
}

// TestReadTarGzFileListUnpackLimitDuringRead: many tiny members against a
// tiny limit pass it on headers and padding alone (they count too), which
// must read as a limit stop at the next header, not an error.
func TestReadTarGzFileListUnpackLimitDuringRead(t *testing.T) {
	var members []testkit.Member
	for i := 0; i < 8; i++ {
		members = append(members, testkit.Member{fmt.Sprintf("m%d.txt", i), "x"})
	}
	path := filepath.Join(t.TempDir(), "many.tar.gz")
	testkit.WriteTarGz(t, path, members...)

	list, stop, err := readTarGzFileList(path, "many.tar.gz", 1000, 2000, nil)
	assert.NoError(t, err)
	assert.Equal(t, SkipUnpackLimit, stop)
	assert.Nil(t, list)
}

// TestReadTarGzFileListHugeLimit: the largest possible limit must not wrap
// the remaining room negative, which would truncate every tar.gz.
func TestReadTarGzFileListHugeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "small.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", "hello"}}...)

	list, stop, err := readTarGzFileList(path, "small.tar.gz", 1000, math.MaxInt64, nil)
	assert.NoError(t, err)
	assert.Zero(t, stop)
	assert.Len(t, list, 1)
}

// TestZipDirectoryBound: a zip whose central directory may span more than
// MaxZipDirectory is not listed, whatever its entry count says and with or
// without a junk test; the bound is read from the end record alone. The
// file is sparse: 65 MiB of nothing, then an end record whose directory
// starts at offset 0 and declares no entries.
func TestZipDirectoryBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var end [22]byte
	binary.LittleEndian.PutUint32(end[:], 0x06054b50)
	if _, err := f.WriteAt(end[:], MaxZipDirectory+1<<20); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, junk := range []func(string) bool{nil, func(string) bool { return false }} {
		list, stop, err := ReadArchiveFileList(archiveAt(path, "big.zip"), testMemberLimits, junk)
		if err != nil || stop != SkipZipDirectory || list != nil {
			t.Errorf("junk test %v: %d members, stop %v, err %v; want the directory bound", junk != nil, len(list), stop, err)
		}
	}

	// Just under the bound, the same file is listed (it has no entries).
	small := filepath.Join(t.TempDir(), "small.zip")
	f, err = os.Create(small)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(end[:], MaxZipDirectory-int64(len(end))); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, stop, _ := ReadArchiveFileList(archiveAt(small, "small.zip"), testMemberLimits, nil); stop == SkipZipDirectory {
		t.Error("a directory of exactly MaxZipDirectory bytes is refused")
	}
}
