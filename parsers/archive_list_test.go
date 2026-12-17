package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testArchiveList(path, archive string) []model.File {
	return []model.File{
		{Path: path, Name: "test/", RelPath: "test/", DisplayName: "test/", ArchiveName: archive},
		{Path: path, Name: "test/file2", RelPath: "test/file2", DisplayName: "test/file2", ArchiveName: archive},
		{Path: path, Name: "test/file1.txt", RelPath: "test/file1.txt", DisplayName: "test/file1.txt", Size: 6, Suffix: ".txt", ArchiveName: archive},
	}
}

func TestListZipReservesItsIndex(t *testing.T) {
	zip := model.File{Path: "../testdata/archives/test.zip", Name: "test.zip"}
	lim := config.Limits{MaxArchiveMemberCount: 1000}
	need := int64(len(testArchiveList(zip.Path, "test.zip"))) * config.ZipIndexEntry
	pool := NewMemoryPool(need)
	var used int64
	junk := func(string) bool { used = pool.Used(); return false }
	list, stop, err := ListArchive(t.Context(), zip, lim, junk, pool)
	assert.True(t, len(list) == 3 && stop == 0 && err == nil, "%v %v %v", list, stop, err)
	assert.Equal(t, need, used, "held while listing")
	assert.Zero(t, pool.Used())
	_, stop, _ = ListArchive(t.Context(), zip, lim, nil, NewMemoryPool(need-1))
	assert.Equal(t, model.ReasonPool, stop)
}

func TestListArchive(t *testing.T) {
	// A one-byte unpack limit stops only the tar.gz listing: the others decompress nothing.
	for _, name := range []string{"test.zip", "test.tar", "test.7z", "test.tar.gz"} {
		t.Run(name, func(t *testing.T) {
			f := model.File{Path: "../testdata/archives/" + name, Name: name}
			lim := config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 1}
			if name == "test.tar.gz" {
				lim.MaxUnpackedSize = 100 * 1024 * 1024
			}
			list, stop, err := ListArchive(t.Context(), f, lim, nil, testPool())
			assert.NoError(t, err)
			assert.Zero(t, stop)
			assert.ElementsMatch(t, testArchiveList(f.Path, name), list)
		})
	}
	list, stop, err := ListArchive(t.Context(), model.File{Path: "../testdata/file.unsupported-suffix", Name: "config.toml.test"}, testMemberLimits, nil, testPool())
	assert.True(t, len(list) == 0 && stop == 0 && err == nil, "not an archive: %v %v %v", list, stop, err)
}

func TestListArchiveMemberCap(t *testing.T) {
	// Each fixture holds 3 entries.
	fixtures := []model.File{
		{Path: "../testdata/archives/test.zip", Name: "test.zip", DisplayName: "test.zip", Suffix: ".zip"},
		{Path: "../testdata/archives/test.tar", Name: "test.tar", DisplayName: "test.tar", Suffix: ".tar"},
		{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"},
		{Path: "../testdata/archives/test.7z", Name: "test.7z", DisplayName: "test.7z", Suffix: ".7z"},
	}
	for _, f := range fixtures {
		t.Run(f.Name, func(t *testing.T) {
			list, stop, err := ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 2, MaxUnpackedSize: 100 * 1024 * 1024}, nil, testPool())
			assert.NoError(t, err)
			assert.Equal(t, model.ReasonMemberCount, stop, "3 members must bust a limit of 2")
			assert.Nil(t, list, "a truncated walk must not hand back a partial list")

			list, stop, err = ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 3, MaxUnpackedSize: 100 * 1024 * 1024}, nil, testPool())
			assert.NoError(t, err)
			assert.Zero(t, stop)
			assert.Len(t, list, 3)
		})
	}
}

// poisonedTar holds memberCount members; every byte past member intactMembers is 0xff.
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

func TestListArchiveStopsAtMemberCap(t *testing.T) {
	// Members past the cap are 0xff: the list must stop at the cap without reading them.
	raw := poisonedTar(t, 100, 11, 1024)
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, err := gw.Write(raw)
	require.NoError(t, err)
	require.NoError(t, gw.Close())
	for name, data := range map[string][]byte{"capped.tar": raw, "capped.tar.gz": gz.Bytes()} {
		t.Run(name, func(t *testing.T) {
			f := model.File{Path: testkit.WriteFile(t, filepath.Join(t.TempDir(), name), data), Name: name, DisplayName: name}
			list, stop, err := ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 10, MaxUnpackedSize: 100 << 20}, nil, testPool())
			assert.NoError(t, err)
			assert.Equal(t, model.ReasonMemberCount, stop)
			assert.Nil(t, list)
			_, _, err = ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 100 << 20}, nil, testPool())
			assert.ErrorIs(t, err, tar.ErrHeader, "without the cap the list reaches the 0xff tail")
		})
	}
}

// poisonedZip holds memberCount empty members; its directory is 0xff after the
// first record, the end record intact.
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

func TestListZipChecksTheCountFirst(t *testing.T) {
	// 70000 members take a zip64 end record whose 16-bit count reads 0xffff.
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "capped.zip"), poisonedZip(t, 70000))
	f := model.File{Path: path, Name: "capped.zip", DisplayName: "capped.zip"}
	list, stop, err := ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 66000, MaxUnpackedSize: 100 << 20}, nil, testPool())
	assert.NoError(t, err)
	assert.Equal(t, model.ReasonMemberCount, stop)
	assert.Nil(t, list)
	_, _, err = ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 70000, MaxUnpackedSize: 100 << 20}, nil, testPool())
	assert.Error(t, err, "under the cap the list reads the 0xff directory and fails")
}

func TestListTarGzUnpackLimit(t *testing.T) {
	members := []testkit.Member{}
	for _, name := range []string{"m1.txt", "m2.txt", "m3.txt", "m4.txt"} {
		members = append(members, testkit.Member{name, strings.Repeat("A", 100*1024)})
	}
	path := testkit.WriteTarGz(t, filepath.Join(t.TempDir(), "big.tar.gz"), members...)

	// The third member's declared size passes 256 KiB.
	list, stop, err := listTarGz(path, "big.tar.gz", 1000, 256*1024, nil)
	assert.NoError(t, err)
	assert.Equal(t, model.ReasonUnpackLimit, stop)
	assert.Nil(t, list)

	list, stop, err = listTarGz(path, "big.tar.gz", 1000, 4*1024*1024, nil)
	assert.NoError(t, err)
	assert.Zero(t, stop)
	assert.Len(t, list, 4)

	// Eight 1-byte members pass 2000 bytes on headers and padding alone.
	members = nil
	for i := range 8 {
		members = append(members, testkit.Member{fmt.Sprintf("m%d.txt", i), "x"})
	}
	path = testkit.WriteTarGz(t, filepath.Join(t.TempDir(), "many.tar.gz"), members...)
	list, stop, err = listTarGz(path, "many.tar.gz", 1000, 2000, nil)
	assert.NoError(t, err)
	assert.Equal(t, model.ReasonUnpackLimit, stop)
	assert.Nil(t, list)
}
