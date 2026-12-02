package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
)

// testArchiveList is what every testdata/archives/test.* archive lists.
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
	tests := []struct {
		file     model.File
		expected []model.File
	}{
		{
			file:     model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", DisplayName: "test.zip", Suffix: ".zip"},
			expected: testArchiveList("../testdata/archives/test.zip", "test.zip"),
		},
		{
			file:     model.File{Path: "../testdata/archives/test.tar", Name: "test.tar", DisplayName: "test.tar", Suffix: ".tar"},
			expected: testArchiveList("../testdata/archives/test.tar", "test.tar"),
		},
		{
			file:     model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"},
			expected: testArchiveList("../testdata/archives/test.tar.gz", "test.tar.gz"),
		},
		{
			file:     model.File{Path: "../testdata/file.unsupported-suffix", Name: "config.toml.test", DisplayName: "config.toml.test", Suffix: ".test"},
			expected: []model.File{},
		},
	}
	for _, test := range tests {
		actual, stop, err := ListArchive(t.Context(), test.file, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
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

// TestStreamListMatchesDispatch: a one-byte unpack limit truncates exactly the
// listings that decompress a stream, which are the names of kind tar.gz.
func TestStreamListMatchesDispatch(t *testing.T) {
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
		{file: model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tgz", DisplayName: "test.tgz", Suffix: ".tgz"}},
	}
	for _, test := range fixtures {
		t.Run(test.file.Name, func(t *testing.T) {
			list, stop, err := ListArchive(t.Context(), test.file, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 1}, nil, nil)
			assert.NoError(t, err)
			want := model.Reason(0)
			if model.ArchiveKindOf(test.file.Name) == model.ArchiveTarGz {
				want = model.ReasonUnpackLimit
			}
			assert.Equal(t, want, stop,
				"a one-byte unpack limit must stop exactly the listings that decompress")
			assert.Len(t, list, test.members)
		})
	}
}

func TestList7Zip(t *testing.T) {
	actual, stop, err := list7Zip("../testdata/archives/test.7z", "test.7z", 1000, nil)
	assert.NoError(t, err)
	assert.Zero(t, stop)
	assert.ElementsMatch(t, testArchiveList("../testdata/archives/test.7z", "test.7z"), actual)
}

// TestListArchiveMemberCap: every format stops the walk at maxMembers
// and reports it, and the fixtures list completely one member above the cap.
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
			list, stop, err := ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 2, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
			assert.NoError(t, err)
			assert.Equal(t, model.ReasonMemberCount, stop, "3 members must bust a limit of 2")
			assert.Nil(t, list, "a truncated walk must not hand back a partial list")

			list, stop, err = ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 3, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
			assert.NoError(t, err)
			assert.Zero(t, stop)
			assert.Len(t, list, 3)
		})
	}
}

// poisonedTar returns tar bytes holding memberCount members of payloadSize
// bytes each, with every byte past member intactMembers overwritten by 0xff.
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

// TestListArchiveStopsAtMemberCap: the member cap ENDS the walk, it
// does not filter a full read.
func TestListArchiveStopsAtMemberCap(t *testing.T) {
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
			list, stop, err := ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: capMembers, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
			assert.NoError(t, err, "the walk must stop at the cap, short of the unreadable tail")
			assert.Equal(t, model.ReasonMemberCount, stop)
			assert.Nil(t, list)

			// A cap of 1000 never fires, so the same walk runs into the poisoned
			// tail and errors - that is what makes the NoError above meaningful.
			_, _, err = ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
			assert.ErrorIs(t, err, tar.ErrHeader)
		})
	}
}

// poisonedZip returns a zip of memberCount empty stored members whose central directory is
// overwritten with 0xff after its first record, so a read of the directory fails while the
// end-of-central-directory record stays intact.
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

// TestListZipChecksTheCountFirst: the zip member cap is checked
// against the entry count of the end-of-central-directory record, before the
// central directory is read.
func TestListZipChecksTheCountFirst(t *testing.T) {
	// 70000 members take a zip64 end record; its 16-bit count reads 0xffff,
	// under the cap of 66000, so only the zip64 count trips the cap.
	for _, tt := range []struct{ n, cap int }{{100, 10}, {70000, 66000}} {
		n := tt.n
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "capped.zip")
			assert.NoError(t, os.WriteFile(path, poisonedZip(t, n), 0o600))
			f := model.File{Path: path, Name: "capped.zip", DisplayName: "capped.zip", Suffix: ".zip"}

			list, stop, err := ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: tt.cap, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
			assert.NoError(t, err, "the count must be checked before the directory is read")
			assert.Equal(t, model.ReasonMemberCount, stop)
			assert.Nil(t, list)

			// Under the cap, the same list reads the directory and fails: that
			// is what makes the NoError above meaningful.
			_, _, err = ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: n, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
			assert.Error(t, err)
		})
	}
}

// TestListArchiveFailsClosed: a non-positive limit means "nothing
// qualifies", never "unlimited".
func TestListArchiveFailsClosed(t *testing.T) {
	f := model.File{Path: "../testdata/archives/test.zip", Name: "test.zip", DisplayName: "test.zip", Suffix: ".zip"}
	_, stop, err := ListArchive(t.Context(), f, config.Limits{MaxArchiveMemberCount: 0, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
	assert.NoError(t, err)
	assert.Equal(t, model.ReasonMemberCount, stop)
}

// TestListTarGzUnpackLimit: a small .tar.gz whose members declare a
// huge expansion stops the walk on the unpack limit, before the member cap
// could ever fire - the gzip-bomb case a member count alone never catches.
func TestListTarGzUnpackLimit(t *testing.T) {
	members := []testkit.Member{}
	for _, name := range []string{"m1.txt", "m2.txt", "m3.txt", "m4.txt"} {
		members = append(members, testkit.Member{name, strings.Repeat("A", 100*1024)})
	}
	path := filepath.Join(t.TempDir(), "bomb.tar.gz")
	testkit.WriteTarGz(t, path, members...)

	// Limit 256 KiB: the third member's declared size passes it.
	list, stop, err := listTarGz(path, "bomb.tar.gz", 1000, 256*1024, nil)
	assert.NoError(t, err)
	assert.Equal(t, model.ReasonUnpackLimit, stop)
	assert.Nil(t, list)

	// Same archive, room for all of it: the walk completes.
	list, stop, err = listTarGz(path, "bomb.tar.gz", 1000, 4*1024*1024, nil)
	assert.NoError(t, err)
	assert.Zero(t, stop)
	assert.Len(t, list, 4)
}

// TestListTarGzUnpackLimitDuringRead: many tiny members against a
// tiny limit pass it on headers and padding alone (they count too), which
// must read as a limit stop at the next header, not an error.
func TestListTarGzUnpackLimitDuringRead(t *testing.T) {
	var members []testkit.Member
	for i := 0; i < 8; i++ {
		members = append(members, testkit.Member{fmt.Sprintf("m%d.txt", i), "x"})
	}
	path := filepath.Join(t.TempDir(), "many.tar.gz")
	testkit.WriteTarGz(t, path, members...)

	list, stop, err := listTarGz(path, "many.tar.gz", 1000, 2000, nil)
	assert.NoError(t, err)
	assert.Equal(t, model.ReasonUnpackLimit, stop)
	assert.Nil(t, list)
}
