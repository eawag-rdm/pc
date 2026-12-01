package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// archiveAt is the archive File a walk test walks: a path and a name.
func archiveAt(path, name string) model.File {
	return model.File{Path: path, Name: name}
}

// walkAll walks an archive to its end and returns the members it handed over,
// in walk order, and its skips.
func walkAll(ctx context.Context, archive model.File, lim config.Limits, admit *config.Selector) ([]Member, []Skip) {
	w := newWalker(ctx, nil, archive, WalkRequest{Limits: lim, Admit: admit})
	return w.drain(nil), w.skips
}

// drain runs w to its end, filling names, and returns the members it handed
// over, in walk order. A test that reads the walk's state afterwards uses it.
func (w *walker) drain(names *model.ArchiveNameCollector) []Member {
	var got []Member
	w.walk(names, func(m Member) bool {
		got = append(got, m)
		return true
	})
	return got
}

// memberNames is the names of members, in order.
func memberNames(members []Member) []string {
	names := make([]string, len(members))
	for i, m := range members {
		names[i] = m.Name
	}
	return names
}

// testLimits is the generous limit set most walk tests run under, with the
// member size limit the test varies.
func testLimits(maxMemberSize int64) config.Limits {
	return config.Limits{MaxArchiveFileSize: maxMemberSize, MaxTotalArchiveMemory: 100 * 1024 * 1024, MaxArchiveMemberCount: 1000}
}

func TestIterareUnpackedFiles(t *testing.T) {
	tests := []struct {
		name     string
		filepath string
	}{
		{"Test with zip file", "../testdata/archives/test.zip"},
		{"Test with tar file", "../testdata/archives/test.tar"},
		{"Test with 7z file", "../testdata/archives/test.7z"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(1024*1024), nil)
			for _, m := range members {
				assert.NotEmpty(t, m.Name, "File name should not be empty")
			}
			count := len(members)
			assert.Equal(t, 1, count, "1 File expected in archive, as the second one is empty.")
		})
	}
}

func TestValidFileCount(t *testing.T) {
	tests := []struct {
		name     string
		filepath string
	}{
		{"Test with zip file", "../testdata/archives/ten_valid_files.zip"},
		{"Test with tar file", "../testdata/archives/ten_valid_files.tar"},
		{"Test with 7z file", "../testdata/archives/ten_valid_files.7z"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(1024*1024), nil)
			for _, m := range members {
				assert.NotEmpty(t, m.Name, "File name should not be empty")
			}
			count := len(members)
			assert.Equal(t, 10, count, "10 files expected in archive.")
		})
	}
}

func TestIterareEmpty(t *testing.T) {
	tests := []struct {
		name     string
		filepath string
	}{
		{"Empty zip", "../testdata/archives/only_folders.zip"},
		{"Empty tar", "../testdata/archives/only_folders.tar"},
		{"Empty 7z", "../testdata/archives/only_folders.7z"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(1024*1024), nil)
			assert.Empty(t, members, "Expected no valid files in archive")
		})
	}
}

func TestIterareUnpackedFilesMaxSize(t *testing.T) {
	tests := []struct {
		name        string
		filepath    string
		maxLen      int
		expectedLen int
	}{
		{"Zip with 2 files excluded (one empty, one too large)", "../testdata/archives/test.zip", 5, 0},
		{"Zip with one file accepted (one empty)", "../testdata/archives/test.zip", 10, 1},
		{"Tar with 2 files excluded (one empty, one too large)", "../testdata/archives/test.tar", 5, 0},
		{"Tar with one file accepted (one empty)", "../testdata/archives/test.tar", 10, 1},
		{"7z with 2 files excluded (one empty, one too large)", "../testdata/archives/test.7z", 5, 0},
		{"7z wwith one file accepted (one empty)", "../testdata/archives/test.7z", 10, 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(int64(test.maxLen)), nil)
			assert.Equal(t, test.expectedLen, len(members))
		})
	}
}

func TestIteratorEdgeCases(t *testing.T) {
	tests := []struct {
		name        string
		filepath    string
		maxSize     int
		expectedLen int
	}{
		{"Empty ZIP", "../testdata/archives/empty.zip", 1024, 0},
		{"Empty TAR", "../testdata/archives/empty.tar", 1024, 0},
		{"Empty 7Z", "../testdata/archives/empty.7z", 1024, 0},
		{"Huge ZIP", "../testdata/archives/huge_file.zip", 1024, 0},
		{"Huge TAR", "../testdata/archives/huge_file.tar", 1024, 0},
		{"Huge 7Z", "../testdata/archives/huge_file.7z", 1024, 0},
		{"Mixed ZIP", "../testdata/archives/mixed.zip", 1024, 1},
		{"Mixed TAR", "../testdata/archives/mixed.tar", 1024, 1},
		{"Mixed 7Z", "../testdata/archives/mixed.7z", 1024, 1},
		{"Mixed ZIP All", "../testdata/archives/mixed.zip", 20000, 2},
		{"Mixed TAR All", "../testdata/archives/mixed.tar", 20000, 2},
		{"Mixed 7Z All", "../testdata/archives/mixed.7z", 20000, 2},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(int64(test.maxSize)), nil)
			for _, m := range members {
				assert.NotEmpty(t, m.Name)
				assert.Greater(t, len(m.Content), 0)
			}
			assert.Equal(t, test.expectedLen, len(members))
		})
	}
}

// memberSpec is one member filter's declaration: the patterns a row carries,
// under the frame the rows share - matched over the full member path, and
// case-insensitively, which a [[rule]] does not do by default. The frame is the
// fixture's own choice, not a reading anything forces.
//
// Three benchmarks in archive_iterator_bench_test.go compile through it too, so
// editing the frame to suit a table row moves their numbers.
func memberSpec(include, exclude []string) config.SelectorSpec {
	return config.SelectorSpec{Rule: "test", Subject: "path", IgnoreCase: true, Include: include, Exclude: exclude}
}

// mustMemberFilter compiles one member selector through the only constructor
// production has, so a row's verdict is the production matcher's and not a
// test-only reading of it. A compile failure aborts the row - degrading to an
// unfiltered iterator would assert nothing.
func mustMemberFilter(t *testing.T, spec config.SelectorSpec) *config.Selector {
	t.Helper()
	sel, err := config.CompileSelector(spec)
	require.NoError(t, err)
	return &sel
}

func TestFiltersDuringArchiveIteration(t *testing.T) {
	// The archive member filter: each row's config.SelectorSpec, compiled by
	// config.CompileSelector and read by admitMember as production does, over every
	// archive format. The rows pin that a member is admitted when it fits the
	// size limit and matches an include pattern AND no exclude pattern; that a
	// quoted pattern matches as a literal substring, case-insensitively; and
	// that patterns see the full member path, not the basename.
	//
	// The one_of_each archives contain:
	// - an empty file
	// - a valid file with a size of 175 kB
	// - a valid file with a size of 1.2 MB
	// - a valid file with a size of 2.3 MB
	// - a binary file with a size of 1 MB
	// - a valid file to include (white/to_be_whitelisted.wlst)
	// - a valid file to exclude (black/to_be_blacklisted.blst)
	//
	// The filter_semantics archives (built by
	// testdata/archives/gen_filter_semantics.go) contain four small text
	// members, chosen so that a literal reading and a regex reading of the
	// same pattern disagree:
	// - app.log             regex `.*\.log$` selects it, the literal never does
	// - temp.*.txt          the only member holding the literal text `temp.*`
	// - temporary_notes.txt regex `temp.*` selects it, the literal never does
	// - UPPER_CASE.TXT      uppercase name, reached by a lowercase pattern only
	//                       because the rule matches with ignoreCase
	baseTests := []struct {
		name          string
		baseFile      string
		maxLen        int
		filter        config.SelectorSpec
		unpackedFiles []string
	}{
		{"Archive with maxSize filter", "one_of_each", 2 * 1024 * 1024, memberSpec(nil, nil), []string{"large_valid.txt", "very_large_but_valid.txt", "black/to_be_blacklisted.blst", "white/to_be_whitelisted.wlst"}},
		{"Archive with smaller maxSize filter", "one_of_each", 0.5 * 1024 * 1024, memberSpec(nil, nil), []string{"large_valid.txt", "black/to_be_blacklisted.blst", "white/to_be_whitelisted.wlst"}},
		{"Archive with include filter", "one_of_each", 2 * 1024 * 1024, memberSpec([]string{`\.wlst`}, nil), []string{"white/to_be_whitelisted.wlst"}},
		{"Archive with include filter 2", "one_of_each", 2 * 1024 * 1024, memberSpec([]string{"to_be_whitelisted"}, nil), []string{"white/to_be_whitelisted.wlst"}},
		{"Archive with exclude filter", "one_of_each", 2 * 1024 * 1024, memberSpec(nil, []string{`\.blst`}), []string{"large_valid.txt", "very_large_but_valid.txt", "white/to_be_whitelisted.wlst"}},
		{"Archive with overlapping filters", "one_of_each", 0.5 * 1024 * 1024, memberSpec(nil, []string{`\.blst`}), []string{"large_valid.txt", "white/to_be_whitelisted.wlst"}},
		{"Archive with overlapping filters 2", "one_of_each", 10, memberSpec([]string{"wlst"}, nil), []string{}},
		// The quoted metacharacters match themselves: no member path holds the
		// text `.*\.log$`, so the include admits nothing and the exclude excludes
		// nothing - app.log survives both.
		{"Archive with include `.*\\.log$`", "filter_semantics", 2 * 1024 * 1024, memberSpec([]string{`\.\*\\\.log\$`}, nil), []string{}},
		{"Archive with exclude `.*\\.log$`", "filter_semantics", 2 * 1024 * 1024, memberSpec(nil, []string{`\.\*\\\.log\$`}), []string{"app.log", "temp.*.txt", "temporary_notes.txt", "UPPER_CASE.TXT"}},
		// `temp.*` reaches only the member that spells it out, never the one a
		// regex would reach through `.*`.
		{"Archive with include `temp.*`", "filter_semantics", 2 * 1024 * 1024, memberSpec([]string{`temp\.\*`}, nil), []string{"temp.*.txt"}},
		// A glob-shaped entry survives as a literal: quoting turns what RE2 would
		// reject as a regex into a pattern matching the text `*.txt`.
		{"Archive with include `*.txt`", "filter_semantics", 2 * 1024 * 1024, memberSpec([]string{`\*\.txt`}, nil), []string{"temp.*.txt"}},
		// Matching is case-insensitive in both directions.
		{"Archive with lowercase include `upper_case`", "filter_semantics", 2 * 1024 * 1024, memberSpec([]string{"upper_case"}, nil), []string{"UPPER_CASE.TXT"}},
		{"Archive with uppercase exclude `TEMPORARY`", "filter_semantics", 2 * 1024 * 1024, memberSpec(nil, []string{"TEMPORARY"}), []string{"app.log", "temp.*.txt", "UPPER_CASE.TXT"}},
		// Matching runs over the full member path, so a directory component is
		// a usable pattern - a basename-only subject would admit nothing here.
		{"Archive with include on a directory component", "one_of_each", 2 * 1024 * 1024, memberSpec([]string{"white/"}, nil), []string{"white/to_be_whitelisted.wlst"}},
		// Both lists set: include AND NOT exclude, so `temp` restricts what the
		// exclude leaves - UPPER_CASE.TXT is not admitted.
		{"Archive with include `temp` and exclude `.log`", "filter_semantics", 2 * 1024 * 1024, memberSpec([]string{"temp"}, []string{`\.log`}), []string{"temp.*.txt", "temporary_notes.txt"}},
	}

	var tests []struct {
		name          string
		filepath      string
		maxLen        int
		filter        config.SelectorSpec
		unpackedFiles []string
	}

	formats := []string{".zip", ".7z", ".tar"}

	// one_of_each.7z is one solid LZMA block that every row would decode
	// anew. The 7z rows read its members stored instead, copied from the zip:
	// the same input to the filter at a fraction of the cost. Other tests walk
	// the solid fixture.
	zr, err := zip.OpenReader("../testdata/archives/one_of_each.zip")
	require.NoError(t, err)
	var stored []namedText
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(rc)
		require.NoError(t, err)
		rc.Close()
		stored = append(stored, namedText{f.Name, string(data)})
	}
	require.NoError(t, zr.Close())
	oneOfEach7z := sevenZipStored(t, stored)

	for _, base := range baseTests {
		for _, ext := range formats {
			path := fmt.Sprintf("../testdata/archives/%s%s", base.baseFile, ext)
			if base.baseFile == "one_of_each" && ext == ".7z" {
				path = oneOfEach7z
			}
			tests = append(tests, struct {
				name          string
				filepath      string
				maxLen        int
				filter        config.SelectorSpec
				unpackedFiles []string
			}{
				name:          fmt.Sprintf("%s (%s)", base.name, ext),
				filepath:      path,
				maxLen:        base.maxLen,
				filter:        base.filter,
				unpackedFiles: base.unpackedFiles,
			})
		}
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(int64(test.maxLen)), mustMemberFilter(t, test.filter))
			assert.ElementsMatch(t, test.unpackedFiles, memberNames(members), "the walk must yield exactly the expected members")
		})
	}
}

// TestArchiveFilterRejectsInvalidPatterns pins the boundary the frozen table
// stops at: the iterator's filter is constructible only through
// config.CompileSelector, which refuses what the old literal matcher swallowed - an
// empty entry (inert then) and an uncompilable regex (a plain literal then).
// The transitional translation dropped an empty entry before compiling, and the
// frozen table held rows for the inputs that reached it that way; the
// translation is gone, so this rejection is the whole story for them.
func TestArchiveFilterRejectsInvalidPatterns(t *testing.T) {
	for _, spec := range []config.SelectorSpec{
		{Rule: "member", Subject: "path", IgnoreCase: true, Include: []string{""}},
		{Rule: "member", Subject: "path", IgnoreCase: true, Exclude: []string{""}},
		{Rule: "member", Subject: "path", IgnoreCase: true, Include: []string{"temp", ""}},
		// The receipt for the deleted "empty and non-empty whitelist entries"
		// row: the sibling above covers the same class, this one covers that
		// row's own input.
		{Rule: "member", Subject: "path", IgnoreCase: true, Include: []string{"", `temp\.\*`}},
	} {
		_, err := config.CompileSelector(spec)
		assert.ErrorContains(t, err, "empty pattern", "%+v must not compile into a member filter", spec)
	}

	// The uncompilable regex is refused by a different error.
	_, err := config.CompileSelector(config.SelectorSpec{Rule: "member", Subject: "path", IgnoreCase: true, Include: []string{"("}})
	assert.Error(t, err, "an uncompilable regex must not compile into a member filter")
}

// TestAdmitMemberEmptyName pins the declared flip for the nameless member a
// crafted archive can hold: the old matcher short-circuited an empty subject as
// "matches", so a blacklist rejected it and a whitelist admitted it. Patterns
// now match it like any other subject, inverting both verdicts.
func TestAdmitMemberEmptyName(t *testing.T) {
	include, err := config.CompileSelector(config.SelectorSpec{Rule: "member", Subject: "path", IgnoreCase: true, Include: []string{"temp"}})
	require.NoError(t, err)
	exclude, err := config.CompileSelector(config.SelectorSpec{Rule: "member", Subject: "path", IgnoreCase: true, Exclude: []string{"temp"}})
	require.NoError(t, err)

	limits := config.Limits{MaxArchiveFileSize: 1024, MaxTotalArchiveMemory: 1024, MaxArchiveMemberCount: 10}
	assert.False(t, newWalker(context.Background(), nil, archiveAt("x.zip", "x.zip"), WalkRequest{Limits: limits, Admit: &include}).admitMember(""),
		"a whitelist admitted the nameless member before, and rejects it now")
	assert.True(t, newWalker(context.Background(), nil, archiveAt("x.zip", "x.zip"), WalkRequest{Limits: limits, Admit: &exclude}).admitMember(""),
		"a blacklist rejected the nameless member before, and admits it now")
	assert.True(t, newWalker(context.Background(), nil, archiveAt("x.zip", "x.zip"), WalkRequest{Limits: limits}).admitMember(""),
		"an unfiltered walk admits it either way")
}

// TestArchiveMemberFilterSubject: the walk matches the subject the filter
// declares - the full member path, or its base name for subject "name".
func TestArchiveMemberFilterSubject(t *testing.T) {
	archive := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{
		{"sub/notes.txt", "member text\n"},
		{"sub/data.csv", "a,b\n"},
	}...)
	members := func(t *testing.T, spec config.SelectorSpec) []string {
		t.Helper()
		sel, err := config.CompileSelector(spec)
		assert.NoError(t, err)
		got, _ := walkAll(context.Background(), archiveAt(archive, "members.zip"),
			config.Limits{MaxArchiveFileSize: 1024, MaxTotalArchiveMemory: 1024 * 1024, MaxArchiveMemberCount: 10}, &sel)
		names := memberNames(got)
		sort.Strings(names)
		return names
	}

	assert.Equal(t, []string{"sub/data.csv", "sub/notes.txt"},
		members(t, config.SelectorSpec{Rule: "member", Subject: "path", Include: []string{"sub/"}}),
		"subject path sees the directory component")
	assert.Empty(t, members(t, config.SelectorSpec{Rule: "member", Subject: "name", Include: []string{"sub/"}}),
		"subject name never sees the directory component")
	assert.Equal(t, []string{"sub/notes.txt"},
		members(t, config.SelectorSpec{Rule: "member", Subject: "name", Include: []string{"notes"}}),
		"subject name matches the base name")
}

func TestSkippingALotOfFiles(t *testing.T) {
	tests := []struct {
		name     string
		filepath string
	}{
		{"A lot of empty files in ZIP", "../testdata/archives/a_lot_of_empty_files.zip"},
		{"A lot of empty files in TAR", "../testdata/archives/a_lot_of_empty_files.tar"},
		{"A lot of empty files in 7Z", "../testdata/archives/a_lot_of_empty_files.7z"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(1024), nil)
			assert.Empty(t, members, "Expected no files in archive")
		})
	}
}

func TestALotOfBinaryFiles(t *testing.T) {
	tests := []struct {
		name     string
		filepath string
	}{
		{"A lot of empty files in ZIP", "../testdata/archives/a_lot_of_binary_files.zip"},
		{"A lot of empty files in 7z", "../testdata/archives/a_lot_of_binary_files.7z"},
		{"A lot of empty files in TAR", "../testdata/archives/a_lot_of_binary_files.tar"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parts := strings.Split(test.filepath, "/")
			filename := parts[len(parts)-1]
			members, _ := walkAll(context.Background(), archiveAt(test.filepath, filename), testLimits(1024), nil)
			assert.Empty(t, members, "Expected only binary files in archive, so nothing to read")
		})
	}
}

func TestArchiveIterator_MemberSizeSkipEmitsMessages(t *testing.T) {
	formats := []string{".zip", ".tar", ".7z"}
	for _, ext := range formats {
		t.Run("size skip "+ext, func(t *testing.T) {
			path := "../testdata/archives/one_of_each" + ext
			filename := "one_of_each" + ext

			// maxLen 0.5MB excludes the 1.2MB and 2.3MB members by size while the
			// total-memory budget (generous) is not the cause.
			_, skips := walkAll(context.Background(), archiveAt(path, filename), testLimits(int64(0.5*1024*1024)), nil)

			if len(skips) == 0 {
				t.Fatalf("expected at least one member size-skip message for %s", ext)
			}
			for _, m := range skips {
				if m.Kind != SkipSize {
					t.Errorf("expected a member size skip, got %+v", m)
				}
				if m.Member == "" {
					t.Errorf("expected the member named, got %+v", m)
				}
				if m.Size <= m.Limit || m.Limit != int64(0.5*1024*1024) {
					t.Errorf("expected the size over the member limit, got %+v", m)
				}
			}
		})
	}
}

// sniffTrapReader serves its data and fails the test on any read past it —
// structural proof that binary members are never read beyond the sample.
type sniffTrapReader struct {
	t    *testing.T
	data []byte
	pos  int
}

func (r *sniffTrapReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		r.t.Fatal("sniffThenRead read past the 512-byte sample on a binary member")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func TestSniffThenRead(t *testing.T) {
	it := newWalker(context.Background(), nil, archiveAt("x", "x.zip"), WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	text := func(n int) string { return strings.Repeat("a", n) }

	t.Run("binary aborts after sample", func(t *testing.T) {
		r := &sniffTrapReader{t: t, data: make([]byte, 512)}
		isText, content, overrun, err := it.sniffThenRead(r, "m", 1<<20)
		assert.NoError(t, err)
		assert.False(t, isText)
		assert.False(t, overrun)
		assert.Nil(t, content)
	})
	t.Run("text exact declared size", func(t *testing.T) {
		isText, content, overrun, err := it.sniffThenRead(strings.NewReader(text(600)), "m", 600)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.False(t, overrun)
		assert.Equal(t, text(600), string(content))
	})
	t.Run("text shorter than declared", func(t *testing.T) {
		isText, content, overrun, err := it.sniffThenRead(strings.NewReader(text(600)), "m", 1000)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.False(t, overrun)
		assert.Equal(t, text(600), string(content))
	})
	t.Run("much shorter than declared releases the backing array", func(t *testing.T) {
		isText, content, overrun, err := it.sniffThenRead(strings.NewReader(text(600)), "m", 1024*1024)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.False(t, overrun)
		assert.Equal(t, text(600), string(content))
		assert.Equal(t, len(content), cap(content), "declared-size backing must be released")
	})
	t.Run("tiny text member", func(t *testing.T) {
		isText, content, overrun, err := it.sniffThenRead(strings.NewReader(text(10)), "m", 10)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.False(t, overrun)
		assert.Equal(t, text(10), string(content))
	})
	t.Run("stream longer than declared is overrun", func(t *testing.T) {
		isText, content, overrun, err := it.sniffThenRead(strings.NewReader(text(700)), "m", 600)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.True(t, overrun)
		assert.Nil(t, content)
	})
	t.Run("sample already exceeds declared is overrun", func(t *testing.T) {
		isText, content, overrun, err := it.sniffThenRead(strings.NewReader(text(600)), "m", 10)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.True(t, overrun)
		assert.Nil(t, content)
	})
	t.Run("empty stream is text, as an empty file is", func(t *testing.T) {
		isText, content, overrun, err := it.sniffThenRead(strings.NewReader(""), "m", 100)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.False(t, overrun)
		assert.Empty(t, content)
	})
	t.Run("a text name decides without the sample", func(t *testing.T) {
		isText, content, _, err := it.sniffThenRead(strings.NewReader("a\x00b"), "notes.txt", 3)
		assert.NoError(t, err)
		assert.True(t, isText)
		assert.Equal(t, "a\x00b", string(content))
	})
}

func TestZipBinaryBombAbortedAfterSniff(t *testing.T) {
	// Deflate bomb with a corrupt tail: one stored block of 4096 binary bytes,
	// then a reserved block type. Reading past the sample would error; the
	// sniff-abort path never touches the corrupt region and iteration proceeds
	// cleanly to the text member behind it.
	var raw bytes.Buffer
	raw.WriteByte(0x00) // BFINAL=0, BTYPE=00 (stored)
	assert.NoError(t, binary.Write(&raw, binary.LittleEndian, uint16(4096)))
	assert.NoError(t, binary.Write(&raw, binary.LittleEndian, ^uint16(4096)))
	raw.Write(make([]byte, 4096))
	raw.Write([]byte{0x07, 0xff, 0xff, 0xff}) // BFINAL=1, BTYPE=11 (reserved) = corrupt

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "bomb.bin",
		Method:             zip.Deflate,
		UncompressedSize64: 1 << 20,
		CompressedSize64:   uint64(raw.Len()),
	})
	assert.NoError(t, err)
	_, err = w.Write(raw.Bytes())
	assert.NoError(t, err)
	tw, err := zw.Create("readme.txt")
	assert.NoError(t, err)
	text := []byte(strings.Repeat("plain text content\n", 40))
	_, err = tw.Write(text)
	assert.NoError(t, err)
	assert.NoError(t, zw.Close())

	path := filepath.Join(t.TempDir(), "bomb.zip")
	assert.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	nfi := newWalker(context.Background(), nil, archiveAt(path, "bomb.zip"), WalkRequest{Limits: testLimits(2 * 1024 * 1024)})
	members := nfi.drain(nil)
	assert.Equal(t, []string{"readme.txt"}, memberNames(members))
	for _, m := range members {
		assert.Equal(t, text, m.Content)
	}
	assert.Equal(t, int64(len(text)), nfi.used, "bomb must not be charged")
	assert.Equal(t, []Skip{{Kind: SkipBinary, Level: SkipMember, Member: "bomb.bin", Size: 1 << 20}}, nfi.skips)
}

func TestArchiveIterator_7zDeclaredSizeGate(t *testing.T) {
	// One member: the budget can sit on either side of the gate.
	path := lzma2Archive(t)
	declared := int64(len(sevenZipText))

	// Budget just under declared/4 -> rejected before any decompression.
	nfi := newWalker(context.Background(), nil, archiveAt(path, "lzma2.7z"), WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 10 * 1024 * 1024, MaxTotalArchiveMemory: declared/config.DecompressionBudgetFactor - 1, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, nfi.drain(nil))
	skips := nfi.skips
	if assert.Len(t, skips, 1) {
		assert.Equal(t, SkipDeclaredSize, skips[0].Kind)
		assert.Empty(t, skips[0].Member, "an archive-level skip names no member")
	}
	assert.Equal(t, int64(0), nfi.used)

	// Budget above sum/4: gate passes, scan proceeds.
	ok, _ := walkAll(context.Background(), archiveAt(path, "lzma2.7z"), config.Limits{MaxArchiveFileSize: 10 * 1024 * 1024, MaxTotalArchiveMemory: 4 << 10, MaxArchiveMemberCount: 1000}, nil)
	assert.NotEmpty(t, ok)
}

func TestTarGzNormalScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ok.tar.gz")
	text := []byte(strings.Repeat("text line\n", 1000))
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", string(text)}, {"b.txt", string(text)}}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "ok.tar.gz"), WalkRequest{Limits: testLimits(1024 * 1024)})
	members := nfi.drain(nil)
	for _, m := range members {
		assert.Equal(t, text, m.Content)
	}
	assert.Equal(t, 2, len(members))
	assert.Equal(t, int64(2*len(text)), nfi.used)
}

// TestArchiveIteratorOpensCaseFoldedAndTgzNames checks that an upper-case
// extension and .tgz reach their readers instead of the unsupported branch.
func TestArchiveIteratorOpensCaseFoldedAndTgzNames(t *testing.T) {
	text := []byte("text line\n")
	zipPath := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"a.txt", string(text)}}...)
	tgzPath := filepath.Join(t.TempDir(), "data.tgz")
	testkit.WriteTarGz(t, tgzPath, []testkit.Member{{"a.txt", string(text)}}...)

	for _, tc := range []struct{ path, name string }{{zipPath, "B.ZIP"}, {tgzPath, "data.tgz"}} {
		t.Run(tc.name, func(t *testing.T) {
			members, _ := walkAll(context.Background(), archiveAt(tc.path, tc.name), testLimits(1024*1024), nil)
			for _, m := range members {
				assert.Equal(t, text, m.Content)
			}
			assert.Equal(t, []string{"a.txt"}, memberNames(members))
		})
	}
}

func TestTarGzWalkCapStopsIteration(t *testing.T) {
	// Three 2 MB members with a 1 MB budget: every member is memory-skipped,
	// but the drains still count against the 4 MB walk cap -> iteration stops
	// with an archive-level acknowledgement instead of decompressing all 6 MB.
	path := filepath.Join(t.TempDir(), "big.tar.gz")
	big := bytes.Repeat([]byte("A"), 2*1024*1024)
	testkit.WriteTarGz(t, path, []testkit.Member{{"m1.txt", string(big)}, {"m2.txt", string(big)}, {"m3.txt", string(big)}}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "big.tar.gz"), WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 10 * 1024 * 1024, MaxTotalArchiveMemory: 1024 * 1024, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, nfi.drain(nil))

	foundWalkStop := false
	for _, m := range nfi.skips {
		if m.Kind == SkipWalkCap {
			foundWalkStop = true
		}
		assert.NotEqual(t, SkipDamaged, m.Kind, "the walk cap is not damage")
	}
	assert.True(t, foundWalkStop, "expected walk-cap acknowledgement, got %+v", nfi.skips)
	assert.LessOrEqual(t, nfi.counter.count, nfi.counter.limit+64*1024, "decompression must stop within one chunk of the cap")
}

func TestTarGzWalkCapSingleHugeMember(t *testing.T) {
	// One member alone busts the cap: the header pre-check stops the scan
	// before ANY of its content is decompressed.
	path := filepath.Join(t.TempDir(), "huge.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"huge.txt", strings.Repeat("B", 20*1024*1024)}}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "huge.tar.gz"), WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 1024 * 1024, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, nfi.drain(nil))

	foundWalkStop := false
	for _, m := range nfi.skips {
		if m.Kind == SkipWalkCap {
			foundWalkStop = true
		}
	}
	assert.True(t, foundWalkStop)
	assert.Less(t, nfi.counter.count, int64(64*1024), "only tar headers may be decompressed")
}

func TestTarGzWalkCapOverflowingDeclaredSize(t *testing.T) {
	// A crafted claim of math.MaxInt64 must take the same stop as the honest
	// huge member above: added to the bytes already decompressed it wraps
	// negative and reads as "fits", so only a subtraction against the remaining
	// budget catches it. Accepting the wrap hands the member on to the
	// per-member size gate, which acknowledges it by name instead of stopping
	// the archive.
	path := filepath.Join(t.TempDir(), "overflow.tar.gz")
	writeTarGzHeaderOnly(t, path, "huge.txt", math.MaxInt64)

	// Budget 4 x 64 KiB = 256 KiB.
	nfi := newWalker(context.Background(), nil, archiveAt(path, "overflow.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 64 * 1024, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, nfi.drain(nil))

	msgs := nfi.skips
	if assert.Len(t, msgs, 1, "one archive-level stop, no member-level ack") {
		assert.Equal(t, SkipWalkCap, msgs[0].Kind)
	}
}

// TestTarGzWalkCapDuringRead: many tiny members against a tiny budget trip
// the byte counter inside tar.Next (padding and header blocks count too), not
// the header-size check. The skip carries the budget, the number its note
// names - not the memory limit it is derived from.
func TestTarGzWalkCapDuringRead(t *testing.T) {
	var members []testkit.Member
	for i := 0; i < 8; i++ {
		members = append(members, testkit.Member{fmt.Sprintf("m%d.txt", i), "x"})
	}
	path := filepath.Join(t.TempDir(), "many.tar.gz")
	testkit.WriteTarGz(t, path, members...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "many.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024, MaxTotalArchiveMemory: 500, MaxArchiveMemberCount: 1000}})
	nfi.drain(nil)
	assert.Equal(t, []Skip{{Kind: SkipWalkCap, Level: SkipArchive, Limit: 2000}}, nfi.skips, "budget 4 x 500")
}

func TestTarGzWalkCapBudgetSaturates(t *testing.T) {
	// A huge configured memory budget must saturate the walk cap instead of
	// wrapping it, which would stop every tar.gz at its first member (or, for
	// budgets that wrap to around MinInt64, never stop one at all).
	path := filepath.Join(t.TempDir(), "small.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", "hello"}}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "small.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: math.MaxInt64, MaxArchiveMemberCount: 1000}})
	count := 0
	for _, m := range nfi.drain(nil) {
		name, content := m.Name, m.Content
		assert.Equal(t, "a.txt", name)
		assert.Equal(t, []byte("hello"), content)
		count++
	}
	assert.Equal(t, 1, count, "a saturated cap must not stop the walk")
	assert.Empty(t, nfi.skips)
}

// TestMemberReadErrorAcknowledged: a member that opens but fails while being
// read (bad CRC32, corrupt deflate data) must not vanish silently - extractors
// still hand the recipient the bytes.
func TestMemberReadErrorAcknowledged(t *testing.T) {
	text := func(n int) []byte { return bytes.Repeat([]byte("secret keyword\n"), n/15+1)[:n] }
	// A stored member with a wrong CRC32: archive/zip reports it at EOF.
	badCRC := func(name string, data []byte) func(*zip.Writer) {
		return func(zw *zip.Writer) {
			w, err := zw.CreateRaw(&zip.FileHeader{
				Name: name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(data) ^ 1,
				CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data)),
			})
			require.NoError(t, err)
			_, err = w.Write(data)
			require.NoError(t, err)
		}
	}
	// A deflated member whose stream yields prefix, then turns corrupt.
	corrupt := func(name string, prefix []byte, declared int) func(*zip.Writer) {
		return func(zw *zip.Writer) {
			var raw bytes.Buffer
			fw, err := flate.NewWriter(&raw, flate.BestSpeed)
			require.NoError(t, err)
			_, err = fw.Write(prefix)
			require.NoError(t, err)
			require.NoError(t, fw.Flush())
			raw.WriteByte(0xff) // final block of reserved type 3: corrupt input
			w, err := zw.CreateRaw(&zip.FileHeader{
				Name: name, Method: zip.Deflate, CRC32: 1,
				CompressedSize64: uint64(raw.Len()), UncompressedSize64: uint64(declared),
			})
			require.NoError(t, err)
			_, err = w.Write(raw.Bytes())
			require.NoError(t, err)
		}
	}
	pdfHead := append([]byte("%PDF-1.4\n"), text(2*pdfMagicWindow)...)
	// Valid documents with a wrong CRC32: only reading to EOF reveals it.
	readFixture := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("../testdata", name))
		require.NoError(t, err)
		return data
	}
	smallPDF := writeFlatePDF(t, "secret keyword")
	require.Less(t, len(smallPDF), pdfMagicWindow, "the PDF must fit the magic prefix")

	members := []func(*zip.Writer){
		func(zw *zip.Writer) {
			w, err := zw.Create("good.txt")
			require.NoError(t, err)
			_, err = w.Write(text(100))
			require.NoError(t, err)
		},
		badCRC("crc-after-sniff.txt", text(2000)),
		badCRC("crc-in-sniff.txt", text(100)),
		corrupt("sheet.xlsx", nil, 4096),
		corrupt("prefix.pdf", nil, 4096),
		corrupt("rest.pdf", pdfHead, 8192),
		corrupt("misnamed.pdf", text(2*pdfMagicWindow), 8192),
		badCRC("crc.xlsx", readFixture("test.xlsx")),
		badCRC("crc.docx", readFixture("test.docx")),
		badCRC("crc.pdf", smallPDF),
		badCRC("crc-misnamed.pdf", text(2*pdfMagicWindow)),
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, add := range members {
		add(zw)
	}
	require.NoError(t, zw.Close())
	path := filepath.Join(t.TempDir(), "readerr.zip")
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	u := newWalker(context.Background(), nil, archiveAt(path, "readerr.zip"), WalkRequest{Limits: testMemberLimits})
	got := drainMembers(u)
	assert.Len(t, got, 1)
	assert.Contains(t, got, "good.txt")

	skipped := map[string]int{}
	for _, m := range u.skips {
		assert.Equal(t, SkipUnreadable, m.Kind)
		assert.False(t, m.Transient, "a corrupt member is permanent")
		skipped[m.Member]++
	}
	assert.Equal(t, map[string]int{"crc-after-sniff.txt": 1, "crc-in-sniff.txt": 1, "sheet.xlsx": 1, "prefix.pdf": 1, "rest.pdf": 1, "misnamed.pdf": 1,
		"crc.xlsx": 1, "crc.docx": 1, "crc.pdf": 1, "crc-misnamed.pdf": 1}, skipped)
}

// TestMemberTransientReadErrorNotCached: an I/O error a retry may clear must
// not become a cacheable "member could not be read".
func TestMemberTransientReadErrorNotCached(t *testing.T) {
	u := newWalker(context.Background(), nil, archiveAt("x.zip", "x.zip"), WalkRequest{})
	eio := &fs.PathError{Op: "read", Path: "x", Err: syscall.EIO}
	u.read("a.txt", 100, iotest.ErrReader(eio))
	if msgs := u.skips; assert.Len(t, msgs, 1) {
		assert.Equal(t, SkipUnreadable, msgs[0].Kind)
		assert.True(t, msgs[0].Transient)
	}
}

func TestTarGzMemberNamesMatchFileList(t *testing.T) {
	archive := model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"}
	want, stop, err := ReadArchiveFileList(archive, config.Limits{MaxArchiveMemberCount: 1000, MaxTotalArchiveMemory: 100 * 1024 * 1024})
	require.NoError(t, err)
	require.Zero(t, stop)

	collector := model.NewArchiveNameCollector(1000)
	nfi := newWalker(context.Background(), nil, archive,
		WalkRequest{Limits: testLimits(1024 * 1024)})
	nfi.drain(collector)

	names, ok := collector.Result()
	assert.True(t, ok, "a walk that reached the end of the archive must yield the member list")
	// Every header, so the directory and the zero-size member are in there too -
	// the name checks must see exactly what the file-list walk shows them.
	assert.Equal(t, want, names)
}

func TestTarGzMemberNamesCapTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capped.tar.gz")
	text := []byte(strings.Repeat("line\n", 200))
	var members []testkit.Member
	for i := 0; i < 8; i++ {
		members = append(members, testkit.Member{fmt.Sprintf("m%d.txt", i), string(text)})
	}
	testkit.WriteTarGz(t, path, members...)

	collector := model.NewArchiveNameCollector(3)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "capped.tar.gz"),
		WalkRequest{Limits: testLimits(1024 * 1024)})
	count := len(nfi.drain(collector))
	assert.Equal(t, 8, count, "the content scan keeps every member the cap has nothing to do with")

	names, ok := collector.Result()
	assert.False(t, ok, "more members than the cap must not yield a complete member list")
	assert.True(t, collector.Truncated())
	var got []string
	for _, n := range names {
		got = append(got, n.Name)
	}
	assert.Equal(t, []string{"m0.txt", "m1.txt", "m2.txt"}, got, "the first max names, in archive order")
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

	collector := model.NewArchiveNameCollector(1000)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "cut.tar.gz"),
		WalkRequest{Limits: testLimits(1024 * 1024)})
	nfi.drain(collector)

	_, ok := collector.Result()
	assert.False(t, ok, "a stream that ends short of the archive leaves a partial list, not a member list")
}

// TestTarGzMemberNamesIncludeTheMemberThatBustsTheBudget: the walk stops before
// decompressing a member that would bust the walk budget, but its name came
// with its header and is noted, so the names checked run up to and including it.
func TestTarGzMemberNamesIncludeTheMemberThatBustsTheBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "budget.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", "small\n"}, {"big.txt", strings.Repeat("x", 8192)}, {"c.txt", "small\n"}}...)

	collector := model.NewArchiveNameCollector(1000)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "budget.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024, MaxTotalArchiveMemory: 1024, MaxArchiveMemberCount: 1000}})
	nfi.drain(collector)

	names, ok := collector.Result()
	assert.False(t, ok, "a walk the budget stopped leaves a partial list")
	var got []string
	for _, n := range names {
		got = append(got, n.Name)
	}
	assert.Equal(t, []string{"a.txt", "big.txt"}, got)
	assert.Equal(t, []Skip{{Kind: SkipWalkCap, Level: SkipArchive, Limit: 4 * 1024}}, nfi.skips)
}

func TestTarGzMemberNamesCapBoundsHeaderFlood(t *testing.T) {
	// The worst shape: a small tar.gz holding more zero-size members than the
	// 1000-name cap, all of them inside the walk budget. Counting only content-scan
	// candidates would never reach the cap here (there are none), so the walk
	// would run to a clean end and hand out a list as wide as the archive.
	path := filepath.Join(t.TempDir(), "flood.tar.gz")
	f, err := os.Create(path)
	require.NoError(t, err)
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	header := tar.Header{Mode: 0o600, Size: 0, Typeflag: tar.TypeReg}
	for i := 0; i < 1_100; i++ {
		header.Name = fmt.Sprintf("m%07d", i)
		if err := tw.WriteHeader(&header); err != nil {
			t.Fatalf("writing member %d: %v", i, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	require.NoError(t, f.Close())

	collector := model.NewArchiveNameCollector(1000)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "flood.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 200 * 1024 * 1024, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, nfi.drain(collector), "zero-size members are never content-scan candidates")
	assert.Empty(t, nfi.skips, "the walk must end on the archive, not on a budget")

	names, ok := collector.Result()
	assert.False(t, ok, "a header flood past the cap must not yield a complete member list")
	assert.True(t, collector.Truncated())
	assert.Len(t, names, 1000, "the collector keeps the first max names and nothing past them")
}

func TestOOXMLMemberExtraction(t *testing.T) {
	xlsxData := buildAmplifiedXLSX(t)
	docxData, err := os.ReadFile("../testdata/test.docx")
	assert.NoError(t, err)
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{
		{"report.xlsx", string(xlsxData)},
		{"notes.docx", string(docxData)},
		{"plain.txt", "ordinary text content\n"},
	}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	got := map[string][]byte{}
	for _, m := range nfi.drain(nil) {
		name, content := m.Name, m.Content
		got[name] = content
	}
	assert.Len(t, got, 3)
	assert.Contains(t, string(got["report.xlsx"]), "AAAA", "xlsx member text must be extracted")
	assert.Contains(t, string(got["notes.docx"]), "PAGE 1", "docx member text must be extracted")
	assert.Equal(t, "ordinary text content\n", string(got["plain.txt"]))
}

// A cancelled caller ends the walk before an OOXML member is parsed, silently.
// The live-context control is TestOOXMLMemberExtraction.
func TestOOXMLMemberCancelledContext(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"report.xlsx", string(buildAmplifiedXLSX(t))}}...)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	nfi := newWalker(ctx, nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	assert.Empty(t, nfi.drain(nil), "a cancelled walk must not parse or yield the member")
	assert.Empty(t, nfi.skips, "cancellation must not be acknowledged as a member skip")
}

// OOXML members are charged their inner declared size plus 4 KiB per inner
// entry whether or not they yield text; past 4x MaxTotalArchiveMemory every later
// OOXML member is dropped under one ack.
func TestOOXMLMemberDeclaredBudget(t *testing.T) {
	budgetSkip := func(limit int64) Skip { // the skip names the budget, not the limit
		return Skip{Kind: SkipOOXMLBudget, Level: SkipArchive, Limit: config.DecompressionBudgetFactor * limit}
	}
	const entryCharge = 4 << 10
	charge := func(data []byte) (declared, charged int64) {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		require.NoError(t, err)
		return declaredTotal(zr), declaredTotal(zr) + int64(len(zr.File))*entryCharge
	}
	writeZip := func(members ...testkit.Member) string {
		return testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), members...)
	}
	walk := func(path string, maxTotal int64) (map[string]string, []Skip, int64) {
		nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
			WalkRequest{Limits: config.Limits{MaxArchiveFileSize: maxTotal, MaxTotalArchiveMemory: maxTotal, MaxArchiveMemberCount: 1000}})
		got := map[string]string{}
		for _, m := range nfi.drain(nil) {
			got[m.Name] = string(m.Content)
		}
		return got, nfi.skips, nfi.ooxmlCharged
	}
	plain := testkit.Member{"plain.txt", "ordinary text content\n"}

	// Stickiness: a text-less workbook padded with empty rows out-charges the
	// text one. The budget admits three text-less members with room left for
	// the text one; the fourth does not fit, so the text one behind it is
	// dropped although it would fit.
	empty := buildXLSX(t, zip.Deflate, "", []string{strings.Repeat(`<row/>`, 2000)}, 1)
	withText := buildXLSX(t, zip.Deflate, `<sst><si><t>SECRETWORD</t></si></sst>`, []string{`<row r="1"><c t="s"><v>0</v></c></row>`}, 1)
	_, ce := charge(empty)
	_, ct := charge(withText)
	limit := (3*ce + ct + 3) / 4
	remaining := 4*limit - 3*ce
	require.GreaterOrEqual(t, remaining, ct, "the text workbook must fit what remains")
	require.Less(t, remaining, ce, "the fourth text-less workbook must not fit")
	path := writeZip(testkit.Member{"e1.xlsx", string(empty)}, testkit.Member{"e2.xlsx", string(empty)}, testkit.Member{"e3.xlsx", string(empty)},
		testkit.Member{"e4.xlsx", string(empty)}, testkit.Member{"text.xlsx", string(withText)}, plain)

	got, msgs, charged := walk(path, limit)
	assert.Equal(t, map[string]string{"plain.txt": "ordinary text content\n"}, got)
	assert.Equal(t, 3*ce, charged)
	require.Len(t, msgs, 1, "one archive-level ack however many members were dropped")
	assert.Equal(t, budgetSkip(limit), msgs[0])
	assert.False(t, msgs[0].Transient)

	// Control: room for every member.
	got, msgs, _ = walk(path, 10*limit)
	assert.Contains(t, got["text.xlsx"], "SECRETWORD")
	assert.Contains(t, got, "plain.txt")
	assert.Empty(t, msgs)

	// Entry floor: 300 one-byte entries make a member that declares little but
	// is charged by entry count. The budget holds its declared bytes hundreds of
	// times over, yet admits only two such members.
	base := buildXLSX(t, zip.Deflate, "", []string{`<row/>`}, 1)
	zr, err := zip.NewReader(bytes.NewReader(base), int64(len(base)))
	require.NoError(t, err)
	var fb bytes.Buffer
	zw := zip.NewWriter(&fb)
	for _, f := range zr.File {
		require.NoError(t, zw.Copy(f))
	}
	for i := 0; i < 300; i++ {
		w, err := zw.Create(fmt.Sprintf("xl/media/%d", i))
		require.NoError(t, err)
		_, err = w.Write([]byte{'x'})
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	floor := fb.Bytes()
	df, cf := charge(floor)
	limit = cf * 5 / 8 // budget 2.5 members
	require.Greater(t, 4*limit, 100*df)
	path = writeZip(testkit.Member{"f1.xlsx", string(floor)}, testkit.Member{"f2.xlsx", string(floor)}, testkit.Member{"f3.xlsx", string(floor)}, plain)

	got, msgs, charged = walk(path, limit)
	assert.Equal(t, map[string]string{"plain.txt": "ordinary text content\n"}, got)
	assert.Equal(t, 2*cf, charged)
	require.Len(t, msgs, 1)
	assert.Equal(t, budgetSkip(limit), msgs[0])

	// A docx is charged only the parts its reader decompresses: three reports
	// whose images alone would exceed the budget are all scanned.
	report := testkit.Zip(t, testkit.Member{docxDocPart, docxPara("password")},
		testkit.Member{"word/media/image1.png", strings.Repeat("x", 6000)})
	_, cd := charge(report)
	limit = 8000
	require.Greater(t, 3*cd, 4*limit, "charged in full, the images would stop the scan")
	path = writeZip(testkit.Member{"r1.docx", string(report)}, testkit.Member{"r2.docx", string(report)}, testkit.Member{"r3.docx", string(report)}, plain)

	got, msgs, charged = walk(path, limit)
	for _, name := range []string{"r1.docx", "r2.docx", "r3.docx"} {
		assert.Contains(t, got[name], "password", name)
	}
	assert.Contains(t, got, "plain.txt")
	assert.Empty(t, msgs)
	assert.Equal(t, 3*(int64(len(docxPara("password")))+2*entryCharge), charged)
}

func TestOOXMLMemberTruncationAndCharge(t *testing.T) {
	// Amplified container: small zip entries, ~400 KB extracted. Member cap
	// 16 KB -> truncated ack, partial text scanned, charge stays bounded.
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"big.xlsx", string(buildAmplifiedXLSX(t))}}...)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(16 * 1024)})
	count := 0
	for _, m := range nfi.drain(nil) {
		content := m.Content
		assert.NotEmpty(t, content)
		count++
	}
	assert.Equal(t, 1, count)
	foundStop := false
	for _, m := range nfi.skips {
		if m.Kind == SkipTextTruncated {
			foundStop = true
		}
	}
	assert.True(t, foundStop, "expected truncation ack, got %+v", nfi.skips)
	assert.LessOrEqual(t, nfi.used, int64(64*1024), "charge must reflect the capped extraction")
}

func TestOOXMLMemberRowErrorAck(t *testing.T) {
	sst := `<sst><si><t>alpha</t></si></sst>`
	bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{
		{"mixed.xlsx", string(buildXLSX(t, zip.Deflate, sst, []string{`<row r="1"><c r="A1" t="s"><v>0</v></c></row>` + bad}, 1))},
		{"onlybad.xlsx", string(buildXLSX(t, zip.Deflate, sst, []string{bad}, 1))},
	}...)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	got := map[string][]byte{}
	for _, m := range nfi.drain(nil) {
		name, content := m.Name, m.Content
		got[name] = content
	}
	assert.Equal(t, map[string][]byte{"mixed.xlsx": []byte("alpha \n")}, got, "the readable rows are still scanned")
	acked := map[string]int{}
	for _, m := range nfi.skips {
		if m.Kind == SkipWorkbookIncomplete {
			acked[m.Member]++
		}
	}
	assert.Equal(t, map[string]int{"mixed.xlsx": 1, "onlybad.xlsx": 1}, acked, "got %+v", nfi.skips)
}

// A docx member with a damaged header is acknowledged as incomplete; the rest
// of the document and the later members are still scanned.
func TestOOXMLMemberDOCXDamagedPartAck(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{
		{"report.docx", string(testkit.Zip(t, testkit.Member{docxDocPart, docxPara("password")}, testkit.Member{"word/header1.xml", ""},
			testkit.Member{"word/footer1.xml", docxPara("footer")}))},
		{"plain.txt", "ordinary text content\n"},
	}...)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	got := map[string][]byte{}
	for _, m := range nfi.drain(nil) {
		name, content := m.Name, m.Content
		got[name] = content
	}
	assert.Equal(t, map[string][]byte{"report.docx": []byte("password\nfooter"), "plain.txt": []byte("ordinary text content\n")}, got)
	acked := map[string]int{}
	for _, m := range nfi.skips {
		if m.Kind == SkipDocumentIncomplete {
			acked[m.Member]++
		}
	}
	assert.Equal(t, map[string]int{"report.docx": 1}, acked, "got %+v", nfi.skips)
}

func TestOOXMLMemberGateReject(t *testing.T) {
	// Container member whose inner index declares 1 TB: gate ack, member
	// skipped, iteration continues to the scannable member behind it.
	var raw bytes.Buffer
	zw := zip.NewWriter(&raw)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "xl/worksheets/sheet1.xml",
		Method:             zip.Deflate,
		UncompressedSize64: 1 << 40,
		CompressedSize64:   8,
	})
	assert.NoError(t, err)
	_, err = w.Write([]byte{0x07, 0xff, 0xff, 0xff, 0, 0, 0, 0})
	assert.NoError(t, err)
	assert.NoError(t, zw.Close())

	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{
		{"bomb.xlsx", raw.String()},
		{"safe.txt", "still scanned\n"},
	}...)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	var names []string
	for _, m := range nfi.drain(nil) {
		name := m.Name
		names = append(names, name)
	}
	assert.Equal(t, []string{"safe.txt"}, names)
	foundGate := false
	for _, m := range nfi.skips {
		if m.Kind == SkipOOXMLDeclared {
			foundGate = true
		}
	}
	assert.True(t, foundGate, "expected gate ack, got %+v", nfi.skips)
}

func TestOOXMLMemberMisnamedTextFallback(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"data.xlsx", "csv,misnamed,as,xlsx\nplain,text\n"}}...)
	members, _ := walkAll(context.Background(), archiveAt(path, "members.zip"), testLimits(10*1024*1024), nil)
	require.Len(t, members, 1)
	assert.Equal(t, "data.xlsx", members[0].Name)
	assert.Equal(t, "csv,misnamed,as,xlsx\nplain,text\n", string(members[0].Content), "misnamed text member must be scanned raw")
}

func countMemberCountAcks(skips []Skip) int {
	n := 0
	for _, m := range skips {
		if m.Kind == SkipMemberCount {
			n++
		}
	}
	return n
}

func TestMemberCountLimitZip7z(t *testing.T) {
	// zip/7z pre-count over the index: an over-limit archive is rejected with
	// ZERO member reads; at the limit everything scans with no ack.
	for _, ext := range []string{".zip", ".7z"} {
		t.Run("over limit "+ext, func(t *testing.T) {
			nfi := newWalker(context.Background(), nil, archiveAt("../testdata/archives/ten_valid_files"+ext, "ten_valid_files"+ext),
				WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 100 * 1024 * 1024, MaxArchiveMemberCount: 5}})
			assert.Empty(t, nfi.drain(nil))
			assert.Equal(t, 1, countMemberCountAcks(nfi.skips))
			assert.Equal(t, int64(0), nfi.used, "over-limit archive must have zero member reads")
		})
		t.Run("at limit "+ext, func(t *testing.T) {
			nfi := newWalker(context.Background(), nil, archiveAt("../testdata/archives/ten_valid_files"+ext, "ten_valid_files"+ext),
				WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 100 * 1024 * 1024, MaxArchiveMemberCount: 10}})
			count := len(nfi.drain(nil))
			assert.Equal(t, 10, count)
			assert.Equal(t, 0, countMemberCountAcks(nfi.skips))
		})
	}
}

func TestMemberCountLimitFilteredMembersDoNotCount(t *testing.T) {
	// Name-filtered members are not candidates: 10 members, 6 blacklisted,
	// limit 5 -> passes.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < 10; i++ {
		name := fmt.Sprintf("m%d.txt", i)
		if i >= 4 {
			name = fmt.Sprintf("m%d.blst", i)
		}
		w, err := zw.Create(name)
		assert.NoError(t, err)
		_, err = w.Write([]byte("plain text content\n"))
		assert.NoError(t, err)
	}
	assert.NoError(t, zw.Close())
	path := filepath.Join(t.TempDir(), "filtered.zip")
	assert.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	nfi := newWalker(context.Background(), nil, archiveAt(path, "filtered.zip"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 100 * 1024 * 1024, MaxArchiveMemberCount: 5}, Admit: mustMemberFilter(t, memberSpec(nil, []string{`\.blst`}))})
	count := len(nfi.drain(nil))
	assert.Equal(t, 4, count)
	assert.Equal(t, 0, countMemberCountAcks(nfi.skips))
}

func TestMemberCountLimitTarInline(t *testing.T) {
	// tar family counts inline: members yielded before the limit stay
	// scanned, then one archive-level ack and the iteration stops.
	nfi := newWalker(context.Background(), nil, archiveAt("../testdata/archives/ten_valid_files.tar", "ten_valid_files.tar"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 100 * 1024 * 1024, MaxArchiveMemberCount: 5}})
	count := len(nfi.drain(nil))
	assert.Equal(t, 5, count, "members before the limit stay scanned")
	assert.Equal(t, 1, countMemberCountAcks(nfi.skips))
}

func TestMemberCountLimitTarGz(t *testing.T) {
	path := filepath.Join(t.TempDir(), "many.tar.gz")
	text := []byte(strings.Repeat("line\n", 200))
	var members []testkit.Member
	for i := 0; i < 8; i++ {
		members = append(members, testkit.Member{fmt.Sprintf("m%d.txt", i), string(text)})
	}
	testkit.WriteTarGz(t, path, members...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "many.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 100 * 1024 * 1024, MaxArchiveMemberCount: 3}})
	count := len(nfi.drain(nil))
	assert.Equal(t, 3, count)
	assert.Equal(t, 1, countMemberCountAcks(nfi.skips))
}

func TestMemberCountLimitFolderHeavyZip(t *testing.T) {
	// Directory entries carry size 0 and never count as candidates.
	nfi := newWalker(context.Background(), nil, archiveAt("../testdata/archives/only_folders.zip", "only_folders.zip"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: 100 * 1024 * 1024, MaxArchiveMemberCount: 1}})
	assert.Empty(t, nfi.drain(nil))
	assert.Equal(t, 0, countMemberCountAcks(nfi.skips), "folder-only archives must not trip the member count")
}

func TestSkipAckPrecedence(t *testing.T) {
	// filter (silent) -> size -> memory: labels must match the actual reason,
	// independent of how much budget earlier members consumed; name-filtered
	// members get no acknowledgements at all.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	text := func(n int) []byte { return bytes.Repeat([]byte("a"), n) }
	for _, m := range []struct {
		name string
		size int
	}{
		{"a.txt", 1024},     // buffered (consumes budget)
		{"skip.blst", 4096}, // blacklisted: silent, despite being oversized
		{"big.txt", 4096},   // over member size: size ack, NOT memory
		{"c.txt", 2048},     // within member size, over remaining budget: memory ack
	} {
		w, err := zw.Create(m.name)
		assert.NoError(t, err)
		_, err = w.Write(text(m.size))
		assert.NoError(t, err)
	}
	assert.NoError(t, zw.Close())
	path := filepath.Join(t.TempDir(), "prec.zip")
	assert.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	nfi := newWalker(context.Background(), nil, archiveAt(path, "prec.zip"),
		WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 2048, MaxTotalArchiveMemory: 2560, MaxArchiveMemberCount: 1000}, Admit: mustMemberFilter(t, memberSpec(nil, []string{`\.blst`}))})
	var yielded []string
	for _, m := range nfi.drain(nil) {
		name := m.Name
		yielded = append(yielded, name)
	}
	assert.Equal(t, []string{"a.txt"}, yielded)

	skips := nfi.skips
	assert.Len(t, skips, 2)
	byName := map[string]SkipKind{}
	for _, m := range skips {
		byName[m.Member] = m.Kind
	}
	assert.Equal(t, SkipSize, byName["big.txt"], "oversized member must be size-labeled even with budget consumed")
	assert.Equal(t, SkipMemory, byName["c.txt"])
	assert.NotContains(t, byName, "skip.blst", "name-filtered members must not be acknowledged")
}

func TestTruncatedTarMemberYieldsTruncatedContent(t *testing.T) {
	// Decided in the hardening plan (H3): a member cut off by archive
	// truncation is scanned with the content that IS there, instead of being
	// silently skipped. Iteration still ends right after (tar errors are sticky).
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
		WalkRequest{Limits: testLimits(1024 * 1024)})
	count := 0
	for _, m := range nfi.drain(nil) {
		name, content := m.Name, m.Content
		assert.Equal(t, "cut.txt", name)
		assert.Equal(t, full[:2048], content, "truncated member must yield exactly the bytes present")
		count++
	}
	assert.Equal(t, 1, count)
	msgs := nfi.skips
	if assert.Len(t, msgs, 1) {
		assert.Equal(t, SkipDamaged, msgs[0].Kind)
		assert.False(t, msgs[0].Transient)
	}
}

func TestTarNotATarAcknowledgedAsCorrupt(t *testing.T) {
	// Failing on the very first header means nothing was scanned: worded like
	// a zip or 7z that cannot be opened, not as mid-walk damage.
	path := filepath.Join(t.TempDir(), "x.tar")
	assert.NoError(t, os.WriteFile(path, []byte(strings.Repeat("plain text, not a tar\n", 80)), 0o600))

	nfi := newWalker(context.Background(), nil, archiveAt(path, "x.tar"),
		WalkRequest{Limits: testLimits(1024 * 1024)})
	assert.Empty(t, nfi.drain(nil))
	msgs := nfi.skips
	if assert.Len(t, msgs, 1) {
		assert.Equal(t, SkipCorrupt, msgs[0].Kind)
		assert.False(t, msgs[0].Transient)
	}
}

func TestTarReadErrorMidWalkIsTransient(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	text := []byte("first member\n")
	assert.NoError(t, tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: int64(len(text)), Typeflag: tar.TypeReg}))
	_, err := tw.Write(text)
	assert.NoError(t, err)
	assert.NoError(t, tw.Flush())

	nfi := newWalker(context.Background(), nil, archiveAt(filepath.Join(t.TempDir(), "io.tar"), "io.tar"),
		WalkRequest{Limits: testLimits(1024 * 1024)})
	nfi.yield = func(Member) bool { return true }
	nfi.walkTar(tar.NewReader(io.MultiReader(&buf, iotest.ErrReader(&fs.PathError{Op: "read", Path: "x", Err: syscall.EIO}))))
	msgs := nfi.skips
	if assert.Len(t, msgs, 1) {
		assert.Equal(t, SkipUnreadable, msgs[0].Kind)
		assert.True(t, msgs[0].Transient)
	}
}

func TestTarCorruptHeaderAcknowledged(t *testing.T) {
	// A garbage header block ends the walk; the members behind it go unscanned,
	// so the archive must be acknowledged rather than read as clean.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	text := []byte("first member\n")
	assert.NoError(t, tw.WriteHeader(&tar.Header{Name: "a.txt", Mode: 0o600, Size: int64(len(text)), Typeflag: tar.TypeReg}))
	_, err := tw.Write(text)
	assert.NoError(t, err)
	assert.NoError(t, tw.Flush())
	buf.Write(bytes.Repeat([]byte("X"), 512))
	tw = tar.NewWriter(&buf)
	assert.NoError(t, tw.WriteHeader(&tar.Header{Name: "b.txt", Mode: 0o600, Size: int64(len(text)), Typeflag: tar.TypeReg}))
	_, err = tw.Write(text)
	assert.NoError(t, err)
	assert.NoError(t, tw.Close())

	path := filepath.Join(t.TempDir(), "bad.tar")
	assert.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	nfi := newWalker(context.Background(), nil, archiveAt(path, "bad.tar"),
		WalkRequest{Limits: testLimits(1024 * 1024)})
	var names []string
	for _, m := range nfi.drain(nil) {
		name := m.Name
		names = append(names, name)
	}
	assert.Equal(t, []string{"a.txt"}, names)
	msgs := nfi.skips
	if assert.Len(t, msgs, 1) {
		assert.Equal(t, SkipDamaged, msgs[0].Kind)
		assert.False(t, msgs[0].Transient)
		assert.Empty(t, msgs[0].Member, "archive-level skip")
	}
}

// TestWalkStopsWhenYieldReturnsFalse: a caller that gives up ends the walk at
// the member in hand; nothing behind it is read or charged.
func TestWalkStopsWhenYieldReturnsFalse(t *testing.T) {
	for _, ext := range []string{".zip", ".tar", ".7z"} {
		t.Run(ext, func(t *testing.T) {
			w := newWalker(context.Background(), nil, archiveAt("../testdata/archives/ten_valid_files"+ext, "ten_valid_files"+ext),
				WalkRequest{Limits: testLimits(1024 * 1024)})
			calls := 0
			var first Member
			w.walk(nil, func(m Member) bool {
				calls++
				first = m
				return false
			})
			assert.Equal(t, 1, calls, "the walk must stop at the member yield refused")
			assert.Equal(t, int64(len(first.Content)), w.used, "nothing behind it may be charged")
		})
	}
}

func TestArchiveIterator_MembersDecompressedAndChargedOnce(t *testing.T) {
	// Regression for the zip/7z double-read bug: the look-ahead buffer was never
	// consumed, so every member was decompressed twice and charged twice against
	// the memory budget (halving the effective budget).
	formats := []string{".zip", ".tar", ".7z"}
	for _, ext := range formats {
		t.Run("single charge "+ext, func(t *testing.T) {
			path := "../testdata/archives/ten_valid_files" + ext
			filename := "ten_valid_files" + ext

			nfi := newWalker(context.Background(), nil, archiveAt(path, filename), WalkRequest{Limits: testLimits(1024 * 1024)})
			var contentSum int64
			members := nfi.drain(nil)
			for _, m := range members {
				contentSum += int64(len(m.Content))
			}
			assert.Len(t, members, 10, "each member must be handed over exactly once")
			assert.Equal(t, contentSum, nfi.used, "each member must be charged exactly once")

			// A budget of exactly the summed content must admit every member.
			tight := newWalker(context.Background(), nil, archiveAt(path, filename), WalkRequest{Limits: config.Limits{MaxArchiveFileSize: 1024 * 1024, MaxTotalArchiveMemory: contentSum, MaxArchiveMemberCount: 1000}})
			assert.Len(t, tight.drain(nil), 10, "exact-fit budget must not skip members")
			assert.Empty(t, tight.skips)
		})
	}
}

func TestArchiveIterator_TotalMemorySkipEmitsMessages(t *testing.T) {
	formats := []string{".zip", ".tar", ".7z"}
	for _, ext := range formats {
		t.Run("memory skip "+ext, func(t *testing.T) {
			path := "../testdata/archives/one_of_each" + ext
			filename := "one_of_each" + ext

			// Large per-member size limit but a small total-memory budget: members
			// are rejected by the memory budget rather than their individual size.
			// The budget is chosen above declaredSum/config.DecompressionBudgetFactor so
			// the 7z declared-size gate does NOT trip (that path has its own test)
			// while the 2.3 MB member still exceeds the remaining budget.
			_, skips := walkAll(context.Background(), archiveAt(path, filename), config.Limits{MaxArchiveFileSize: 10 * 1024 * 1024, MaxTotalArchiveMemory: 1536 * 1024, MaxArchiveMemberCount: 1000}, nil)

			foundMemorySkip := false
			for _, m := range skips {
				if m.Kind == SkipDeclaredSize {
					t.Errorf("declared-size gate must not trip in this test, got %+v", m)
				}
				if m.Kind == SkipMemory {
					foundMemorySkip = true
				}
			}
			if !foundMemorySkip {
				t.Errorf("expected at least one total-memory skip message for %s, got %+v", ext, skips)
			}
		})
	}
}

// namedText is one archive member a test builds: its name and its text.
type namedText struct{ name, text string }

// namelessMembers sit around a member with an empty name.
var namelessMembers = []namedText{{"a.txt", "first member\n"}, {"", "nameless member\n"}, {"c.txt", "third member\n"}}

// namelessArchive writes namelessMembers as a zip, a tar or a 7z.
func namelessArchive(t *testing.T, ext string) string {
	t.Helper()
	if ext == ".7z" {
		return sevenZipStored(t, namelessMembers)
	}
	members := make([]testkit.Member, 0, len(namelessMembers))
	for _, m := range namelessMembers {
		members = append(members, testkit.Member{m.name, m.text})
	}
	return testkit.WriteFile(t, filepath.Join(t.TempDir(), "nameless"+ext), testkit.Archive(t, ext[1:], members...))
}

// sevenZipStored is a 7z holding each member stored (Copy coder) in a folder
// of its own, under its name as given, the empty one included.
func sevenZipStored(t *testing.T, members []namedText) string {
	t.Helper()
	var body, h, names bytes.Buffer
	n := sevenZipNumber(uint64(len(members)))
	h.Write([]byte{0x01, 0x04, 0x06}) // Header, MainStreamsInfo, PackInfo
	h.Write(sevenZipNumber(0))
	h.Write(n)
	h.WriteByte(0x09) // Size
	for _, m := range members {
		body.WriteString(m.text)
		h.Write(sevenZipNumber(uint64(len(m.text))))
	}
	h.Write([]byte{0x00, 0x07, 0x0b}) // End, UnpackInfo, Folder
	h.Write(n)
	h.WriteByte(0x00) // not external
	for range members {
		h.Write([]byte{0x01, 0x01, 0x00}) // one coder: simple, 1-byte id, Copy
	}
	h.WriteByte(0x0c) // CodersUnpackSize
	for _, m := range members {
		h.Write(sevenZipNumber(uint64(len(m.text))))
	}
	// One stream per folder, with its CRC, said explicitly: without
	// SubStreamsInfo the library maps every file to the first folder, and
	// without the digests it panics.
	h.Write([]byte{0x00, 0x08, 0x0d}) // End UnpackInfo, SubStreamsInfo, NumUnpackStream
	for range members {
		h.WriteByte(0x01)
	}
	h.Write([]byte{0x0a, 0x01}) // CRC, all defined
	for _, m := range members {
		h.Write(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(m.text))))
	}
	h.Write([]byte{0x00, 0x00}) // End SubStreamsInfo, End StreamsInfo
	names.WriteByte(0x00)       // not external
	for _, m := range members {
		for _, r := range m.name {
			names.Write([]byte{byte(r), 0})
		}
		names.Write([]byte{0, 0})
	}
	h.WriteByte(0x05) // FilesInfo
	h.Write(n)
	h.WriteByte(0x11) // Name
	h.Write(sevenZipNumber(uint64(names.Len())))
	h.Write(names.Bytes())
	h.Write([]byte{0x00, 0x00}) // End FilesInfo, End Header
	return writeSevenZip(t, body.Bytes(), h.Bytes())
}

// TestArchiveMemberWithEmptyName: a member with an empty name is acknowledged
// and not scanned, and the walk goes on: every other member is yielded once.
func TestArchiveMemberWithEmptyName(t *testing.T) {
	for _, ext := range []string{".zip", ".tar", ".7z"} {
		t.Run(ext, func(t *testing.T) {
			u := newWalker(context.Background(), nil, archiveAt(namelessArchive(t, ext), "nameless"+ext), WalkRequest{Limits: testMemberLimits})
			yielded := map[string]int{}
			for _, m := range u.drain(nil) {
				yielded[m.Name]++
				assert.NotEmpty(t, m.Content, m.Name)
			}
			assert.Equal(t, map[string]int{"a.txt": 1, "c.txt": 1}, yielded)
			size := int64(len(namelessMembers[1].text))
			assert.Equal(t, []Skip{{Kind: SkipNameless, Level: SkipMember, Size: size}}, u.skips)
		})
	}
}
