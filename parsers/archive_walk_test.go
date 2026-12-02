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
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/pdf"
	"github.com/eawag-rdm/pc/testkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// walkAll walks an archive to its end and returns the members it handed over,
// in walk order, and its skips.
func walkAll(ctx context.Context, archive model.File, lim config.Limits, admit *config.Selector) ([]Member, []model.Cause) {
	w := newWalker(ctx, nil, archive, WalkRequest{Limits: lim, Admit: admit})
	return w.drain(nil), w.skips
}

// drain runs w to its end, filling names, and returns the members it handed
// over, in walk order. A test that reads the walk's state afterwards uses it.
func (w *walker) drain(names *model.MemberList) []Member {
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
// case-insensitively, which a [[rule]] does not do by default.
func memberSpec(include, exclude []string) config.SelectorSpec {
	return config.SelectorSpec{Rule: "test", Subject: "path", IgnoreCase: true, Include: include, Exclude: exclude}
}

// mustMemberFilter compiles one member selector through the only constructor
// production has, so a row's verdict is the production matcher's and not a
// test-only reading of it.
func mustMemberFilter(t *testing.T, spec config.SelectorSpec) *config.Selector {
	t.Helper()
	sel, err := config.CompileSelector(spec)
	require.NoError(t, err)
	return &sel
}

func TestFiltersDuringArchiveIteration(t *testing.T) {
	// The archive member filter: each row's config.SelectorSpec, compiled by
	// config.CompileSelector and read by admitMember as production does, over
	// every archive format.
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

	// one_of_each.7z is one solid LZMA block that every row would decode anew.
	// The 7z rows read its members stored instead, copied from the zip: the
	// same input to the filter at a fraction of the cost.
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

// TestArchiveFilterRejectsInvalidPatterns pins that the iterator's filter is built only through
// config.CompileSelector, which refuses an empty entry and an uncompilable regex.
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
// crafted archive can hold: the old matcher short-circuited an empty subject
// as "matches", so a blacklist rejected it and a whitelist admitted it.
func TestAdmitMemberEmptyName(t *testing.T) {
	include, err := config.CompileSelector(config.SelectorSpec{Rule: "member", Subject: "path", IgnoreCase: true, Include: []string{"temp"}})
	require.NoError(t, err)
	exclude, err := config.CompileSelector(config.SelectorSpec{Rule: "member", Subject: "path", IgnoreCase: true, Exclude: []string{"temp"}})
	require.NoError(t, err)

	limits := config.Limits{MaxFileSize: 1024, MaxUnpackedSize: 1024, MaxArchiveMemberCount: 10}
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
			config.Limits{MaxFileSize: 1024, MaxUnpackedSize: 1024 * 1024, MaxArchiveMemberCount: 10}, &sel)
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

// TestArchivesOfEmptyOrBinaryMembersYieldNothing: many members, none with text to read.
func TestArchivesOfEmptyOrBinaryMembersYieldNothing(t *testing.T) {
	for _, name := range []string{
		"a_lot_of_empty_files.zip", "a_lot_of_empty_files.tar", "a_lot_of_empty_files.7z",
		"a_lot_of_binary_files.zip", "a_lot_of_binary_files.7z", "a_lot_of_binary_files.tar",
	} {
		t.Run(name, func(t *testing.T) {
			members, _ := walkAll(context.Background(), archiveAt("../testdata/archives/"+name, name), testLimits(1024), nil)
			assert.Empty(t, members, "no member holds text to read")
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
			// unpack limit (generous) is not the cause.
			_, skips := walkAll(context.Background(), archiveAt(path, filename), testLimits(int64(0.5*1024*1024)), nil)

			if len(skips) == 0 {
				t.Fatalf("expected at least one member size-skip message for %s", ext)
			}
			for _, m := range skips {
				if m.Reason != model.ReasonSize {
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
		r.t.Fatal("sniffThenRead read past the sample on a binary member")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func TestSniffThenRead(t *testing.T) {
	it := newWalker(context.Background(), nil, archiveAt("x", "x.zip"), WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	text := func(n int) string { return strings.Repeat("a", n) }

	t.Run("binary aborts after sample", func(t *testing.T) {
		r := &sniffTrapReader{t: t, data: make([]byte, config.TextSniff)}
		isText, content, overrun, err := it.sniffThenRead(r, "m", 1<<20)
		assert.NoError(t, err)
		assert.False(t, isText)
		assert.False(t, overrun)
		assert.Nil(t, content)
	})
	cases := []struct {
		name     string
		input    string
		member   string
		declared int64
		overrun  bool
		released bool // the declared-size backing array is dropped
	}{
		{name: "text exact declared size", input: text(600), member: "m", declared: 600},
		{name: "text shorter than declared", input: text(600), member: "m", declared: 1000},
		{name: "much shorter than declared releases the backing array", input: text(600), member: "m", declared: 1024 * 1024, released: true},
		{name: "tiny text member", input: text(10), member: "m", declared: 10},
		{name: "stream longer than declared is overrun", input: text(700), member: "m", declared: 600, overrun: true},
		{name: "sample already exceeds declared is overrun", input: text(600), member: "m", declared: 10, overrun: true},
		{name: "empty stream is text, as an empty file is", member: "m", declared: 100},
		{name: "a text name decides without the sample", input: "a\x00b", member: "notes.txt", declared: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isText, content, overrun, err := it.sniffThenRead(strings.NewReader(tc.input), tc.member, tc.declared)
			assert.NoError(t, err)
			assert.True(t, isText)
			assert.Equal(t, tc.overrun, overrun)
			if tc.overrun {
				assert.Nil(t, content)
				return
			}
			assert.Equal(t, tc.input, string(content))
			if tc.released {
				assert.Equal(t, len(content), cap(content), "declared-size backing must be released")
			}
		})
	}
}

// TestSevenZipUnpackLimit: opening a 7z member first decodes what lies
// before it in its folder - members passed over and the unread rest of the
// last one read there - so that counts when the member is opened.
func TestSevenZipUnpackLimit(t *testing.T) {
	members := []namedText{{"a.txt", strings.Repeat("a", 100)}, {"big.txt", strings.Repeat("b", 2000)}, {"c.txt", strings.Repeat("c", 100)}}
	walk := func(path, name string, limit int64) ([]string, []model.Cause, int64) {
		w := newWalker(context.Background(), nil, archiveAt(path, name),
			WalkRequest{Limits: config.Limits{MaxFileSize: 1500, MaxUnpackedSize: limit, MaxArchiveMemberCount: 1000}})
		return memberNames(w.drain(nil)), w.skips, w.unpacked.used
	}
	sizeSkip := model.Cause{Reason: model.ReasonSize, Level: model.CauseMember, Member: "big.txt", Size: 2000, Limit: 1500}

	solid := sevenZipSolid(t, members)
	names, skips, used := walk(solid, "a.7z", 2200)
	assert.Equal(t, []string{"a.txt", "c.txt"}, names, "exactly at the limit")
	assert.Equal(t, []model.Cause{sizeSkip}, skips)
	assert.Equal(t, int64(2200), used, "the skipped member counts when c.txt is opened")

	names, skips, _ = walk(solid, "a.7z", 2199)
	assert.Equal(t, []string{"a.txt"}, names, "one byte short: the walk stops before c.txt")
	assert.Equal(t, []model.Cause{sizeSkip, {Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 2199}}, skips)

	// A member after the last one opened is never decoded: nothing stops.
	names, skips, _ = walk(sevenZipSolid(t, members[:2]), "a.7z", 100)
	assert.Equal(t, []string{"a.txt"}, names)
	assert.Equal(t, []model.Cause{sizeSkip}, skips)

	// The unread rest of a binary member read only for its sniff counts
	// when the next member of its folder is opened.
	bin := namedText{"bin.dat", strings.Repeat("\x00", config.TextSniff+688)}
	w := newWalker(context.Background(), nil, archiveAt(sevenZipSolid(t, []namedText{members[0], bin, members[2]}), "a.7z"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1 << 20, MaxUnpackedSize: 1 << 20, MaxArchiveMemberCount: 1000}})
	assert.Equal(t, []string{"a.txt", "c.txt"}, memberNames(w.drain(nil)))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonBinary, Level: model.CauseMember, Member: "bin.dat", Size: int64(len(bin.text))}}, w.skips)
	assert.Equal(t, int64(200+len(bin.text)), w.unpacked.used, "sniffed 8 KiB, the other 688 when c.txt is opened")

	// A compressed (LZMA2) 7z: one member, the limit one byte short of it.
	names, skips, _ = walk(lzma2Archive(t), "a.7z", int64(len(sevenZipText))-1)
	assert.Empty(t, names)
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: int64(len(sevenZipText)) - 1}}, skips)
	names, skips, _ = walk(lzma2Archive(t), "a.7z", int64(len(sevenZipText)))
	assert.Equal(t, []string{"a.txt"}, names)
	assert.Empty(t, skips)

	// One folder per member: the skipped member is never decoded.
	names, skips, used = walk(sevenZipStored(t, members), "a.7z", 200)
	assert.Equal(t, []string{"a.txt", "c.txt"}, names)
	assert.Equal(t, []model.Cause{sizeSkip}, skips)
	assert.Equal(t, int64(200), used)

	// Control: zip counts only what it reads.
	zipPath := testkit.WriteZip(t, filepath.Join(t.TempDir(), "a.zip"),
		testkit.Member{members[0].name, members[0].text}, testkit.Member{members[1].name, members[1].text}, testkit.Member{members[2].name, members[2].text})
	names, skips, used = walk(zipPath, "a.zip", 200)
	assert.Equal(t, []string{"a.txt", "c.txt"}, names)
	assert.Equal(t, []model.Cause{sizeSkip}, skips)
	assert.Equal(t, int64(200), used)
}

// TestWholeMemberTurnedAwayBeforeRead: an xlsx or PDF member is read whole;
// when its declared size no longer fits, the archive stops before it is read,
// so the count never passes the limit.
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
			w := newWalker(context.Background(), nil, archiveAt(path, "a.zip"), WalkRequest{Limits: lim})
			assert.Equal(t, []string{"plain.txt"}, memberNames(w.drain(nil)))
			assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: lim.MaxUnpackedSize}}, w.skips)
			assert.LessOrEqual(t, w.unpacked.used, lim.MaxUnpackedSize, "the member was not read")
		})
	}
}

// TestUnpackLimitStopsEachFormat: past MaxUnpackedSize every format stops the
// archive with the one archive-level note; what was scanned before stays.
func TestUnpackLimitStopsEachFormat(t *testing.T) {
	for _, ext := range []string{".zip", ".tar", ".7z"} {
		t.Run(ext, func(t *testing.T) {
			path := "../testdata/archives/ten_valid_files" + ext
			all, _ := walkAll(context.Background(), archiveAt(path, "ten_valid_files"+ext), testLimits(1024*1024), nil)
			require.Len(t, all, 10)
			var sum int64
			for _, m := range all[:9] {
				sum += int64(len(m.Content))
			}
			lim := testLimits(1024 * 1024)
			lim.MaxUnpackedSize = sum + int64(len(all[9].Content)) - 1
			got, skips := walkAll(context.Background(), archiveAt(path, "ten_valid_files"+ext), lim, nil)
			assert.Equal(t, memberNames(all[:9]), memberNames(got))
			assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: lim.MaxUnpackedSize}}, skips)
		})
	}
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
	assert.GreaterOrEqual(t, nfi.unpacked.used, int64(2*len(text)), "a tar.gz counts its whole stream")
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

func TestTarGzUnpackLimitStopsIteration(t *testing.T) {
	// Three 2 MB members over the member size limit: every member is size-
	// skipped, but the drains still count against the 4 MB limit -> iteration
	// stops with an archive-level note instead of decompressing all 6 MB.
	path := filepath.Join(t.TempDir(), "big.tar.gz")
	big := bytes.Repeat([]byte("A"), 2*1024*1024)
	testkit.WriteTarGz(t, path, []testkit.Member{{"m1.txt", string(big)}, {"m2.txt", string(big)}, {"m3.txt", string(big)}}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "big.tar.gz"), WalkRequest{Limits: config.Limits{MaxFileSize: 1024 * 1024, MaxUnpackedSize: 4 * 1024 * 1024, MaxArchiveMemberCount: 1000}})
	assert.Empty(t, nfi.drain(nil))

	found := false
	for _, m := range nfi.skips {
		if m.Reason == model.ReasonUnpackLimit {
			found = true
		}
		assert.NotEqual(t, model.ReasonDamaged, m.Reason, "the unpack limit is not damage")
	}
	assert.True(t, found, "expected the unpack-limit note, got %+v", nfi.skips)
	assert.LessOrEqual(t, nfi.unpacked.used, nfi.unpacked.limit+64*1024, "decompression must stop within one chunk of the limit")
}

// TestTarGzUnpackLimitDuringRead: many tiny members against a tiny limit pass
// it on headers and padding alone (they count too); the next member's header
// then stops the walk. The skip carries the limit its note names.
func TestTarGzUnpackLimitDuringRead(t *testing.T) {
	var members []testkit.Member
	for i := 0; i < 8; i++ {
		members = append(members, testkit.Member{fmt.Sprintf("m%d.txt", i), "x"})
	}
	path := filepath.Join(t.TempDir(), "many.tar.gz")
	testkit.WriteTarGz(t, path, members...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "many.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: 2000, MaxArchiveMemberCount: 1000}})
	nfi.drain(nil)
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 2000}}, nfi.skips)
}

// TestSparseTarMembersCountTheirHoles: a sparse member's holes are stored as
// a map, not as data, so a tiny archive expands to megabytes of zeros.
func TestSparseTarMembersCountTheirHoles(t *testing.T) {
	for _, name := range []string{"sparse_gnu.tar.gz", "sparse_pax.tar.gz", "sparse_gnu.tar"} {
		t.Run(name, func(t *testing.T) {
			lim := config.Limits{MaxFileSize: 2 << 20, MaxUnpackedSize: 1536 << 10, MaxArchiveMemberCount: 1000}
			w := newWalker(context.Background(), nil, archiveAt("../testdata/archives/"+name, name), WalkRequest{Limits: lim})
			members := w.drain(nil)
			assert.Equal(t, []string{"s1.txt"}, memberNames(members))
			require.Len(t, members, 1)
			assert.Len(t, members[0].Content, 1<<20, "the holes are handed on as zeros")
			assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 1536 << 10}}, w.skips)
			assert.LessOrEqual(t, w.unpacked.used, lim.MaxUnpackedSize)
		})
	}
}

// TestTarGzExactFitHasNoNote: the end-of-archive blocks and padding count, but
// only a member that does not fit stops the walk; an archive whose members
// fit gets no note, even when its trailer passes the limit.
func TestTarGzExactFitHasNoNote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "two.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", "x"}, {"b.txt", "y"}}...)

	// a.txt: header 512 + 1 byte, its padding 511, b.txt: header 512 + 1 byte.
	const exact = 512 + 1 + 511 + 512 + 1
	w := newWalker(context.Background(), nil, archiveAt(path, "two.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: exact, MaxArchiveMemberCount: 1000}})
	assert.Equal(t, []string{"a.txt", "b.txt"}, memberNames(w.drain(nil)))
	assert.Empty(t, w.skips)
	assert.Greater(t, w.unpacked.used, int64(exact), "the trailer was read and counted")

	w = newWalker(context.Background(), nil, archiveAt(path, "two.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: exact - 1, MaxArchiveMemberCount: 1000}})
	assert.Equal(t, []string{"a.txt"}, memberNames(w.drain(nil)))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: exact - 1}}, w.skips)
}

// TestMemberReadErrorAcknowledged: a member that opens but fails while being
// read (bad CRC32, corrupt deflate data) must not vanish silently - extractors
// still hand the recipient the bytes - and gives its pool reservation back.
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
	pdfHead := append([]byte("%PDF-1.4\n"), text(2*config.TextSniff)...)
	// Valid documents with a wrong CRC32: only reading to EOF reveals it.
	readFixture := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("../testdata", name))
		require.NoError(t, err)
		return data
	}
	smallPDF := writeFlatePDF(t, "secret keyword")
	require.Less(t, len(smallPDF), pdf.MagicWindow, "the PDF must fit the magic prefix")

	members := []func(*zip.Writer){
		func(zw *zip.Writer) {
			w, err := zw.Create("good.txt")
			require.NoError(t, err)
			_, err = w.Write(text(100))
			require.NoError(t, err)
		},
		badCRC("crc-after-sniff.txt", text(2*config.TextSniff)),
		badCRC("crc-in-sniff.txt", text(100)),
		corrupt("sheet.xlsx", nil, 4096),
		corrupt("prefix.pdf", nil, 4096),
		corrupt("rest.pdf", pdfHead, 4*config.TextSniff),
		corrupt("misnamed.pdf", text(2*config.TextSniff), 4*config.TextSniff),
		badCRC("crc.xlsx", readFixture("test.xlsx")),
		badCRC("crc.docx", readFixture("test.docx")),
		badCRC("crc.pdf", smallPDF),
		badCRC("crc-misnamed.pdf", text(2*config.TextSniff)),
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, add := range members {
		add(zw)
	}
	require.NoError(t, zw.Close())
	path := filepath.Join(t.TempDir(), "readerr.zip")
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	pool := NewMemoryPool(1 << 40) // every failure after the hold gives it back
	u := newWalker(context.Background(), nil, archiveAt(path, "readerr.zip"), WalkRequest{Limits: testMemberLimits, Pool: pool})
	got := drainMembers(u)
	assert.Zero(t, pool.Used(), "reserved after the walk")
	assert.Len(t, got, 1)
	assert.Contains(t, got, "good.txt")

	skipped := map[string]int{}
	for _, m := range u.skips {
		assert.Equal(t, model.ReasonUnreadable, m.Reason)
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
		assert.Equal(t, model.ReasonUnreadable, msgs[0].Reason)
		assert.True(t, msgs[0].Transient)
	}
}

func TestTarGzMemberNamesMatchFileList(t *testing.T) {
	archive := model.File{Path: "../testdata/archives/test.tar.gz", Name: "test.tar.gz", DisplayName: "test.tar.gz", Suffix: ".gz"}
	want, stop, err := ListArchive(t.Context(), archive, config.Limits{MaxArchiveMemberCount: 1000, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
	require.NoError(t, err)
	require.Zero(t, stop)

	collector := model.NewMemberList(1000)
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

	collector := model.NewMemberList(3)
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

	collector := model.NewMemberList(1000)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "cut.tar.gz"),
		WalkRequest{Limits: testLimits(1024 * 1024)})
	nfi.drain(collector)

	_, ok := collector.Result()
	assert.False(t, ok, "a stream that ends short of the archive leaves a partial list, not a member list")
}

// TestTarGzMemberNamesIncludeTheMemberPastTheLimit: the walk stops before
// decompressing a member that would pass the unpack limit, but its name came
// with its header and is noted, so the names checked run up to and including it.
func TestTarGzMemberNamesIncludeTheMemberPastTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "budget.tar.gz")
	testkit.WriteTarGz(t, path, []testkit.Member{{"a.txt", "small\n"}, {"big.txt", strings.Repeat("x", 8192)}, {"c.txt", "small\n"}}...)

	collector := model.NewMemberList(1000)
	nfi := newWalker(context.Background(), nil, archiveAt(path, "budget.tar.gz"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: 4 * 1024, MaxArchiveMemberCount: 1000}})
	nfi.drain(collector)

	names, ok := collector.Result()
	assert.False(t, ok, "a walk the limit stopped leaves a partial list")
	var got []string
	for _, n := range names {
		got = append(got, n.Name)
	}
	assert.Equal(t, []string{"a.txt", "big.txt"}, got)
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: 4 * 1024}}, nfi.skips)
}

func TestOOXMLMemberExtraction(t *testing.T) {
	xlsxData := testkit.AmplifiedXLSX(t, "../testdata/test.xlsx")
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
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"report.xlsx", string(testkit.AmplifiedXLSX(t, "../testdata/test.xlsx"))}}...)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	nfi := newWalker(ctx, nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 * 1024 * 1024)})
	assert.Empty(t, nfi.drain(nil), "a cancelled walk must not parse or yield the member")
	assert.Empty(t, nfi.skips, "cancellation must not be acknowledged as a member skip")
}

// TestOOXMLMemberCountsInnerParts pins that an xlsx or docx member counts the declared size of
// its inner parts, text or not, and that the member which would pass the limit stops the archive.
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
			WalkRequest{Limits: config.Limits{MaxFileSize: 1 << 20, MaxUnpackedSize: limit, MaxMemory: 1 << 30, MaxArchiveMemberCount: 1000}})
		got := map[string]string{}
		for _, m := range nfi.drain(nil) {
			got[m.Name] = string(m.Content)
		}
		return got, nfi.skips, nfi.unpacked.used
	}
	plain := testkit.Member{"plain.txt", "ordinary text content\n"}

	// A text-less workbook counts like one with text. Room for both
	// workbooks, the text and the plain member exactly; less stops the walk
	// at the second workbook's inner parts.
	empty := testkit.XLSX(t, zip.Deflate, "", []string{strings.Repeat(`<row/>`, 2000)}, 1)
	withText := testkit.XLSX(t, zip.Deflate, `<sst><si><t>SECRETWORD</t></si></sst>`, []string{`<row r="1"><c t="s"><v>0</v></c></row>`}, 1)
	path := writeZip(testkit.Member{"empty.xlsx", string(empty)}, testkit.Member{"text.xlsx", string(withText)}, plain)
	got, _, _ := walk(path, 1<<20)
	text := int64(len(got["text.xlsx"]))
	require.Positive(t, text)
	upToInner := int64(len(empty)) + inner(empty) + int64(len(withText)) + inner(withText)
	exact := upToInner + text + int64(len(plain[1]))

	got, skips, used := walk(path, exact)
	assert.Contains(t, got["text.xlsx"], "SECRETWORD")
	assert.Contains(t, got, "plain.txt")
	assert.Empty(t, skips)
	assert.Equal(t, exact, used)

	got, skips, _ = walk(path, upToInner-1)
	assert.Empty(t, got, "the inner parts of text.xlsx pass the limit: nothing after empty.xlsx")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: upToInner - 1}}, skips)

	// A docx counts only the parts its reader decompresses: its image does not.
	report := testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("password")},
		testkit.Member{"word/media/image1.png", strings.Repeat("x", 6000)})
	path = writeZip(testkit.Member{"r1.docx", string(report)}, plain)
	got, skips, used = walk(path, 1<<20)
	assert.Contains(t, got["r1.docx"], "password")
	assert.Empty(t, skips)
	assert.Equal(t, int64(len(report)+len(testkit.DOCXPara("password"))+len(got["r1.docx"])+len(plain[1])), used)
}

// TestOOXMLMemberExtractedTextCounts: a small workbook whose cells repeat one
// long shared string expands to far more text than it holds; that text counts
// toward the limit and stops the archive before it is handed on.
func TestOOXMLMemberExtractedTextCounts(t *testing.T) {
	xlsx := testkit.AmplifiedXLSX(t, "../testdata/test.xlsx")
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), testkit.Member{"big.xlsx", string(xlsx)}, testkit.Member{"plain.txt", "after\n"})
	walk := func(limit int64) ([]Member, []model.Cause, int64) {
		w := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
			WalkRequest{Limits: config.Limits{MaxFileSize: 10 << 20, MaxUnpackedSize: limit, MaxMemory: 1 << 30, MaxArchiveMemberCount: 1000}})
		return w.drain(nil), w.skips, w.unpacked.used
	}
	members, _, used := walk(1 << 30) // the text stops at the declared size of its parts
	require.Len(t, members, 2)
	text := int64(len(members[0].Content))
	require.Greater(t, text, 2*int64(len(xlsx)), "the text must outgrow the container")

	limit := used - text - int64(len("after\n")) + text/2
	members, skips, _ := walk(limit)
	assert.Empty(t, members, "the text does not fit: neither it nor the member behind it is handed on")
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: limit}}, skips, "no note on text never scanned")
}

func TestOOXMLMemberRowErrorAck(t *testing.T) {
	sst := `<sst><si><t>alpha</t></si></sst>`
	bad := `<row r="2"><c r="A2" t="s"><v>99</v></c><c r="B2" t="inlineStr"><is><t>secret</t></is></c></row>`
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{
		{"mixed.xlsx", string(testkit.XLSX(t, zip.Deflate, sst, []string{`<row r="1"><c r="A1" t="s"><v>0</v></c></row>` + bad}, 1))},
		{"onlybad.xlsx", string(testkit.XLSX(t, zip.Deflate, sst, []string{bad}, 1))},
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
		if m.Reason == model.ReasonWorkbookIncomplete {
			acked[m.Member]++
		}
	}
	assert.Equal(t, map[string]int{"mixed.xlsx": 1, "onlybad.xlsx": 1}, acked, "got %+v", nfi.skips)
}

// A docx member with a damaged header is acknowledged as incomplete; the rest
// of the document and the later members are still scanned.
func TestOOXMLMemberDOCXDamagedPartAck(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{
		{"report.docx", string(testkit.Zip(t, testkit.Member{testkit.DOCXDocument, testkit.DOCXPara("password")}, testkit.Member{"word/header1.xml", ""},
			testkit.Member{"word/footer1.xml", testkit.DOCXPara("footer")}))},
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
		if m.Reason == model.ReasonDocumentIncomplete {
			acked[m.Member]++
		}
	}
	assert.Equal(t, map[string]int{"report.docx": 1}, acked, "got %+v", nfi.skips)

	// No room for report.docx's text: the walk stops, with no note on text never scanned.
	limits := testLimits(10 << 20)
	limits.MaxUnpackedSize = nfi.unpacked.used - int64(len("ordinary text content\n")) - 1
	stop := newWalker(context.Background(), nil, archiveAt(path, "members.zip"), WalkRequest{Limits: limits})
	assert.Empty(t, stop.drain(nil))
	assert.Equal(t, []model.Cause{{Reason: model.ReasonUnpackLimit, Level: model.CauseArchive, Limit: limits.MaxUnpackedSize}}, stop.skips)
}

// A docx member with a duplicate document part is acknowledged as unparsable
// and yields no text.
func TestOOXMLMemberDuplicateDOCXPart(t *testing.T) {
	doc := testkit.Member{testkit.DOCXDocument, testkit.DOCXBody(`<w:p><w:r><w:t>password</w:t></w:r></w:p>`)}
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"dup.docx", string(testkit.Zip(t, doc, doc))}}...)

	nfi := newWalker(context.Background(), nil, archiveAt(path, "members.zip"),
		WalkRequest{Limits: testLimits(10 << 20)})
	assert.Empty(t, nfi.drain(nil), "the member must not be yielded")
	skips := nfi.skips
	if assert.Len(t, skips, 1) {
		assert.Equal(t, model.ReasonOOXMLUnparsable, skips[0].Reason)
	}
}

func TestOOXMLMemberMisnamedTextFallback(t *testing.T) {
	path := testkit.WriteZip(t, filepath.Join(t.TempDir(), "members.zip"), []testkit.Member{{"data.xlsx", "csv,misnamed,as,xlsx\nplain,text\n"}}...)
	members, _ := walkAll(context.Background(), archiveAt(path, "members.zip"), testLimits(10*1024*1024), nil)
	require.Len(t, members, 1)
	assert.Equal(t, "data.xlsx", members[0].Name)
	assert.Equal(t, "csv,misnamed,as,xlsx\nplain,text\n", string(members[0].Content), "misnamed text member must be scanned raw")
}

func countAcks(skips []model.Cause, reason model.Reason) int {
	n := 0
	for _, m := range skips {
		if m.Reason == reason {
			n++
		}
	}
	return n
}

func TestMemberCountLimitScansTheFirstMembers(t *testing.T) {
	for _, ext := range []string{".zip", ".7z", ".tar"} {
		t.Run(ext, func(t *testing.T) {
			walk := func(limit int) ([]string, []model.Cause) {
				lim := config.Limits{MaxFileSize: 1024 * 1024, MaxUnpackedSize: 100 * 1024 * 1024, MaxArchiveMemberCount: limit}
				members, skips := walkAll(context.Background(), archiveAt("../testdata/archives/ten_valid_files"+ext, "ten_valid_files"+ext), lim, nil)
				return memberNames(members), skips
			}
			all, skips := walk(10)
			require.Len(t, all, 10)
			assert.Empty(t, skips)

			names, skips := walk(5)
			assert.Equal(t, all[:5], names, "the first five in archive order")
			assert.Equal(t, []model.Cause{{Reason: model.ReasonMemberCountStop, Level: model.CauseArchive, Limit: 5}}, skips)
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
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024 * 1024, MaxUnpackedSize: 100 * 1024 * 1024, MaxArchiveMemberCount: 5}, Admit: mustMemberFilter(t, memberSpec(nil, []string{`\.blst`}))})
	count := len(nfi.drain(nil))
	assert.Equal(t, 4, count)
	assert.Equal(t, 0, countAcks(nfi.skips, model.ReasonMemberCountStop))
}

func TestMemberCountLimitFolderHeavyZip(t *testing.T) {
	// Directory entries carry size 0 and never count as candidates.
	nfi := newWalker(context.Background(), nil, archiveAt("../testdata/archives/only_folders.zip", "only_folders.zip"),
		WalkRequest{Limits: config.Limits{MaxFileSize: 1024 * 1024, MaxUnpackedSize: 100 * 1024 * 1024, MaxArchiveMemberCount: 1}})
	assert.Empty(t, nfi.drain(nil))
	assert.Equal(t, 0, countAcks(nfi.skips, model.ReasonMemberCountStop), "folder-only archives must not trip the member count")
}

func TestSkipAckPrecedence(t *testing.T) {
	// filter (silent) -> size -> unpack limit: labels must match the actual
	// reason, independent of how much earlier members unpacked; name-filtered
	// members get no acknowledgements at all.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	text := func(n int) []byte { return bytes.Repeat([]byte("a"), n) }
	for _, m := range []struct {
		name string
		size int
	}{
		{"a.txt", 1024},     // read (counts toward the unpack limit)
		{"skip.blst", 4096}, // blacklisted: silent, despite being oversized
		{"big.txt", 4096},   // over member size: size ack, NOT the unpack limit
		{"c.txt", 2048},     // within member size, over what is left: the archive stops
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
		WalkRequest{Limits: config.Limits{MaxFileSize: 2048, MaxUnpackedSize: 2560, MaxArchiveMemberCount: 1000}, Admit: mustMemberFilter(t, memberSpec(nil, []string{`\.blst`}))})
	var yielded []string
	for _, m := range nfi.drain(nil) {
		name := m.Name
		yielded = append(yielded, name)
	}
	assert.Equal(t, []string{"a.txt"}, yielded)

	skips := nfi.skips
	assert.Len(t, skips, 2)
	byName := map[string]model.Reason{}
	for _, m := range skips {
		byName[m.Member] = m.Reason
	}
	assert.Equal(t, model.ReasonSize, byName["big.txt"], "oversized member must be size-labeled even with the count spent")
	assert.Equal(t, model.ReasonUnpackLimit, byName[""], "the archive stops at c.txt")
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
		assert.Equal(t, model.ReasonDamaged, msgs[0].Reason)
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
		assert.Equal(t, model.ReasonCorrupt, msgs[0].Reason)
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
		assert.Equal(t, model.ReasonUnreadable, msgs[0].Reason)
		assert.True(t, msgs[0].Transient)
	}
}

// TestWalkStopsWhenYieldReturnsFalse: a caller that gives up ends the walk at
// the member in hand; nothing behind it is read or counted.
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
			assert.Equal(t, int64(len(first.Content)), w.unpacked.used, "nothing behind it may be counted")
		})
	}
}

func TestArchiveIterator_MembersDecompressedAndCountedOnce(t *testing.T) {
	// Regression for the zip/7z double-read bug: the look-ahead buffer was never
	// consumed, so every member was decompressed twice. Each member is handed
	// over and counted toward the unpack limit exactly once.
	formats := []string{".zip", ".tar", ".7z"}
	for _, ext := range formats {
		t.Run("single count "+ext, func(t *testing.T) {
			path := "../testdata/archives/ten_valid_files" + ext
			filename := "ten_valid_files" + ext

			nfi := newWalker(context.Background(), nil, archiveAt(path, filename), WalkRequest{Limits: testLimits(1024 * 1024)})
			var contentSum int64
			members := nfi.drain(nil)
			for _, m := range members {
				contentSum += int64(len(m.Content))
			}
			assert.Len(t, members, 10, "each member must be handed over exactly once")
			assert.Equal(t, contentSum, nfi.unpacked.used, "each member must be counted exactly once")

			// A limit of exactly the summed content must admit every member.
			tight := newWalker(context.Background(), nil, archiveAt(path, filename), WalkRequest{Limits: config.Limits{MaxFileSize: 1024 * 1024, MaxUnpackedSize: contentSum, MaxArchiveMemberCount: 1000}})
			assert.Len(t, tight.drain(nil), 10, "an exact-fit limit must not skip members")
			assert.Empty(t, tight.skips)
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
	var body, h bytes.Buffer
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
	sevenZipFilesInfo(&h, members)
	return writeSevenZip(t, body.Bytes(), h.Bytes())
}

// sevenZipSolid writes members as a 7z of ONE folder, stored (Copy coder):
// opening a member decodes the members before it.
func sevenZipSolid(t *testing.T, members []namedText) string {
	t.Helper()
	var body, h bytes.Buffer
	for _, m := range members {
		body.WriteString(m.text)
	}
	total := sevenZipNumber(uint64(body.Len()))
	h.Write([]byte{0x01, 0x04, 0x06}) // Header, MainStreamsInfo, PackInfo
	h.Write(sevenZipNumber(0))
	h.Write(sevenZipNumber(1))
	h.WriteByte(0x09) // Size
	h.Write(total)
	h.Write([]byte{0x00, 0x07, 0x0b, 0x01, 0x00}) // End, UnpackInfo, Folder, one, not external
	h.Write([]byte{0x01, 0x01, 0x00})             // one coder: simple, 1-byte id, Copy
	h.WriteByte(0x0c)                             // CodersUnpackSize
	h.Write(total)
	h.Write([]byte{0x00, 0x08, 0x0d}) // End UnpackInfo, SubStreamsInfo, NumUnpackStream
	h.Write(sevenZipNumber(uint64(len(members))))
	h.WriteByte(0x09) // Size: all but the last
	for _, m := range members[:len(members)-1] {
		h.Write(sevenZipNumber(uint64(len(m.text))))
	}
	h.Write([]byte{0x0a, 0x01}) // CRC, all defined
	for _, m := range members {
		h.Write(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE([]byte(m.text))))
	}
	h.Write([]byte{0x00, 0x00}) // End SubStreamsInfo, End StreamsInfo
	sevenZipFilesInfo(&h, members)
	return writeSevenZip(t, body.Bytes(), h.Bytes())
}

// sevenZipFilesInfo writes the FilesInfo of members, names only, and ends
// the header.
func sevenZipFilesInfo(h *bytes.Buffer, members []namedText) {
	var names bytes.Buffer
	names.WriteByte(0x00) // not external
	for _, m := range members {
		for _, r := range m.name {
			names.Write([]byte{byte(r), 0})
		}
		names.Write([]byte{0, 0})
	}
	h.WriteByte(0x05) // FilesInfo
	h.Write(sevenZipNumber(uint64(len(members))))
	h.WriteByte(0x11) // Name
	h.Write(sevenZipNumber(uint64(names.Len())))
	h.Write(names.Bytes())
	h.Write([]byte{0x00, 0x00}) // End FilesInfo, End Header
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
			assert.Equal(t, []model.Cause{{Reason: model.ReasonNameless, Level: model.CauseMember, Size: size}}, u.skips)
		})
	}
}

// TestIteratorDiagnosticCarriesArchive: the walk's diagnostics carry the
// archive's File.
func TestIteratorDiagnosticCarriesArchive(t *testing.T) {
	archive := model.File{Path: "/scan/a/x.rar", Name: "x.rar", RelPath: "a/x.rar", DisplayName: "x.rar"}

	var logger model.Logger
	WalkArchive(context.Background(), &logger, archive, WalkRequest{Limits: testMemberLimits}, func(Member) bool { return true })

	diags := logger.Drain()
	if len(diags) != 1 {
		t.Fatalf("want 1 diagnostic, got %+v", diags)
	}
	if d := diags[0]; d.Subject != "x.rar" || d.File == nil || *d.File != archive {
		t.Errorf("diagnostic %+v (file %+v)", d, d.File)
	}
}

// The archives below are built by hand: one folder with one coder. LZMA2 uses
// an uncompressed chunk, which decodes.

var (
	sevenZipLZMA2 = []byte{0x21}
	sevenZipText  = []byte(strings.Repeat("hello secret world\n", 20))
)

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

// sevenZipStreams is a StreamsInfo of one pack stream and one single-coder folder.
func sevenZipStreams(packSize uint64, id, props []byte, unpack uint64) []byte {
	var h bytes.Buffer
	h.Write([]byte{0x06, 0x00}) // PackInfo, PackPos 0
	h.Write(sevenZipNumber(1))
	h.WriteByte(0x09) // Size
	h.Write(sevenZipNumber(packSize))
	h.Write([]byte{0x00, 0x07, 0x0b}) // End, UnpackInfo, Folder
	h.Write(sevenZipNumber(1))
	h.WriteByte(0x00) // not external
	h.Write(sevenZipNumber(1))
	h.WriteByte(byte(len(id)) | 0x20) // simple coder with properties
	h.Write(id)
	h.Write(sevenZipNumber(uint64(len(props))))
	h.Write(props)
	h.WriteByte(0x0c) // CodersUnpackSize
	h.Write(sevenZipNumber(unpack))
	h.Write([]byte{0x00, 0x00}) // End UnpackInfo, End StreamsInfo
	return h.Bytes()
}

// sevenZipHeader is a plain header for one file "a.txt".
func sevenZipHeader(packSize uint64, id, props []byte, unpack uint64) []byte {
	var names bytes.Buffer
	names.WriteByte(0x00) // not external
	for _, r := range "a.txt" {
		names.Write([]byte{byte(r), 0})
	}
	names.Write([]byte{0, 0})
	var h bytes.Buffer
	h.Write([]byte{0x01, 0x04}) // Header, MainStreamsInfo
	h.Write(sevenZipStreams(packSize, id, props, unpack))
	h.WriteByte(0x05) // FilesInfo
	h.Write(sevenZipNumber(1))
	h.WriteByte(0x11) // Name
	h.Write(sevenZipNumber(uint64(names.Len())))
	h.Write(names.Bytes())
	h.Write([]byte{0x00, 0x00})
	return h.Bytes()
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

// lzma2Archive holds "a.txt" as one uncompressed LZMA2 chunk.
func lzma2Archive(t *testing.T) string {
	t.Helper()
	body := append([]byte{0x01, byte((len(sevenZipText) - 1) >> 8), byte(len(sevenZipText) - 1)}, sevenZipText...)
	body = append(body, 0x00)
	return writeSevenZip(t, body, sevenZipHeader(uint64(len(body)), sevenZipLZMA2, []byte{0}, uint64(len(sevenZipText))))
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
