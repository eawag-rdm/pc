package parsers

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// junkNamed is a junk test that finds a folder junk when its own name is one
// of names.
func junkNamed(names ...string) func(string) bool {
	return func(folder string) bool {
		name := strings.TrimRight(folder, `/\`)
		name = name[strings.LastIndexAny(name, `/\`)+1:]
		return slices.Contains(names, name)
	}
}

// TestJunkFoldersVisit pins what one archive's member list becomes under the junk test, in
// archive order, with folder entries made up for junk folders the archive stores none for.
func TestJunkFoldersVisit(t *testing.T) {
	type entry struct {
		name  string
		isDir bool
	}
	tests := []struct {
		name    string
		entries []entry
		want    []string
	}{
		{"folder entry first", []entry{{"venv/", true}, {"venv/a.py", false}, {"venv/lib/", true}, {"venv/lib/b.py", false}, {"data.csv", false}},
			[]string{"venv/", "data.csv"}},
		{"no folder entry", []entry{{"proj/venv/a.py", false}, {"proj/venv/b.py", false}, {"proj/x.txt", false}},
			[]string{"proj/venv/", "proj/x.txt"}},
		{"folder entry after its contents (7z order)", []entry{{"venv/a.py", false}, {"x.txt", false}, {"venv/", true}},
			[]string{"venv/", "x.txt"}},
		{"folder met again after another folder", []entry{{"venv/a.py", false}, {"data/x.txt", false}, {"venv/b.py", false}},
			[]string{"venv/", "data/x.txt"}},
		{"nested: only the outermost", []entry{{"venv/__pycache__/m.pyc", false}, {"src/__pycache__/n.pyc", false}},
			[]string{"venv/", "src/__pycache__/"}},
		{"a file named like junk is a file", []entry{{"data/venv", false}, {"data/venv.txt", false}},
			[]string{"data/venv", "data/venv.txt"}},
		{"folder stored without its separator", []entry{{"venv", true}, {"venv/a.py", false}},
			[]string{"venv/"}},
		{"Windows separators, mixed", []entry{{`venv\`, true}, {"venv/a.py", false}, {`venv\b.py`, false}},
			[]string{`venv\`}},
		{"empty element names no folder", []entry{{"/venv//a.py", false}, {"a//b.txt", false}},
			[]string{"/venv/", "a//b.txt"}},
		{"a clean folder's subfolder is still tested", []entry{{"src/a.py", false}, {"src/venv/b.py", false}},
			[]string{"src/a.py", "src/venv/"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			jf := newJunkFolders(junkNamed("venv", "__pycache__"))
			var got []string
			for _, e := range tt.entries {
				name := folderEntry(e.name, e.isDir)
				drop, folder := jf.visit(name)
				if folder != "" {
					got = append(got, folder)
				}
				if !drop {
					got = append(got, name)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("listed %q, want %q", got, tt.want)
			}
		})
	}

	// An empty path element is no folder, even for a test that would call
	// the empty name junk.
	empty := newJunkFolders(junkNamed(""))
	for _, name := range []string{"/a.txt", "b//c.txt"} {
		if drop, folder := empty.visit(name); drop || folder != "" {
			t.Errorf("%q: drop %v, folder %q; want neither", name, drop, folder)
		}
	}

	var none *junkFolders // no junk test: everything is listed
	if drop, folder := none.visit("venv/a.py"); drop || folder != "" {
		t.Errorf("nil filter: drop %v, folder %q; want neither", drop, folder)
	}
}

// TestJunkFoldersTestedOncePerFolder: a run of members in one folder costs
// one junk test per folder on its path, not one per member.
func TestJunkFoldersTestedOncePerFolder(t *testing.T) {
	calls := 0
	jf := newJunkFolders(func(string) bool { calls++; return false })
	for _, name := range []string{"a/b/1", "a/b/2", "a/b/3", "a/c/1", "a/c/2"} {
		jf.visit(name)
	}
	if calls != 3 { // a/, a/b/, a/c/
		t.Errorf("%d junk tests, want 3", calls)
	}
}

// junkArchive is the members every format holds: a junk folder with its entry,
// one without, nested junk, and a file named like junk in a clean folder.
var junkArchive = []testkit.Member{
	{"venv/", ""},
	{"venv/lib/site.py", "password"},
	{"venv/__pycache__/m.pyc", "password"},
	{"src/__pycache__/n.pyc", "password"},
	{"src/main.py", "password"},
	{"data/venv", "password"},
}

// TestJunkFoldersInArchives: the name listing, the content walk and the
// tar.gz name collector of every format leave out the members below a junk
// folder and list the folder once; the members left are scanned as before.
func TestJunkFoldersInArchives(t *testing.T) {
	junk := junkNamed("venv", "__pycache__")
	wantList := []string{"venv/", "src/__pycache__/", "src/main.py", "data/venv"}
	wantRead := []string{"src/main.py", "data/venv"}
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "a."+format), testkit.Archive(t, format, junkArchive...))
			archive := archiveAt(path, "a."+format)

			list, stop, err := ListArchive(t.Context(), archive, testMemberLimits, junk, nil)
			if err != nil || stop != 0 {
				t.Fatalf("listing: stop %v, err %v", stop, err)
			}
			if got := listedNames(list); !slices.Equal(got, wantList) {
				t.Errorf("listed %q, want %q", got, wantList)
			}

			names := model.NewMemberList(1000)
			var read []string
			skips := WalkArchive(context.Background(), nil, archive, WalkRequest{Limits: testMemberLimits, Junk: junk, Names: names}, func(m Member) bool {
				read = append(read, m.Name)
				return true
			})
			if len(skips) != 0 {
				t.Errorf("walk skips %v, want none", skips)
			}
			if !slices.Equal(read, wantRead) {
				t.Errorf("walk read %q, want %q", read, wantRead)
			}
			if format == "tar.gz" {
				collected, complete := names.Result()
				if got := listedNames(collected); !complete || !slices.Equal(got, wantList) {
					t.Errorf("collector: %q (complete %v), want the listing %q", got, complete, wantList)
				}
			}

			// No junk test: everything is listed and read, as before.
			list, _, _ = ListArchive(t.Context(), archive, testMemberLimits, nil, nil)
			if len(list) != len(junkArchive) {
				t.Errorf("without a junk test %d members listed, want %d", len(list), len(junkArchive))
			}
		})
	}

	// 7z stores folder entries after their contents.
	t.Run("7z", func(t *testing.T) {
		archive := archiveAt("../testdata/archives/complex_archive.7z", "complex_archive.7z")
		list, stop, err := ListArchive(t.Context(), archive, testMemberLimits, junkNamed("nested", "__MACOSX"), nil)
		if err != nil || stop != 0 {
			t.Fatalf("listing: stop %v, err %v", stop, err)
		}
		got := listedNames(list)
		for _, name := range got {
			if strings.HasPrefix(name, "__MACOSX/") && name != "__MACOSX/" || strings.HasPrefix(name, "complex_archive/nested/") && name != "complex_archive/nested/" {
				t.Errorf("listed %q, below a junk folder", name)
			}
		}
		for _, folder := range []string{"__MACOSX/", "complex_archive/nested/"} {
			if n := strings.Count(strings.Join(got, "\n")+"\n", folder+"\n"); n != 1 {
				t.Errorf("junk folder %q listed %d times, want once: %q", folder, n, got)
			}
		}
		var read []string
		WalkArchive(context.Background(), nil, archive, WalkRequest{Limits: testMemberLimits, Junk: junkNamed("nested", "__MACOSX")}, func(m Member) bool {
			read = append(read, m.Name)
			return true
		})
		if !slices.Contains(read, "complex_archive/alsoHasKeywords.py") || slices.ContainsFunc(read, func(n string) bool {
			return strings.HasPrefix(n, "complex_archive/nested/") || strings.HasPrefix(n, "__MACOSX/")
		}) {
			t.Errorf("walk read %q", read)
		}
	})
}

// TestJunkMembersDoNotCount: the members below a junk folder do not count
// toward maxArchiveMemberCount, in the listing or in the content walk.
func TestJunkMembersDoNotCount(t *testing.T) {
	members := []testkit.Member{{"venv/", ""}}
	for i := range 50 {
		members = append(members, testkit.Member{"venv/m" + strings.Repeat("x", i) + ".py", "x"})
	}
	members = append(members, testkit.Member{"a.txt", "x"}, testkit.Member{"b.txt", "x"})
	lim := testMemberLimits
	lim.MaxArchiveMemberCount = 3 // venv/, a.txt, b.txt
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "a."+format), testkit.Archive(t, format, members...))
			archive := archiveAt(path, "a."+format)
			junk := junkNamed("venv")
			list, stop, err := ListArchive(t.Context(), archive, lim, junk, nil)
			if err != nil || stop != 0 || len(list) != 3 {
				t.Errorf("listing: %d members, stop %v, err %v; want 3 and no stop", len(list), stop, err)
			}
			if _, stop, _ := ListArchive(t.Context(), archive, lim, nil, nil); stop != model.ReasonMemberCount {
				t.Errorf("without a junk test: stop %v, want the member count", stop)
			}
			if skips := WalkArchive(context.Background(), nil, archive, WalkRequest{Limits: lim, Junk: junk}, func(Member) bool { return true }); len(skips) != 0 {
				t.Errorf("walk skips %v, want none", skips)
			}
		})
	}
}

// TestJunkAfterTruncatedNames: once the tar.gz name collector has dropped
// names, the walk drops no more junk - a junk folder it did not keep is never
// reported, so its contents are read. Junk met before that stays dropped.
func TestJunkAfterTruncatedNames(t *testing.T) {
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), "a.tar.gz"), testkit.TarGz(t,
		testkit.Member{"venv/early.py", "x"}, testkit.Member{"a.txt", "x"}, testkit.Member{"__pycache__/late.pyc", "x"}))
	names := model.NewMemberList(2) // venv/ and a.txt
	var read []string
	WalkArchive(context.Background(), nil, archiveAt(path, "a.tar.gz"), WalkRequest{Limits: testMemberLimits, Junk: junkNamed("venv", "__pycache__"), Names: names}, func(m Member) bool {
		read = append(read, m.Name)
		return true
	})
	if want := []string{"a.txt", "__pycache__/late.pyc"}; !slices.Equal(read, want) {
		t.Errorf("read %q, want %q", read, want)
	}
	if kept, _ := names.Result(); !names.Truncated() || !slices.Equal(listedNames(kept), []string{"venv/", "a.txt"}) {
		t.Errorf("names %q (truncated %v), want venv/ and a.txt, truncated", listedNames(kept), names.Truncated())
	}
}

// TestJunkMembersDoNotCount7z: a 7z's member count, read from its header, is
// the limit's verdict only without a junk test; with one, the members left
// after the junk are counted.
func TestJunkMembersDoNotCount7z(t *testing.T) {
	archive := archiveAt("../testdata/archives/complex_archive.7z", "complex_archive.7z")
	junk := junkNamed("nested", "__MACOSX")
	all, _, err := ListArchive(t.Context(), archive, testMemberLimits, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	kept, _, err := ListArchive(t.Context(), archive, testMemberLimits, junk, nil)
	if err != nil || len(kept) >= len(all) {
		t.Fatalf("%d of %d members kept (err %v): the fixture has no junk", len(kept), len(all), err)
	}
	lim := testMemberLimits
	lim.MaxArchiveMemberCount = len(kept)
	if list, stop, err := ListArchive(t.Context(), archive, lim, junk, nil); err != nil || stop != 0 || len(list) != len(kept) {
		t.Errorf("with the junk test: %d members, stop %v, err %v; want %d and no stop", len(list), stop, err, len(kept))
	}
	if _, stop, _ := ListArchive(t.Context(), archive, lim, nil, nil); stop != model.ReasonMemberCount {
		t.Errorf("without a junk test: stop %v, want the member count", stop)
	}
}

// listedNames is the Name of each listed member.
func listedNames(list []model.File) []string {
	names := make([]string, len(list))
	for i, f := range list {
		names[i] = f.Name
	}
	return names
}
