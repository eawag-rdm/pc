package checks

import (
	"slices"
	"strings"
	"sync"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// junkTest decides whether a folder is junk: whether an enabled IsValidName
// rule of one scope reports it - the folder's own name equals or ends with a
// name the rule disallows, and its selector admits the folder entry.
// Everything below a junk folder is left out before any check runs, so the
// folder's finding is the one thing reported of it. The rule: a folder's
// contents are dropped only where the folder is reported - at the top level
// always (dropJunk), in an archive where its name listing reports it
// (junkRun). The nil *junkTest finds no junk.
type junkTest struct {
	rules []*BoundRule // the IsValidName rules of the scope, as compiled for it
}

// newJunkTest returns the junk test of one scope's entries; nil when no rule
// there disallows a name.
func newJunkTest(entries []PlanEntry) *junkTest {
	var rules []*BoundRule
	for _, entry := range entries {
		for _, rule := range entry.Rules {
			if rule.junkNames != nil {
				rules = append(rules, rule)
			}
		}
	}
	if rules == nil {
		return nil
	}
	return &junkTest{rules: rules}
}

// folder reports whether the folder entry f is junk, read as the scope's
// dispatch reads it. The name is tested first: a selector, which may read
// the whole path, runs only for a folder whose name is junk.
func (t *junkTest) folder(f model.File) bool {
	if t == nil {
		return false
	}
	name := ownName(f.Name)
	var subjects *gateSubjects
	for _, rule := range t.rules {
		if !disallowedName(name, rule.junkNames) {
			continue
		}
		if subjects == nil {
			subjects = new(gateSubjects)
			subjects.set(f)
		}
		if rule.match(subjects) {
			return true
		}
	}
	return false
}

// member is folder for a folder in an archive, named by its member path with
// the trailing separator: the test the archive walks ask
// (parsers.WalkRequest.Junk), once per folder of a member path. It reads the
// folder's own name on the plain string first and builds the entry only for
// a name that is junk: building it reads the whole path, so doing that for
// every folder of a deep path costs its length squared. It is safe for
// concurrent use.
func (t *junkTest) member(folder string) bool {
	if t == nil {
		return false
	}
	name := ownName(folder)
	if !slices.ContainsFunc(t.rules, func(r *BoundRule) bool { return disallowedName(name, r.junkNames) }) {
		return false
	}
	return t.folder(model.NewMember(model.File{}, folder, 0))
}

// junkRun is one run's use of the archive junk test (junkTest). A walk of an
// archive drops the junk only after the archive's name listing completed
// under the test, which reports every junk folder it dropped; a tar.gz walk
// that is the listing itself (dispatch hands it the name collector) drops it
// as it lists. Every other walk - the listing refused, failed or not yet run
// - drops nothing. Plan.Begin hands every batch of a run the same junkRun.
type junkRun struct {
	test *junkTest

	mu     sync.Mutex
	listed map[string]struct{} // the paths of the archives listed in full
}

// listTest is the test a name listing asks; nil (drop nothing) for a nil run.
func (r *junkRun) listTest() func(folder string) bool {
	if r == nil {
		return nil
	}
	return r.test.member
}

// listed records that archive's name listing completed under the test. The
// file-list phase records before the content phase walks, the content phase
// before the secrets scan walks.
func (r *junkRun) listedInFull(archive model.File) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.listed == nil {
		r.listed = make(map[string]struct{})
	}
	r.listed[archive.Path] = struct{}{}
}

// walkTest is the test a walk of archive asks: nil unless the archive was
// listed in full, or the walk lists it (archive.MemberNames).
func (r *junkRun) walkTest(archive model.File) func(folder string) bool {
	if r == nil {
		return nil
	}
	if archive.MemberNames == nil {
		r.mu.Lock()
		_, done := r.listed[archive.Path]
		r.mu.Unlock()
		if !done {
			return nil
		}
	}
	return r.test.member
}

// junkOf is the run's junkRun as the entries' batches carry it; nil for none,
// and for entries without a batch or outside a Session.
func junkOf(entries []PlanEntry) *junkRun {
	if len(entries) == 0 || entries[0].Batch == nil {
		return nil
	}
	return entries[0].Batch.junk
}

// dropJunk returns the collected files without the entries below a junk
// folder: the step that runs before every other. A nested junk folder goes
// with its parent, so only the outermost is reported. files itself is
// returned when nothing is dropped - CKAN lists no folders, so a CKAN package
// always takes that path.
func dropJunk(files []model.File, test *junkTest) []model.File {
	if test == nil {
		return files
	}
	var junk map[string]struct{} // the RelPath of each junk folder, with a trailing "/"
	for _, f := range files {
		if f.IsDir && test.folder(f) {
			if junk == nil {
				junk = make(map[string]struct{})
			}
			junk[f.RelPath+"/"] = struct{}{}
		}
	}
	if junk == nil {
		return files
	}
	kept := make([]model.File, 0, len(files))
	for _, f := range files {
		if !belowJunk(f.RelPath, junk) {
			kept = append(kept, f)
		}
	}
	return kept
}

// belowJunk reports whether a slash-separated path lies below one of the junk
// folders.
func belowJunk(rel string, junk map[string]struct{}) bool {
	for i := 0; i < len(rel); i++ {
		if rel[i] == '/' {
			if _, ok := junk[rel[:i+1]]; ok {
				return true
			}
		}
	}
	return false
}

// ownName is the last element of a file's or folder's name, the folder's one
// trailing separator aside. Both "/" and "\" separate: an archive written on
// Windows may use "\".
func ownName(name string) string {
	name = folderName(name)
	return name[strings.LastIndexAny(name, `/\`)+1:]
}

// disallowedName reports whether name equals or ends with one of the
// disallowed names, ignoring case.
func disallowedName(name string, disallowed []string) bool {
	for _, d := range disallowed {
		if parsers.HasSuffixFold(name, d) {
			return true // equal is the suffix of the whole name
		}
	}
	return false
}
