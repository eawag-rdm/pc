package checks

import (
	"slices"
	"strings"
	"sync"

	"github.com/eawag-rdm/pc/model"
)

// junkTest decides whether a folder is junk: whether an enabled rule of one
// scope reports it - the rule's own junk test says so, and its selector admits
// the folder entry.
type junkTest struct {
	rules []*BoundRule // the rules of the scope with a junk test, as compiled for it
}

// newJunkTest returns the junk test of one scope's entries; nil when no rule
// there has one.
func newJunkTest(entries []PlanEntry) *junkTest {
	var rules []*BoundRule
	for _, entry := range entries {
		for _, rule := range entry.Rules {
			if rule.junk != nil {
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
	var subjects *gateSubjects
	for _, rule := range t.rules {
		if !rule.junk(f.Name) {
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
// (parsers.WalkRequest.Junk), once per folder of a member path.
func (t *junkTest) member(folder string) bool {
	if t == nil {
		return false
	}
	if !slices.ContainsFunc(t.rules, func(r *BoundRule) bool { return r.junk(folder) }) {
		return false
	}
	return t.folder(model.NewMember(model.File{}, folder, 0))
}

// junkRun is one run's use of the archive junk test (junkTest).
type junkRun struct {
	test *junkTest

	mu sync.Mutex
	// listed holds, per archive path, what its name listing reported: nil for a list in full,
	// else the junk folders of a list that stopped early.
	listed map[string]map[string]bool
}

// listTest is the test a name listing asks; nil (drop nothing) for a nil run.
func (r *junkRun) listTest() func(folder string) bool {
	if r == nil {
		return nil
	}
	return r.test.member
}

// recordList records the name listing of archive: in full, or stopped early. After an early stop only
// the junk folders among names (with "/" as separator) stay junk. The file-list phase records before
// the content phase walks, the content phase before the repository phase walks.
func (r *junkRun) recordList(archive model.File, names []model.File, complete bool) {
	if r == nil {
		return
	}
	var reported map[string]bool
	if !complete {
		for _, f := range names {
			if folderName(f.Name) != f.Name && r.test.member(f.Name) {
				if reported == nil {
					reported = map[string]bool{}
				}
				reported[strings.ReplaceAll(f.Name, `\`, "/")] = true
			}
		}
		if reported == nil {
			return
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.listed == nil {
		r.listed = make(map[string]map[string]bool)
	}
	r.listed[archive.Path] = reported
}

// walkTest is the test a walk of archive asks: nil unless its names were listed, or the walk lists
// them (archive.MemberNames); after a list that stopped early, true only for the junk folders it
// reported.
func (r *junkRun) walkTest(archive model.File) func(folder string) bool {
	if r == nil {
		return nil
	}
	if archive.MemberNames == nil {
		r.mu.Lock()
		reported, done := r.listed[archive.Path]
		r.mu.Unlock()
		switch {
		case !done:
			return nil
		case reported != nil:
			return func(folder string) bool { return reported[strings.ReplaceAll(folder, `\`, "/")] }
		}
	}
	return r.test.member
}

// junkOf is the run's junkRun as the entries' batches carry it; nil for none,
// and outside a Session.
func junkOf(entries []PlanEntry) *junkRun {
	if len(entries) == 0 {
		return nil
	}
	return entries[0].Batch.junk
}

// JunkFolder reports whether the collected folder f is junk: the local
// collector lists it but does not enter it. False without a junk rule.
func (p *Plan) JunkFolder(f model.File) bool {
	return p.junkFiles.folder(f)
}
