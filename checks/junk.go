package checks

import (
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// junkTest decides whether a folder is junk: whether an enabled IsValidName
// rule of one scope reports it - its selector admits the folder entry and the
// folder's own name is one it disallows. Everything below a junk folder is
// left out before any check runs, so the folder's finding is the one thing
// reported of it: a folder's contents are dropped exactly when the folder is
// reported. The nil *junkTest finds no junk.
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
// dispatch reads it.
func (t *junkTest) folder(f model.File) bool {
	if t == nil {
		return false
	}
	var subjects gateSubjects
	subjects.set(f)
	name := ownName(f.Name)
	for _, rule := range t.rules {
		if rule.match(&subjects) && disallowedName(name, rule.junkNames) {
			return true
		}
	}
	return false
}

// member is folder for a folder in an archive, named by its member path with
// the trailing separator: the archive walks' test (parsers.WalkRequest.Junk).
// It is safe for concurrent use.
func (t *junkTest) member(folder string) bool {
	return t.folder(model.NewMember(model.File{}, folder, 0))
}

// walkTest is the test the archive walks ask, nil when t finds no junk.
func (t *junkTest) walkTest() func(folder string) bool {
	if t == nil {
		return nil
	}
	return t.member
}

// junkOf is the junk test the entries' batches carry for the archive walks:
// Compile hands every entry the same one (Plan.buildJunkTests). nil for none,
// and for hand-built entries without a batch.
func junkOf(entries []PlanEntry) func(folder string) bool {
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
