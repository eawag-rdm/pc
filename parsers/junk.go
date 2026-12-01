package parsers

import "strings"

// junkFolders applies a walk's junk test (WalkRequest.Junk) to the members of
// one archive, in archive order. A member below a junk folder is dropped; the
// outermost junk folder on its path is listed once - as the archive's own
// entry for it where the archive stores one, otherwise as an entry made up at
// the first member below it. The nil *junkFolders drops nothing.
//
// A folder is a member path up to and including a separator, "/" or "\" (an
// archive made on Windows), exactly as the archive spells it.
type junkFolders struct {
	junk func(folder string) bool

	// clean is the folder of the last member none of whose folders is junk,
	// last the last junk folder met: a member in the same folder as the one
	// before it costs one comparison, never a junk test.
	clean, last string

	// listed holds the junk folders listed so far, with "/" for every
	// separator, so a folder entry the archive stores after its contents,
	// twice, or with the other separator, is listed once.
	listed map[string]struct{}
}

// newJunkFolders returns the filter for junk, nil when junk is nil.
func newJunkFolders(junk func(folder string) bool) *junkFolders {
	if junk == nil {
		return nil
	}
	return &junkFolders{junk: junk}
}

// visit decides one member, named as the archive names it. isDir says the
// archive marks it as a folder, which matters only for a folder entry stored
// without its trailing separator.
//
// drop reports that the member is not listed: it lies below a junk folder, or
// it is the entry of a junk folder listed already. folder, when not empty, is
// a junk folder to list before the member - one the archive stores no entry
// for, or none before its contents.
func (j *junkFolders) visit(name string, isDir bool) (drop bool, folder string) {
	if j == nil {
		return false, ""
	}
	key := name
	if isDir && !hasSeparatorSuffix(name) {
		key = name + "/"
	}
	if j.last != "" && strings.HasPrefix(key, j.last) {
		return true, "" // below the junk folder of the member before, or its entry again
	}
	dir := key[:strings.LastIndexAny(key, `/\`)+1]
	if dir == "" || dir == j.clean {
		return false, ""
	}
	// Outermost first: only the outermost junk folder is listed. The folders
	// the clean one already holds were tested with it.
	for i := 0; i < len(dir); i++ {
		if dir[i] != '/' && dir[i] != '\\' {
			continue
		}
		if i == 0 || dir[i-1] == '/' || dir[i-1] == '\\' {
			continue // an empty element names no folder
		}
		f := dir[:i+1]
		if len(f) <= len(j.clean) && strings.HasPrefix(j.clean, f) {
			continue
		}
		if !j.junk(f) {
			continue
		}
		j.last = f
		slashed := strings.ReplaceAll(f, `\`, "/")
		if _, seen := j.listed[slashed]; seen {
			return true, ""
		}
		if j.listed == nil {
			j.listed = make(map[string]struct{})
		}
		j.listed[slashed] = struct{}{}
		if f == key {
			return false, "" // the folder's own entry: listed, and reported
		}
		return true, name[:i+1]
	}
	j.clean = dir
	return false, ""
}

// hasSeparatorSuffix reports whether name ends in "/" or "\".
func hasSeparatorSuffix(name string) bool {
	n := len(name)
	return n > 0 && (name[n-1] == '/' || name[n-1] == '\\')
}
