package parsers

import "strings"

// junkFolders applies a walk's junk test (WalkRequest.Junk) to the members of
// one archive, in archive order. A member below a junk folder is dropped; the
// outermost junk folder on its path is listed once - as the archive's own
// entry for it where the archive stores one, otherwise as an entry made up at
// the first member below it, so a folder entry stored after its contents
// (7z), twice, or with the other separator is listed once. The nil
// *junkFolders drops nothing.
//
// A folder is a member path up to and including a separator, "/" or "\" (an
// archive made on Windows), exactly as the archive spells it.
//
// Cost: linear in the length of each member path, however deep; a member in
// the folder of the member before it costs one comparison and no junk test.
type junkFolders struct {
	junk func(folder string) bool

	// clean is the folder of the last member none of whose folders is junk,
	// last the last junk folder met.
	clean, last string

	// listed holds the junk folders listed so far, with "/" for every
	// separator.
	listed map[string]struct{}
}

// newJunkFolders returns the filter for junk, nil when junk is nil.
func newJunkFolders(junk func(folder string) bool) *junkFolders {
	if junk == nil {
		return nil
	}
	return &junkFolders{junk: junk}
}

// visit decides one member, named as it is listed (folderEntry). drop
// reports that the member is not listed: it lies below a junk folder, or it is
// the entry of a junk folder listed already. folder, when not empty, is a junk
// folder to list before the member.
func (j *junkFolders) visit(name string) (drop bool, folder string) {
	if j == nil {
		return false, ""
	}
	if j.last != "" && strings.HasPrefix(name, j.last) {
		return true, "" // below the junk folder of the member before, or its entry again
	}
	dir := name[:strings.LastIndexAny(name, `/\`)+1]
	if dir == "" {
		return false, ""
	}
	// The folders dir shares with the clean one were tested with it: only the
	// ones past that prefix are tested, so a deep path costs no more than its
	// length.
	common := 0
	for common < len(dir) && common < len(j.clean) && dir[common] == j.clean[common] {
		common++
	}
	if common == len(dir) && len(dir) == len(j.clean) {
		return false, ""
	}
	// Outermost first: only the outermost junk folder is listed.
	for i := common; i < len(dir); i++ {
		if dir[i] != '/' && dir[i] != '\\' {
			continue
		}
		if i == 0 || dir[i-1] == '/' || dir[i-1] == '\\' {
			continue // an empty element names no folder
		}
		f := dir[:i+1]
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
		if f == name {
			return false, "" // the folder's own entry: listed, and reported
		}
		return true, f
	}
	j.clean = dir
	return false, ""
}

// folderEntry is the name a member is listed under: a folder the archive
// stores without its trailing separator (a zip folder marked by its
// attributes only, a tar folder header without the slash) gets "/", so the
// name checks and the junk test read it as the folder it is.
func folderEntry(name string, isDir bool) string {
	if isDir && name != "" && !strings.HasSuffix(name, "/") && !strings.HasSuffix(name, `\`) {
		return name + "/"
	}
	return name
}
