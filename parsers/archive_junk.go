package parsers

import "strings"

// junkFolders applies a walk's junk test (WalkRequest.Junk) to the members of
// one archive, in archive order.
type junkFolders struct {
	junk func(folder string) bool

	// clean is the folder of the last member none of whose folders is junk,
	// last the last junk folder met.
	clean, last string

	// listed holds the junk folders listed so far, with "/" for every
	// separator; once listing has stopped, no other folder is junk.
	listed  map[string]struct{}
	stopped bool
}

// newJunkFolders returns the filter for junk, nil when junk is nil.
func newJunkFolders(junk func(folder string) bool) *junkFolders {
	if junk == nil {
		return nil
	}
	return &junkFolders{junk: junk}
}

// visit decides one member, named as it is listed; drop reports that it is not listed.
func (j *junkFolders) visit(name string) (drop bool, folder string) {
	if j == nil {
		return false, ""
	}
	if j.last != "" && strings.HasPrefix(name, j.last) {
		return true, ""
	}
	dir := name[:strings.LastIndexAny(name, `/\`)+1]
	if dir == "" {
		return false, ""
	}
	// Folders shared with the last clean path were tested already: a deep path costs only its length.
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
			continue
		}
		f := dir[:i+1]
		if !j.junk(f) {
			continue
		}
		slashed := strings.ReplaceAll(f, `\`, "/")
		if _, seen := j.listed[slashed]; seen {
			j.last = f
			return true, ""
		}
		if j.stopped {
			continue
		}
		j.last = f
		if j.listed == nil {
			j.listed = make(map[string]struct{})
		}
		j.listed[slashed] = struct{}{}
		if f == name {
			return false, ""
		}
		return true, f
	}
	j.clean = dir
	return false, ""
}

// stopListing ends the listing of junk folders when the name list is full: only the junk folders
// already in the list stay junk. unlisted, the folder that no longer fit, is read like any other.
func (j *junkFolders) stopListing(unlisted string) {
	if j == nil {
		return
	}
	delete(j.listed, strings.ReplaceAll(unlisted, `\`, "/"))
	j.last, j.stopped = "", true
}

// folderEntry is the name a member is listed under.
func folderEntry(name string, isDir bool) string {
	if isDir && name != "" && !strings.HasSuffix(name, "/") && !strings.HasSuffix(name, `\`) {
		return name + "/"
	}
	return name
}
