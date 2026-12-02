package checks

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// stagedItem is one file the scanner reads: a temp copy the run wrote - a
// top-level file's extracted text, or one archive member - or a file scanned
// where it is.
type stagedItem struct {
	path    string // what the scanner reads
	file    int32  // the file's position in the scanner input's files; 0 in the stage
	member  string // the member path; "" for the file itself
	size    int64  // the member's declared size
	inPlace bool   // the file itself, scanned where it is: no copy in the spool
}

// stagedFile is what the run staged of one top-level file or archive: its
// copies, and what reading it could not read in full, for the secrets check
// to word as its own acknowledgements.
type stagedFile struct {
	wants    []bool // the secrets rules that read it: a rule reads no other's record
	items    []stagedItem
	skips    []model.Cause
	tooLarge []tooLarge // the copies not written for their size, in walk order
	lost     bool       // the spool's failure left it, or part of it, unscanned
	done     bool       // its walk or extraction finished, uncancelled; an unfinished record is not used
}

// tooLarge is a copy larger than the spool's budget, which was not written:
// the member's, or the file's own text when member is "".
type tooLarge struct {
	member string
	size   int64
}

// secretStage indexes the copies the run's checks staged for the secrets scan,
// by the path of the file they were staged from. mu is held only to insert a
// record; the inserting worker then fills it alone.
type secretStage struct {
	gates  []secretGate  // one per enabled secrets rule
	limits config.Limits // what the secrets side extracts under: a batch under others shares nothing
	// wantsAllMembers says every secrets rule's selector - also its member
	// filter - is unfiltered: only then can a walk that yields every member
	// stand for its own.
	wantsAllMembers bool

	onMember func() // a test hook: run before each member a shared walk stages

	mu       sync.Mutex
	files    map[string]*stagedFile // top-level files whose text was staged
	archives map[string]*stagedFile // archives whose members were staged
}

// secretGate is what one secrets rule reads of a file: what its repository
// phase admits, before any reading - its selector and its size limit.
type secretGate struct {
	rule  *BoundRule // the repository rule; its selector narrows the scan's files
	limit int64      // secretSizeLimit of the rule
}

// admits returns which secrets rules read f (wants[i] for gate i), nil for none: as
// the repository phase decides before staging - not a directory, admitted by the
// rule's selector, within its size limit on disk (an archive has none).
func (st *secretStage) admits(f model.File) (wants []bool) {
	if f.IsDir || len(st.gates) == 0 {
		return nil
	}
	var size int64
	if !f.IsArchive || !parsers.IsSupportedArchive(f.Name) {
		size = model.FileSize(f.Path)
	}
	var subjects gateSubjects
	subjects.set(f)
	for i := range st.gates {
		if size <= st.gates[i].limit && st.gates[i].rule.match(&subjects) {
			if wants == nil {
				wants = make([]bool, len(st.gates))
			}
			wants[i] = true
		}
	}
	return wants
}

// reserve inserts an empty record for path in index and returns it, for the
// caller alone to fill; nil when path has one already: a second file of that
// path is then staged by the repository phase, on its own.
func (st *secretStage) reserve(index map[string]*stagedFile, path string) *stagedFile {
	st.mu.Lock()
	defer st.mu.Unlock()
	if index[path] != nil {
		return nil
	}
	rec := &stagedFile{}
	index[path] = rec
	return rec
}

// stageText records the text the keyword check extracted from f under batch,
// writing it to the spool when the extraction is the secrets side's - same
// limits - and some secrets rule reads f.
func (s *Session) stageText(ctx context.Context, batch *Batch, f model.File, text [][]byte, skips []model.Cause) {
	s.extractions.Add(1)
	st := s.stage
	if batch.limits != st.limits {
		return
	}
	wants := st.admits(f)
	if wants == nil {
		return
	}
	rec := st.reserve(st.files, f.Path)
	if rec == nil {
		return
	}
	rec.wants = wants
	s.writeText(ctx, rec, f, text, skips)
	rec.done = ctx.Err() == nil
}

// writeText stages the text extracted from the top-level file f in rec, for the
// secrets rules rec.wants names.
func (s *Session) writeText(ctx context.Context, rec *stagedFile, f model.File, text [][]byte, skips []model.Cause) {
	switch {
	case s.spool.failed():
		rec.lost = true
	case len(text) == 0:
		rec.skips = skips
	default:
		p, err := s.spool.write(ctx, scanFileName(f.Name, true), text, rec.wants)
		if errors.Is(err, errCopyTooLarge) {
			rec.tooLarge = []tooLarge{{size: copySize(text)}}
			return
		}
		if err != nil {
			rec.lost = true
			return
		}
		rec.items = []stagedItem{{path: p}}
		rec.skips = skips
	}
}

// staged returns the finished record of path in index, or nil.
func (st *secretStage) staged(index map[string]*stagedFile, path string) *stagedFile {
	st.mu.Lock()
	defer st.mu.Unlock()
	if rec := index[path]; rec != nil && rec.done {
		return rec
	}
	return nil
}

// archiveStage is the staging of one archive's members during a walk of it: the
// keyword check's, shared, or the secrets scan's own. The walk's worker owns
// it alone.
type archiveStage struct {
	run *Session
	rec *stagedFile

	stopped bool // no member is staged any more
	whole   bool // the spool had failed before the walk: nothing of it is reported

	// Set by a failed write: the member, and the walk's skip count once it
	// was read.
	failed    string
	failSkips int
}

// newArchiveStage stages a walk into rec, for the secrets rules rec.wants
// names; it is called before the walk.
func (s *Session) newArchiveStage(rec *stagedFile) *archiveStage {
	return &archiveStage{run: s, rec: rec}
}

// stageArchive counts the walk, and stages the archive when the walk can stand
// for the secrets scan's own. Nil-safe: it returns nil when the run has no
// secrets scan or the walk cannot serve it; add and end are then no-ops.
func (s *Session) stageArchive(batch *Batch, f model.File) *archiveStage {
	if s == nil {
		return nil
	}
	s.walks.Add(1)
	st := s.stage
	if batch.limits != st.limits || !st.wantsAllMembers || (batch.admit != nil && !batch.admit.Unfiltered()) {
		return nil
	}
	wants := st.admits(f)
	if wants == nil {
		return nil
	}
	rec := st.reserve(st.archives, f.Path)
	if rec == nil {
		return nil
	}
	rec.wants = wants
	a := s.newArchiveStage(rec)
	if s.spool.failed() {
		rec.lost, a.stopped, a.whole = true, true, true
	}
	return a
}

// add writes the member the walk has just handed over. A member too large
// for the spool is passed over, and the staging goes on.
func (a *archiveStage) add(ctx context.Context, m parsers.Member) {
	if a == nil || a.stopped {
		return
	}
	if hook := a.run.stage.onMember; hook != nil {
		hook()
	}
	p, err := a.run.spool.write(ctx, scanFileName(m.Name, m.Extracted), [][]byte{m.Content}, a.rec.wants)
	if errors.Is(err, errCopyTooLarge) {
		a.rec.tooLarge = append(a.rec.tooLarge, tooLarge{member: m.Name, size: int64(len(m.Content))})
		return
	}
	if err != nil {
		a.stopped, a.rec.lost = true, true
		a.failed, a.failSkips = m.Name, m.Skips
		return
	}
	a.rec.items = append(a.rec.items, stagedItem{path: p, member: m.Name, size: int64(len(m.Content))})
}

// end records the walk's skips, without a binary member's. The record counts as
// finished only when the caller had not cancelled.
func (a *archiveStage) end(ctx context.Context, skips []model.Cause) {
	if a == nil {
		return
	}
	switch {
	case a.whole:
	case a.stopped:
		a.rec.skips = dropUnscanned(skips[:a.failSkips], a.failed)
	case slices.ContainsFunc(skips, isBinarySkip):
		a.rec.skips = slices.DeleteFunc(slices.Clone(skips), isBinarySkip)
	default:
		a.rec.skips = skips
	}
	if len(a.rec.tooLarge) > 0 {
		// Their notes speak of a scan that never happened.
		a.rec.skips = slices.DeleteFunc(slices.Clone(a.rec.skips), func(s model.Cause) bool {
			return s.Level == model.CauseMember && slices.ContainsFunc(a.rec.tooLarge, func(t tooLarge) bool { return t.member == s.Member })
		})
	}
	a.rec.done = ctx.Err() == nil
}

// scanInput is what one rule's scan sees: files scanned where they are, and
// copies written to the run's spool, in the order the scan staged them.
type scanInput struct {
	run    *Session
	rs     *ruleScan      // the rule's share of the run's batches
	logger *model.Logger  // the run's diagnostics
	files  []model.File   // the rule's files, in repository order: stagedItem.file indexes them
	inputs []stagedItem   // what the scanner reads, in order
	index  map[string]int // the path of each input -> its position in inputs
	links  map[string]int // the path of each input's link in the run's folder -> its position in inputs

	// found holds what the earlier batches found on the inputs, each finding
	// naming the copy's path (in index).
	found []secretFinding
	// failed and timedOut hold the files a batch left unscanned because the
	// scanner failed or its time ran out, by position in files.
	failed, timedOut map[int32]struct{}

	// lost holds, by position in files, what a failed temp directory, copy,
	// folder or link left unscanned.
	lost map[int32]struct{}
	// linkErr is the first error making the run's folder or linking an input
	// in it, for the log: it is not the spool's failure.
	linkErr error

	// junk is the run's archive junk test (Batch.junk); nil for none.
	junk *junkRun
}

// markLost counts in.files[i] as left unscanned by the temp directory's
// failure, or by a failure making the run's folder or a link in it.
func (in *scanInput) markLost(i int) {
	if in.lost == nil {
		in.lost = make(map[int32]struct{})
	}
	in.lost[int32(i)] = struct{}{}
}

// lostMessage is the one acknowledgement of what in.lost holds but in.failed
// does not; ok is false when that is nothing. It is Transient: a retry may find
// the disk writable, so the result must not be cached.
func (in *scanInput) lostMessage() (model.Message, bool) {
	n := 0
	for i := range in.lost {
		if _, failed := in.failed[i]; !failed {
			n++
		}
	}
	if n == 0 {
		return model.Message{}, false
	}
	sp := in.run.spool
	cause := model.ReasonTempCopy
	err := sp.writeErr()
	switch {
	case sp.err != nil:
		cause, err = model.ReasonTempDir, sp.err
	case err == nil:
		cause, err = model.ReasonTempLink, in.linkErr
	}
	in.logger.Warning("IsFreeOfSecrets: %s not scanned: %v", fileCount(n), err)
	return model.NewSkip(model.Repository{}, model.SecretsScan, model.Cause{Reason: cause, Count: n, Transient: true}), true
}

// addStaged hands the scanner what the stage holds of in.files[i], a top-level
// file or an archive, and returns its acknowledgements worded for the secrets
// scan. ok is false when the record is not this rule's.
func (in *scanInput) addStaged(i int, rec *stagedFile) (msgs []model.Message, ok bool) {
	if !in.rs.reads(rec.wants) {
		return nil, false
	}
	for _, item := range rec.items {
		if _, seen := in.index[item.path]; seen {
			return nil, false
		}
	}
	if rec.lost {
		in.markLost(i)
	}
	for _, item := range rec.items {
		item.file = int32(i)
		in.add(item)
	}
	msgs = model.CauseNotes(model.SecretsScan, in.files[i], rec.skips)
	for _, t := range rec.tooLarge {
		var subject model.Source = in.files[i]
		if t.member != "" {
			subject = model.NewMember(in.files[i], t.member, t.size)
		}
		msgs = append(msgs, model.NewSkip(subject, model.SecretsScan, model.Cause{Reason: model.ReasonTempSpace, Size: t.size}))
	}
	return msgs, true
}

// addFile hands in.files[i] to the scanner where it is, by its absolute,
// symlink-resolved path, which the run's folder links (linkPath).
func (in *scanInput) addFile(i int) error {
	f := in.files[i]
	p, err := filepath.Abs(f.Path)
	if err != nil {
		// A PathError, so the transient classifier can judge it.
		return &fs.PathError{Op: "abs", Path: f.Path, Err: err}
	}
	if p, err = filepath.EvalSymlinks(p); err != nil {
		return err
	}
	if _, seen := in.index[p]; seen {
		return nil // two inputs, one target: the first source wins
	}
	in.add(stagedItem{path: p, file: int32(i), inPlace: true})
	return nil
}

func (in *scanInput) add(item stagedItem) {
	if in.index == nil {
		in.index = make(map[string]int, len(in.files))
	}
	in.index[item.path] = len(in.inputs)
	in.inputs = append(in.inputs, item)
}

// folder makes the run's own folder, the one path the scanner is handed, with a
// link to each input not scanned yet; never the spool dir itself, so a rule
// cannot see another rule's files. A failed link counts in in.lost; "": no folder.
func (in *scanInput) folder() string {
	var scan []int // positions in inputs
	for pos, item := range in.inputs {
		if item.inPlace || in.run.spool.kept(item.path) {
			scan = append(scan, pos)
		}
	}
	if len(scan) == 0 {
		return ""
	}
	dir, err := in.run.spool.scanDir(func(dir string) {
		in.links = make(map[string]int, len(scan))
		for _, pos := range scan {
			item := in.inputs[pos]
			link, err := linkInput(dir, item)
			if err != nil {
				in.linkFailed(int(item.file), err)
				continue
			}
			in.links[link] = pos
		}
	})
	if err != nil {
		in.links = nil
		for _, pos := range scan {
			in.linkFailed(int(in.inputs[pos].file), err)
		}
		return ""
	}
	return dir
}

// linkFailed counts in.files[i] as not scanned for err.
func (in *scanInput) linkFailed(i int, err error) {
	if in.linkErr == nil {
		in.linkErr = err
	}
	in.markLost(i)
}

// Where the run's folder puts its inputs. Package variables, so a test can
// take the other branch of each.
var (
	removeCopy = os.Remove
	hardLink   = os.Link
	// linkInPlace links a file scanned where it is into the run's folder: a
	// symlink, which the scanner follows (--follow-symlinks).
	linkInPlace = func() func(target, link string) error {
		if runtime.GOOS == "windows" {
			return hardLinkOrCopy
		}
		return os.Symlink
	}()
)

// linkInput links item into the run's folder and returns the link's path: a
// copy by hard link (symlink where unsupported), a file scanned in place by
// linkInPlace.
func linkInput(dir string, item stagedItem) (string, error) {
	if !item.inPlace {
		link := filepath.Join(dir, filepath.Base(item.path))
		if err := hardLink(item.path, link); err != nil {
			if err := os.Symlink(item.path, link); err != nil {
				return "", err
			}
		}
		return link, nil
	}
	link := linkPath(dir, item.path)
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		return "", err
	}
	if err := linkInPlace(item.path, link); err != nil {
		return "", err
	}
	return link, nil
}

// hardLinkOrCopy links target to link by a hard link, or copies it where a hard
// link cannot be made (another volume).
func hardLinkOrCopy(target, link string) error {
	if hardLink(target, link) == nil {
		return nil
	}
	src, err := os.Open(target)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(link, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(link)
	}
	return err
}

// gitName matches a name the .git escape of linkPath rewrites.
var gitName = regexp.MustCompile(`^\.git_*$`)

// linkPath is where the run's folder links the file at absolute path p:
// dir/files/p, so path filters match as on p. A component .git, .git_, ... gets
// one more "_" (the scanner skips .git folders); a file named .git keeps it.
func linkPath(dir, p string) string {
	parts := strings.Split(strings.TrimPrefix(p, filepath.VolumeName(p)), string(filepath.Separator))
	for i, part := range parts {
		if gitName.MatchString(part) && (i < len(parts)-1 || part != ".git") {
			parts[i] = part + "_"
		}
	}
	return filepath.Join(append([]string{dir, "files"}, parts...)...)
}

// source returns the File a finding in input pos is reported against: the
// file itself, or the member it was copied from.
func (in *scanInput) source(pos int) model.File {
	item := in.inputs[pos]
	f := in.files[item.file]
	if item.member == "" {
		return f
	}
	return model.NewMember(f, item.member, item.size)
}
