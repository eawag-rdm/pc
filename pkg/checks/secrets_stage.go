package checks

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// scanNameUnsafe matches the characters a temp file name does not keep. What
// is left is ASCII, so a cut at any byte leaves a valid name.
var scanNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

const (
	// nameMax is NAME_MAX, the longest file name (in bytes) the file systems
	// pc runs on accept.
	nameMax = 255
	// scanSeqMax is the longest sequence prefix spool.write puts before a
	// name: an int's decimal digits and the "_".
	scanSeqMax = 20
)

// scanFileName is the one name a temp copy for the scanner gets, before the
// spool's sequence prefix: the base of name, sanitised to ASCII. extracted
// marks text pc extracted from a pdf/xlsx/docx: the copy then ends in .txt, so
// a scanner that skips those formats by extension does not skip the text
// extracted for it. A name too long for the file system keeps its tail, where
// the extension is, so the prefixed name stays within NAME_MAX.
func scanFileName(name string, extracted bool) string {
	base := scanNameUnsafe.ReplaceAllString(path.Base(name), "_")
	if extracted {
		base += ".txt"
	}
	if limit := nameMax - scanSeqMax; len(base) > limit {
		base = base[len(base)-limit:]
	}
	return base
}

// spool is the private temp directory the bytes pc hands the scanner are
// written to: archive members and extracted text. A run's Session owns one,
// registered in liveSpools from creation to remove, so RemoveScanTempDirs can
// reach it on a forced exit.
//
// write is called from many workers at once. mu guards the bookkeeping only -
// closed, werr, seq - and is never held across file I/O, so the workers do not
// queue on one another's disk writes: a write takes its number and joins
// writing under mu, then creates, fills and closes its own file outside it.
// remove sets closed under mu, so no write starts after it, and waits for the
// writes already started before it removes the directory: no file can appear
// in it afterwards.
type spool struct {
	mu     sync.Mutex // held for the bookkeeping of write, remove, failed and removed
	closed bool       // set by remove: no write starts after it
	werr   error      // the first failed write (a full disk); no write starts after it
	seq    int        // numbers the files, so equal names never collide

	dir string // created by newSpool, 0o700; "" when it was not. Fixed after newSpool
	err error  // why the directory could not be created. Fixed after newSpool

	writing    sync.WaitGroup // the writes started and not yet ended; remove waits for them
	removeOnce sync.Once      // remove's work, once; a concurrent second remove waits for it
	bufs       sync.Pool      // *bufio.Writer: one per write in flight, reused across writes

	opened func() // a test hook: run by each write once its file is open
}

// errSpoolRemoved refuses a write after remove.
var errSpoolRemoved = errors.New("temporary directory already removed")

// liveSpools is the one process global of the secrets scan: every spool from
// newSpool to remove, and whether RemoveScanTempDirs has run. It exists for
// RemoveScanTempDirs alone, so a process that exits without running its
// deferred cleanup still leaves nothing behind; per-run state stays in the
// Session.
var liveSpools struct {
	mu      sync.Mutex
	all     map[*spool]struct{}
	removed bool // set by RemoveScanTempDirs: newSpool creates no directory after it
}

// newSpool creates the directory, pc-secrets-* under $TMPDIR, and registers
// it. A failure stays in the spool, which then refuses every write; the run
// reports it. Once RemoveScanTempDirs has run it creates nothing and returns
// a removed spool. The directory is created under liveSpools.mu, so none can
// appear after RemoveScanTempDirs has looked.
func newSpool() *spool {
	s := &spool{}
	liveSpools.mu.Lock()
	defer liveSpools.mu.Unlock()
	if liveSpools.removed {
		s.closed = true
		return s
	}
	s.dir, s.err = os.MkdirTemp("", "pc-secrets-")
	if s.err != nil {
		s.dir = ""
		return s
	}
	if liveSpools.all == nil {
		liveSpools.all = make(map[*spool]struct{})
	}
	liveSpools.all[s] = struct{}{}
	return s
}

// RemoveScanTempDirs removes the temp directory of every secrets scan still
// running, and from then on newSpool creates none. It is for the paths that
// end the process without returning from the analysis - a forced exit on a
// second signal, a drain that timed out, a viewer closed mid-scan - where
// os.Exit would skip the run's own cleanup. Against a run still going it is
// best effort: the run writes nothing more, but a scanner it was just starting
// may still run, over copies that are gone.
func RemoveScanTempDirs() {
	liveSpools.mu.Lock()
	liveSpools.removed = true
	live := make([]*spool, 0, len(liveSpools.all))
	for s := range liveSpools.all {
		live = append(live, s)
	}
	liveSpools.mu.Unlock()
	for _, s := range live {
		s.remove()
	}
}

// failed reports whether the spool takes no more writes: its directory could
// not be created, a write failed, or it was removed.
func (s *spool) failed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err != nil || s.werr != nil || s.closed
}

// writeErr returns the first failed write, or nil.
func (s *spool) writeErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.werr
}

// removed reports whether remove has run.
func (s *spool) removed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// write is THE one writer of a temp file: it writes parts, separated by "\n",
// to a new file named by the sequence number and name (a scanFileName), and
// returns its path. The parts are written through a pooled buffer, never
// joined into one copy. A file that could not be written in full is removed,
// and the spool then refuses every later write with the first such error: the
// cause - a full disk, most likely - would only fail them one by one. After
// remove it writes nothing and returns errSpoolRemoved. Safe for concurrent
// use; see spool.
func (s *spool) write(name string, parts [][]byte) (string, error) {
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return "", errSpoolRemoved
	case s.err != nil:
		s.mu.Unlock()
		return "", s.err
	case s.werr != nil:
		err := s.werr
		s.mu.Unlock()
		return "", err
	case s.dir == "":
		// Never a path relative to the working directory.
		s.mu.Unlock()
		return "", errors.New("no temporary directory")
	}
	n := s.seq
	s.seq++
	s.writing.Add(1)
	s.mu.Unlock()
	defer s.writing.Done()

	p := filepath.Join(s.dir, fmt.Sprintf("%05d_%s", n, name))
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		if s.opened != nil {
			s.opened()
		}
		err = s.fill(f, parts)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(p)
		}
	}
	if err != nil {
		s.mu.Lock()
		if s.werr == nil {
			s.werr = err
		}
		s.mu.Unlock()
		return "", err
	}
	return p, nil
}

// fill writes parts to f through a buffer from the pool.
func (s *spool) fill(f *os.File, parts [][]byte) error {
	w, _ := s.bufs.Get().(*bufio.Writer)
	if w == nil {
		w = bufio.NewWriterSize(f, 32<<10)
	} else {
		w.Reset(f)
	}
	defer func() {
		w.Reset(nil) // the pool must not keep the file
		s.bufs.Put(w)
	}()
	for i, part := range parts {
		if i > 0 {
			if err := w.WriteByte('\n'); err != nil {
				return err
			}
		}
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return w.Flush()
}

// remove removes the directory, if one was created, and unregisters it. It
// waits for the writes in progress and is idempotent: the Session's End, the
// tests' cleanups and RemoveScanTempDirs may all reach one spool, and
// each returns once the directory is gone.
func (s *spool) remove() {
	s.removeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		s.writing.Wait()
		if s.dir != "" {
			os.RemoveAll(s.dir)
		}
		liveSpools.mu.Lock()
		delete(liveSpools.all, s)
		liveSpools.mu.Unlock()
	})
}

// stagedItem is one path the scanner is handed: a temp copy the run wrote - a
// top-level file's extracted text, or one archive member - or a file scanned
// where it is. It holds no text, only where the bytes are and what they came
// from; the File a finding names is built from it only for a finding.
type stagedItem struct {
	path   string // what the scanner reads
	file   int32  // the file's position in the scanner input's files; 0 in the stage
	member string // the member path; "" for the file itself
	size   int64  // the member's declared size
}

// stagedFile is what the run staged of one top-level file or archive: its
// copies, and what reading it could not read in full, for the secrets check
// to word as its own acknowledgements.
type stagedFile struct {
	items []stagedItem
	skips []readers.Skip
	lost  bool // the spool's failure left it, or part of it, unscanned
	done  bool // its walk or extraction finished, uncancelled; an unfinished record is not used
}

// secretStage indexes the copies the run's checks staged for the secrets
// scan, by the path of the file they were staged from. The repository phase
// reads it once the phases that write it have joined; mu orders the writers,
// workers of those phases, among themselves, and is held only to insert a
// record: each record is then filled by the one worker that inserted it.
type secretStage struct {
	gates  []secretGate          // one per enabled secrets rule
	limits readers.ArchiveLimits // what the secrets side extracts under: a batch under others shares nothing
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

// admits reports whether some secrets rule reads f, by the predicate its
// repository phase applies before it stages a file: not a directory, admitted
// by the rule's selector, and within its size limit - the size the collector
// recorded, or else the file's own.
func (st *secretStage) admits(f structs.File) bool {
	if f.IsDir || len(st.gates) == 0 {
		return false
	}
	size := f.Size
	if size <= 0 {
		size = structs.GetFileSize(f.Path)
	}
	var subjects Subjects
	subjects.Set(f)
	for i := range st.gates {
		if size <= st.gates[i].limit && st.gates[i].rule.Match(&subjects) {
			return true
		}
	}
	return false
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
// limits - and some secrets rule reads f. The record counts as finished only
// when the caller had not cancelled: a cancelled extraction may have stopped
// short, and the repository phase then extracts the file itself.
func (s *Session) stageText(ctx context.Context, batch *Batch, f structs.File, text fileText, skips []readers.Skip) {
	s.extractions.Add(1)
	st := s.stage
	if batch.limits != st.limits || !st.admits(f) {
		return
	}
	rec := st.reserve(st.files, f.Path)
	if rec == nil {
		return
	}
	s.writeText(rec, f, text, skips)
	rec.done = ctx.Err() == nil
}

// writeText stages the text extracted from the top-level file f in rec: the
// copy with the extraction's skips, the skips alone when there is no text,
// and nothing but the loss when the spool has failed or the write fails - the
// skips then speak of a scan that never happened.
func (s *Session) writeText(rec *stagedFile, f structs.File, text fileText, skips []readers.Skip) {
	switch {
	case s.spool.failed():
		rec.lost = true
	case len(text.units) == 0:
		rec.skips = skips
	default:
		p, err := s.spool.write(scanFileName(f.Name, true), text.units)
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

// archiveStage is the staging of one archive's members during a walk of it:
// the keyword check's, shared, or the secrets scan's own. The walk's worker
// owns it alone. It stages every member's copy and the walk's skips. A failed
// write stops the staging; the archive is then lost, and of its skips are kept
// those about what came before the failed member. A shared walk goes on, as
// the keyword check still needs it; the secrets scan's own walk stops there.
type archiveStage struct {
	run *Session
	rec *stagedFile

	before  int  // the walk's skip count before the member in hand was read
	stopped bool // no member is staged any more
	whole   bool // the spool had failed before the walk: nothing of it is reported

	// Set by a failed write: the member, the skip count before it was read
	// and the skip count once it was.
	failed               string
	readAhead, failSkips int
}

// newArchiveStage stages a walk into rec; it is called once the walk has
// found its first member, or found none.
func (s *Session) newArchiveStage(rec *stagedFile, it *readers.UnpackedFileIterator) *archiveStage {
	return &archiveStage{run: s, rec: rec, before: len(it.Skips())}
}

// stageArchive is beginArchive for a run with a secrets scan: it counts the
// walk, and stages the archive when the walk can stand for the secrets
// scan's own - the same limits, no member filter in front of it, a secrets
// side that wants every member - and some secrets rule reads f. Once the
// spool has failed the archive is lost from the start, as the secrets scan
// would not walk it.
func (s *Session) stageArchive(batch *Batch, f structs.File, it *readers.UnpackedFileIterator) *archiveStage {
	s.walks.Add(1)
	st := s.stage
	if batch.limits != st.limits || !st.wantsAllMembers || (batch.admit != nil && !batch.admit.Unfiltered()) || !st.admits(f) {
		return nil
	}
	rec := st.reserve(st.archives, f.Path)
	if rec == nil {
		return nil
	}
	a := s.newArchiveStage(rec, it)
	if s.spool.failed() {
		rec.lost, a.stopped, a.whole = true, true, true
	}
	return a
}

// add writes the member the walk has just read.
func (a *archiveStage) add(it *readers.UnpackedFileIterator) {
	if a.stopped {
		return
	}
	if hook := a.run.stage.onMember; hook != nil {
		hook()
	}
	name, content, size := it.UnpackedFile()
	p, err := a.run.spool.write(scanFileName(name, it.Extracted()), [][]byte{content})
	if err != nil {
		a.stopped, a.rec.lost = true, true
		a.failed, a.readAhead, a.failSkips = name, a.before, len(it.Skips())
		return
	}
	a.rec.items = append(a.rec.items, stagedItem{path: p, member: name, size: int64(size)})
	a.before = len(it.Skips())
}

// end records the walk's skips. The record counts as finished only when the
// walk ran to its end - the iterator's own, a member-count stop included -
// and the caller had not cancelled: a walk broken off short stays unfinished,
// and the repository phase walks the archive itself. A walk that panicked
// never gets here, and stays unfinished too.
func (a *archiveStage) end(ctx context.Context, it *readers.UnpackedFileIterator) {
	skips := it.Skips()
	switch {
	case a.whole:
	case a.stopped:
		a.rec.skips = dropUnscanned(skips[:a.failSkips], a.failed, a.readAhead)
	default:
		a.rec.skips = skips
	}
	a.rec.done = ctx.Err() == nil && !it.HasNext()
}

// scanInput is what one scanner run sees: files scanned where they are, and
// copies written to the run's spool, in the order the scan staged them.
type scanInput struct {
	run    *Session
	files  []structs.File // the rule's files, in repository order: stagedItem.file indexes them
	inputs []stagedItem   // what the scanner is handed, in order
	index  map[string]int // the path of each input -> its position in inputs

	// lost counts what the spool's failure left unscanned, one per file:
	// each top-level file whose copy was not written, or that was not
	// extracted because the spool had failed; each archive whose walk a
	// failed write ended, the failed member and the rest of it together; and
	// each archive not walked because the spool had failed before it.
	lost int
}

// lostMessage is the ONE acknowledgement of what the spool's failure left
// unscanned; ok is false when it left nothing. It is about the repository and
// Transient: a retry may find the disk writable again, so the result must not
// be cached. Its log line names no file, so the server adds no per-file note.
func (in *scanInput) lostMessage() (structs.Message, bool) {
	if in.lost == 0 {
		return structs.Message{}, false
	}
	sp := in.run.spool
	cause, err := "a temporary copy could not be written", sp.writeErr()
	if sp.err != nil {
		cause, err = "no temporary directory could be created", sp.err
	}
	output.GlobalLogger.Warning("IsFreeOfSecrets: %s not scanned: %v", fileCount(in.lost), err)
	verb := "were"
	if in.lost == 1 {
		verb = "was"
	}
	m := structs.Skip(structs.Repository{}, fmt.Sprintf("Secrets scan incomplete: %s; %s %s not scanned.", cause, fileCount(in.lost), verb))
	m.Transient = true
	return m, true
}

// addStaged hands the scanner what the stage holds of in.files[i], a
// top-level file or an archive, and returns its acknowledgements worded for
// the secrets scan. ok is false when a copy of it is already in this input:
// the file then shares its path with one staged before it, and is staged on
// its own.
func (in *scanInput) addStaged(i int, rec *stagedFile) (msgs []structs.Message, ok bool) {
	for _, item := range rec.items {
		if _, seen := in.index[item.path]; seen {
			return nil, false
		}
	}
	if rec.lost {
		in.lost++
	}
	for _, item := range rec.items {
		item.file = int32(i)
		in.add(item)
	}
	return acks(secretsScan, in.files[i], rec.skips), true
}

// addFile hands in.files[i] to the scanner where it is, by its absolute,
// symlink-resolved path: the scanner refuses a relative path and silently
// skips a symlink, and it reports findings under the path it was handed,
// which is the key source looks them up by. It fails when the path cannot be
// made absolute (the working directory is gone) or resolved.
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
	in.add(stagedItem{path: p, file: int32(i)})
	return nil
}

func (in *scanInput) add(item stagedItem) {
	if in.index == nil {
		in.index = make(map[string]int, len(in.files))
	}
	in.index[item.path] = len(in.inputs)
	in.inputs = append(in.inputs, item)
}

// paths is what the scanner is handed, in input order.
func (in *scanInput) paths() []string {
	paths := make([]string, len(in.inputs))
	for i, item := range in.inputs {
		paths[i] = item.path
	}
	return paths
}

// source returns the File a finding in input pos is reported against: the
// file itself, or the member it was copied from.
func (in *scanInput) source(pos int) structs.File {
	item := in.inputs[pos]
	f := in.files[item.file]
	if item.member == "" {
		return f
	}
	return structs.NewMember(f, item.member, item.size)
}
