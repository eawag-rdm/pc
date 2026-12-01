package checks

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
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
// closed, werr, seq, the batch - and is never held across file I/O, so the
// workers do not queue on one another's disk writes: a write takes its number
// and joins writing under mu, then creates, fills and closes its own file
// outside it. remove sets closed under mu, so no write starts after it, and
// waits for the writes already started before it removes the directory: no
// file can appear in it afterwards.
//
// The copies are kept in batches of at most budget bytes. A write that would
// pass the budget first flushes: it waits for the writes in flight, hands the
// copies written so far to flush, which scans them, and deletes them. The
// writes that come meanwhile wait for the flush; the flush waits only for the
// writes in flight, which wait for nothing but their file I/O.
type spool struct {
	mu     sync.Mutex // held for the bookkeeping of write, remove, failed and removed
	closed bool       // set by remove: no write starts after it
	werr   error      // the first failed write (a full disk); no write starts after it
	seq    int        // numbers the files, so equal names never collide

	dir string // created by newSpool, 0o700; "" when it was not. Fixed after newSpool
	err error  // why the directory could not be created. Fixed after newSpool

	// The batch, under mu. budget and flush are fixed after newSpool.
	budget   int64                                         // most bytes of copies kept at once; 0: no bound
	flush    func(ctx context.Context, copies []spoolCopy) // scans a full batch; set with budget
	used     int64                                         // bytes of the copies kept and of the writes in flight
	inflight int                                           // writes counted in used and not yet ended
	flushing bool                                          // a flush runs: no write starts
	idle     sync.Cond                                     // on mu: inflight fell to 0, or a flush ended
	live     map[string]spoolCopy                          // the copies kept, by path

	writing    sync.WaitGroup // the writes started and not yet ended; remove waits for them
	removeOnce sync.Once      // remove's work, once; a concurrent second remove waits for it
	bufs       sync.Pool      // *bufio.Writer: one per write in flight, reused across writes

	opened func() // a test hook: run by each write once its file is open
}

// spoolCopy is one copy the spool keeps: where, how large, and which secrets
// rules of the run read it - wants[i] for the Session's scans[i]. Copies of one
// file share one wants.
type spoolCopy struct {
	path  string
	size  int64
	wants []bool
}

// errCopyTooLarge refuses a copy larger than the spool's whole budget: it
// could never be kept. Unlike a failed write it does not stop the spool.
var errCopyTooLarge = errors.New("copy exceeds the temporary space")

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
// it. budget bounds the bytes of the copies kept at once, and flush scans a
// batch that reached it (see spool); a budget of 0 sets no bound. A failure
// stays in the spool, which then refuses every write; the run reports it.
// Once RemoveScanTempDirs has run it creates nothing and returns a removed
// spool. The directory is created under liveSpools.mu, so none can appear
// after RemoveScanTempDirs has looked.
func newSpool(budget int64, flush func(context.Context, []spoolCopy)) *spool {
	s := &spool{budget: budget, flush: flush}
	s.idle.L = &s.mu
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
// returns its path. wants says which secrets rules read the copy. The parts
// are written through a pooled buffer, never joined into one copy. A copy
// larger than the budget is not written: errCopyTooLarge. One that would pass
// the budget flushes the batch first (see spool), under ctx. A file that could
// not be written in full is removed, and the spool then refuses every later
// write with the first such error: the cause - a full disk, most likely - would
// only fail them one by one. After remove it writes nothing and returns
// errSpoolRemoved. Safe for concurrent use; see spool.
func (s *spool) write(ctx context.Context, name string, parts [][]byte, wants []bool) (string, error) {
	size := copySize(parts)
	s.mu.Lock()
	for {
		if err := s.refusal(); err != nil {
			s.mu.Unlock()
			return "", err
		}
		if s.budget <= 0 {
			break
		}
		if size > s.budget {
			s.mu.Unlock()
			return "", errCopyTooLarge
		}
		if s.flushing {
			s.idle.Wait()
			continue
		}
		if s.used+size <= s.budget {
			break
		}
		s.flushBatch(ctx)
	}
	n := s.seq
	s.seq++
	s.used += size
	s.inflight++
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight--; s.inflight == 0 {
		s.idle.Broadcast()
	}
	if err != nil {
		s.used -= size
		if s.werr == nil {
			s.werr = err
		}
		return "", err
	}
	if s.live == nil {
		s.live = make(map[string]spoolCopy)
	}
	s.live[p] = spoolCopy{path: p, size: size, wants: wants}
	return p, nil
}

// copySize is the size of the copy write makes of parts.
func copySize(parts [][]byte) int64 {
	size := int64(max(len(parts)-1, 0)) // the separators
	for _, part := range parts {
		size += int64(len(part))
	}
	return size
}

// refusal is why the spool takes no write now, or nil. Called with mu held.
func (s *spool) refusal() error {
	switch {
	case s.closed:
		return errSpoolRemoved
	case s.err != nil:
		return s.err
	case s.werr != nil:
		return s.werr
	case s.dir == "":
		// Never a path relative to the working directory.
		return errors.New("no temporary directory")
	}
	return nil
}

// flushBatch flushes, with mu held, released while flush runs: it waits for
// the writes in flight, hands every copy kept to flush, deletes them and
// counts their bytes free. No write starts while it runs. A copy that cannot
// be deleted, tried twice, stops the spool, as a failed write does: its space
// stays taken, so the budget could not be kept.
func (s *spool) flushBatch(ctx context.Context) {
	s.flushing = true
	for s.inflight > 0 {
		s.idle.Wait()
	}
	copies := make([]spoolCopy, 0, len(s.live))
	for _, c := range s.live {
		copies = append(copies, c)
	}
	clear(s.live)
	s.mu.Unlock()
	defer func() {
		var freed int64
		var rerr error
		for _, c := range copies {
			err := removeCopy(c.path)
			if err != nil {
				err = removeCopy(c.path)
			}
			if err == nil {
				freed += c.size
			} else if rerr == nil {
				rerr = err
			}
		}
		s.mu.Lock()
		s.used -= freed
		if rerr != nil && s.werr == nil {
			s.werr = rerr
		}
		s.flushing = false
		s.idle.Broadcast()
		// A panic in the scan must not leave the spool locked or flushing:
		// every write would wait for it for good.
		if r := recover(); r != nil {
			s.mu.Unlock()
			panic(r)
		}
	}()
	s.flush(ctx, copies)
}

// kept reports whether the copy at path is still kept: not yet flushed.
func (s *spool) kept(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.live[path]
	return ok
}

// scanDir creates a new, empty folder in the spool's directory for one
// scanner run, has fill put the run's files in it, and returns its path. Each
// run gets its own folder, so a scanner run reads only the files its rule
// selected. remove waits for a fill in progress, as for a write. A failure
// is the run's alone: unlike a failed write, it does not stop the spool. After
// remove it creates nothing and returns errSpoolRemoved.
func (s *spool) scanDir(fill func(dir string)) (string, error) {
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return "", errSpoolRemoved
	case s.err != nil:
		s.mu.Unlock()
		return "", s.err
	case s.dir == "":
		s.mu.Unlock()
		return "", errors.New("no temporary directory")
	}
	n := s.seq
	s.seq++
	s.writing.Add(1)
	s.mu.Unlock()
	defer s.writing.Done()

	// Every copy's name starts with its number: none is named like this.
	dir := filepath.Join(s.dir, fmt.Sprintf("scan-%d", n))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	fill(dir)
	return dir, nil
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

// stagedItem is one file the scanner reads: a temp copy the run wrote - a
// top-level file's extracted text, or one archive member - or a file scanned
// where it is. It holds no text, only where the bytes are and what they came
// from; the File a finding names is built from it only for a finding.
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
	skips    []parsers.Skip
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

// secretStage indexes the copies the run's checks staged for the secrets
// scan, by the path of the file they were staged from. The repository phase
// reads it once the phases that write it have joined; mu orders the writers,
// workers of those phases, among themselves, and is held only to insert a
// record: each record is then filled by the one worker that inserted it.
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

// admits returns which secrets rules read f - wants[i] for gate i - by the
// predicate its repository phase applies before it stages a file: not a
// directory, admitted by the rule's selector, and within its size limit -
// measured on disk, as that phase measures it (an archive has none). nil when
// none does.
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
// limits - and some secrets rule reads f. The record counts as finished only
// when the caller had not cancelled: a cancelled extraction may have stopped
// short, and the repository phase then extracts the file itself.
func (s *Session) stageText(ctx context.Context, batch *Batch, f model.File, text [][]byte, skips []parsers.Skip) {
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

// writeText stages the text extracted from the top-level file f in rec, for
// the secrets rules rec.wants names: the copy with the extraction's skips, the
// skips alone when there is no text, and nothing but the loss when the spool
// has failed or the write fails, or the copy's size when it is too large to be
// written - the skips then speak of a scan that never happened.
func (s *Session) writeText(ctx context.Context, rec *stagedFile, f model.File, text [][]byte, skips []parsers.Skip) {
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

// archiveStage is the staging of one archive's members during a walk of it:
// the keyword check's, shared, or the secrets scan's own. The walk's worker
// owns it alone. It stages every member's copy and the walk's skips. A failed
// write stops the staging; the archive is then lost, and of its skips are kept
// those about what came before the failed member. A shared walk goes on, as
// the keyword check still needs it; the secrets scan's own walk stops there.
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

// stageArchive is beginArchive for a run with a secrets scan: it counts the
// walk, and stages the archive when the walk can stand for the secrets
// scan's own - the same limits, no member filter in front of it, a secrets
// side that wants every member - and some secrets rule reads f. Once the
// spool has failed the archive is lost from the start, as the secrets scan
// would not walk it.
func (s *Session) stageArchive(batch *Batch, f model.File) *archiveStage {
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
	if a.stopped {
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

// end records the walk's skips, without a binary member's: the scanner reads
// no binary file, at the top level neither, and says nothing about one there.
// The record counts as finished only when the caller had not cancelled: a walk
// broken off short stays unfinished, and the repository phase walks the
// archive itself. The keyword check's walk - the one whose record is looked
// up - ends early only on a cancel; the walk's own stops, a member-count stop
// included, end it as finished. A walk that panicked never gets here, and
// stays unfinished too.
func (a *archiveStage) end(ctx context.Context, skips []parsers.Skip) {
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
		a.rec.skips = slices.DeleteFunc(slices.Clone(a.rec.skips), func(s parsers.Skip) bool {
			return s.Level == parsers.SkipMember && slices.ContainsFunc(a.rec.tooLarge, func(t tooLarge) bool { return t.member == s.Member })
		})
	}
	a.rec.done = ctx.Err() == nil
}

// scanInput is what one rule's scan sees: files scanned where they are, and
// copies written to the run's spool, in the order the scan staged them. The
// copies an earlier batch scanned are gone from the spool; what that batch
// found on them is taken over (takeEarlier), and the rest goes to the rule's
// last batch, its scanner run in the repository phase.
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

	// lost holds what the temp directory's failure, or a failure making the
	// run's folder or a link in it, left unscanned, by position in files:
	// each top-level file whose copy was not written, or that was not
	// extracted because the spool had failed; each archive whose walk a
	// failed write ended, the failed member and the rest of it together;
	// each archive not walked because the spool had failed before it; each
	// file with an input when the run's folder could not be made; and each
	// file with an input the folder could not link.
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

// lostMessage is the ONE acknowledgement of what in.lost holds but in.failed
// does not - a file counts once, for one cause; ok is false when that is
// nothing. It names one cause: the temp directory's that could
// not be created, else a failed copy write, else a failure making the run's
// folder or a link in it, where nothing was copied. It is about the
// repository and Transient: a retry may find the disk writable again, so the
// result must not be cached. Its log line names no file, so the server adds
// no per-file note.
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
	var cause string
	err := sp.writeErr()
	switch {
	case sp.err != nil:
		cause, err = "no temporary directory could be created", sp.err
	case err != nil:
		cause = "a temporary copy could not be written"
	default:
		cause, err = "a temporary link could not be made", in.linkErr
	}
	in.logger.Warning("IsFreeOfSecrets: %s not scanned: %v", fileCount(n), err)
	return secretsLostSkip(cause, n), true
}

// addStaged hands the scanner what the stage holds of in.files[i], a
// top-level file or an archive, and returns its acknowledgements worded for
// the secrets scan. ok is false when the record is not this rule's - the
// earlier batches did not scan its copies for it - or a copy of it is already
// in this input: the file then shares its path with one staged before it.
// Either way it is staged on its own.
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
	msgs = acks(secretsScan, in.files[i], rec.skips)
	for _, t := range rec.tooLarge {
		msgs = append(msgs, secretsCopyTooLargeSkip(in.files[i], t.member, t.size, in.run.spool.budget))
	}
	return msgs, true
}

// addFile hands in.files[i] to the scanner where it is, by its absolute,
// symlink-resolved path, which the run's folder links (linkPath): a file
// listed by a symlink is linked by its target, and two files with one target
// are one input. It fails when the path cannot be made absolute (the working
// directory is gone) or resolved.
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

// folder makes the run's own folder, the one path the scanner is handed. It
// holds a link to each input not scanned yet (linkInput): a file scanned where
// it is, and a copy the spool still keeps. The spool's directory holds the
// copies of every secrets rule of the run, so it is never handed on itself: a
// rule must not see the files of another. An input that cannot be linked -
// a name clash, a path too long - is left out, and its file counted in
// in.lost; the rest is scanned. When the folder itself cannot be made, every
// file with an input to link is counted, and folder returns "". With nothing
// to link it makes no folder and returns "".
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
	// removeCopy deletes a copy once a batch has scanned it.
	removeCopy = os.Remove
	// hardLink links a copy into the run's folder.
	hardLink = os.Link
	// linkInPlace links a file scanned where it is into the run's folder: a
	// symlink, which the scanner follows (--follow-symlinks). Windows grants
	// symlinks only to administrators or in Developer Mode, so there it is a
	// hard link, or a copy where the file is on another volume.
	linkInPlace = func() func(target, link string) error {
		if runtime.GOOS == "windows" {
			return hardLinkOrCopy
		}
		return os.Symlink
	}()
)

// linkInput links item into the run's folder dir and returns the link's
// path: a copy by a hard link under the copy's own name - or a symlink, where
// the file system has no hard links - and a file scanned where it is by
// linkInPlace at linkPath. The copies live in the spool's directory, which
// holds the run's folder too: one volume, so the hard link never fails for
// crossing volumes (EXDEV), and the symlink fallback is never needed on
// Windows, whose file systems take hard links.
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

// hardLinkOrCopy links target to link by a hard link, or copies it where a
// hard link cannot be made (another volume). The file was admitted by the
// rule's size limit, which bounds the copy as it bounds every copy pc writes
// for the scanner.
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

// linkPath is where the run's folder dir links the file at the absolute path
// p: at p itself, below dir/files. The scanner matches its path filters
// (node_modules/, vendor/, *.png, ...) against the path it finds a file
// through, here dir/files/p, so they match as they would against p itself.
// The scanner does not walk into a folder named .git, so a folder on p named
// .git, .git_, .git__, ... gets one more "_", and a file named .git_, .git__,
// ... too; a file named .git keeps its name, which the filters pass over as
// before. Each name keeps a name of its own: no two files share a link.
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
