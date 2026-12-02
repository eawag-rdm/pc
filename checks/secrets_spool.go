package checks

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sync"
	"time"

	"github.com/eawag-rdm/pc/model"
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

// scanFileName is the name of a temp copy: the ASCII-sanitised base of name.
// Extracted text gets .txt, so a scanner skipping pdf/xlsx by extension reads
// it; a long name keeps its tail (the extension) to fit NAME_MAX.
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

// spool is the private temp directory for the scanner's copies, kept in batches
// of at most budget bytes. mu guards the bookkeeping only and is never held
// across file I/O.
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
// newSpool to remove, and whether RemoveScanTempDirs has run.
var liveSpools struct {
	mu      sync.Mutex
	all     map[*spool]struct{}
	removed bool // set by RemoveScanTempDirs: newSpool creates no directory after it
}

// newSpool creates the directory, pc-secrets-* under $TMPDIR, and registers it.
// budget bounds the bytes of the copies kept at once, and flush scans a batch
// that reached it (see spool); a budget of 0 sets no bound.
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
// running, and from then on newSpool creates none. It is for forced exits,
// where os.Exit skips the run's cleanup; best effort against a run still going.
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

// write is the one writer of a temp file: parts joined by "\n", named by
// sequence number and name. It returns errCopyTooLarge above the budget,
// flushes a full batch first, and refuses every write after a failure.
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

// flushBatch flushes, with mu held, released while flush runs: it waits for the
// writes in flight, hands every copy kept to flush, deletes them and counts
// their bytes free. Unlike remove, it waits only for writes in flight.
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

// scanDir creates a new, empty folder in the spool's directory for one scanner
// run, has fill put the run's files in it, and returns its path.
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

// remove removes the directory, if one was created, and unregisters it. It sets
// closed under mu and waits for the writes already started.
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

// The secrets scan's copies are scanned in batches: a write that would pass the
// spool's budget first has every rule's scanner run over the copies kept so
// far, which are then deleted.

// batchLoss is why a batch left a copy unscanned.
type batchLoss uint8

const (
	lossFailed   batchLoss = iota // the scanner failed
	lossTimedOut                  // the rule's time limit was spent
	lossLink                      // the copy could not be linked into the batch's folder
)

// errTimeSpent fails a scan that has none of its time limit left.
var errTimeSpent = errors.New("scanner time limit spent by the earlier batches")

// ruleScan is one secrets rule's share of the run's batches: how its scanner
// runs, and what the batches before its last one left it.
type ruleScan struct {
	attrs *secretAttrs  // the rule's, by identity
	index int           // its place in the Session's scans and in a copy's wants
	own   []bool        // the wants of the copies its repository phase writes itself
	left  time.Duration // of its timeoutSeconds: what its scans have not spent
	done  bool          // its last batch has run: no flush scans for it any more
	spent bool          // errTimeSpent was logged: once is enough

	flushed  bool                 // an earlier batch held copies of it
	findings []secretFinding      // of the earlier batches, each naming the copy's path
	strays   []secretFinding      // of the earlier batches, naming a path no copy was linked at
	lost     map[string]batchLoss // the copies an earlier batch left unscanned, and why
	linkErr  error                // the first error linking a copy into an earlier batch's folder
}

func (s *Session) addScan(attrs *secretAttrs) *ruleScan {
	i := len(s.scans)
	own := make([]bool, i+1)
	own[i] = true
	rs := &ruleScan{attrs: attrs, index: i, own: own, left: time.Duration(attrs.timeoutSeconds) * time.Second}
	s.scans = append(s.scans, rs)
	return rs
}

func (s *Session) scanFor(attrs *secretAttrs) *ruleScan {
	for _, rs := range s.scans {
		if rs.attrs == attrs {
			return rs
		}
	}
	return nil
}

func (rs *ruleScan) reads(wants []bool) bool {
	return rs.index < len(wants) && wants[rs.index]
}

// flushBatch is the spool's flush: every rule whose last batch has not run
// scans the copies of the batch it reads, in a folder of its own.
func (s *Session) flushBatch(ctx context.Context, copies []spoolCopy) {
	next := 0 // the scans before it are through
	defer func() {
		if r := recover(); r != nil {
			log.Printf("IsFreeOfSecrets scan of a batch panicked: %v\n%s", r, debug.Stack())
			s.logger.Warning("IsFreeOfSecrets: the scan of a batch failed: internal error")
			for _, rs := range s.scans[next:] {
				for _, p := range rs.batchPaths(copies) {
					rs.flushed = true
					rs.lose(p, lossFailed, nil)
				}
			}
		}
	}()
	for i, rs := range s.scans {
		if paths := rs.batchPaths(copies); len(paths) > 0 {
			rs.flushed = true
			s.scanBatch(ctx, rs, paths)
		}
		next = i + 1
	}
}

// batchPaths returns the copies of the batch rs scans: none once its last
// batch has run.
func (rs *ruleScan) batchPaths(copies []spoolCopy) []string {
	if rs.done {
		return nil
	}
	var paths []string
	for _, c := range copies {
		if rs.reads(c.wants) {
			paths = append(paths, c.path)
		}
	}
	return paths
}

// scanBatch runs rs's scanner over the copies at paths, linked into a folder of
// their own, and keeps what it finds for rs's repository phase.
func (s *Session) scanBatch(ctx context.Context, rs *ruleScan, paths []string) {
	links := make(map[string]string, len(paths)) // the link -> the copy
	dir, err := s.spool.scanDir(func(dir string) {
		for _, p := range paths {
			link, err := linkInput(dir, stagedItem{path: p})
			if err != nil {
				rs.lose(p, lossLink, err)
				continue
			}
			links[link] = p
		}
	})
	if err != nil {
		for _, p := range paths {
			rs.lose(p, lossLink, err)
		}
		return
	}
	defer os.RemoveAll(dir) // the links keep the copies' space taken
	findings, timedOut, err := rs.scan(ctx, dir)
	if err != nil {
		if ctx.Err() != nil || s.spool.removed() {
			return
		}
		rs.warn(s.logger, err)
		loss := lossFailed
		if timedOut {
			loss = lossTimedOut
		}
		for _, p := range links {
			rs.lose(p, loss, nil)
		}
		return
	}
	for _, fd := range findings {
		if p, ok := links[fd.Path]; ok {
			fd.Path = p
			rs.findings = append(rs.findings, fd)
		} else {
			rs.strays = append(rs.strays, fd)
		}
	}
}

// scan runs rs's scanner over dir within what is left of its time limit, and
// takes the time it ran off it. timedOut says a failure is the time limit's.
func (rs *ruleScan) scan(ctx context.Context, dir string) (findings []secretFinding, timedOut bool, err error) {
	if rs.left <= 0 {
		return nil, true, errTimeSpent
	}
	// The scan's own timeout nests under the caller's ctx, so a cancelled
	// request also cancels a running scanner.
	scanCtx, cancel := context.WithTimeout(ctx, rs.left)
	defer cancel()
	start := time.Now()
	findings, err = rs.attrs.scanner.Scan(scanCtx, dir)
	rs.left -= time.Since(start)
	return findings, err != nil && scanCtx.Err() == context.DeadlineExceeded, err
}

// warn logs a failed scan of rs; that its time is spent, only once.
func (rs *ruleScan) warn(logger *model.Logger, err error) {
	if errors.Is(err, errTimeSpent) {
		if rs.spent {
			return
		}
		rs.spent = true
	}
	logger.Warning("IsFreeOfSecrets: %v", err)
}

// lose records that a batch left the copy at path unscanned, for why; err is
// the link error of a lossLink.
func (rs *ruleScan) lose(path string, why batchLoss, err error) {
	if rs.lost == nil {
		rs.lost = make(map[string]batchLoss)
	}
	rs.lost[path] = why
	if why == lossLink && rs.linkErr == nil {
		rs.linkErr = err
	}
}

// takeEarlier takes over what the rule's earlier batches left of the inputs:
// the findings on the copies of in.inputs, and the files whose copies they left
// unscanned.
func (in *scanInput) takeEarlier() {
	rs := in.rs
	if !rs.flushed {
		return
	}
	for _, item := range in.inputs {
		why, ok := rs.lost[item.path]
		switch {
		case !ok || item.inPlace:
		case why == lossLink:
			in.linkFailed(int(item.file), rs.linkErr)
		default:
			in.leftUnscanned(why, item.file)
		}
	}
	for _, fd := range rs.findings {
		if _, ok := in.index[fd.Path]; ok {
			in.found = append(in.found, fd)
		}
	}
	in.found = append(in.found, rs.strays...)
}

// leftUnscanned counts in.files[i] as left unscanned by a batch, for why.
func (in *scanInput) leftUnscanned(why batchLoss, i int32) {
	set := &in.failed
	if why == lossTimedOut {
		set = &in.timedOut
	}
	if *set == nil {
		*set = make(map[int32]struct{})
	}
	(*set)[i] = struct{}{}
}

// unscannedMessages acknowledges the files a batch left unscanned: one message
// for each why.
func (in *scanInput) unscannedMessages() []model.Message {
	var msgs []model.Message
	if n := len(in.failed); n > 0 {
		msgs = append(msgs, model.NewSkip(model.Repository{}, model.SecretsScan, model.Cause{Reason: model.ReasonScannerFailed, Count: n, Transient: true}))
	}
	n := 0
	for i := range in.timedOut {
		_, failed := in.failed[i]
		_, lost := in.lost[i]
		if !failed && !lost {
			n++
		}
	}
	if n > 0 {
		msgs = append(msgs, model.NewSkip(model.Repository{}, model.SecretsScan, model.Cause{Reason: model.ReasonScanTimeout, Limit: int64(in.rs.attrs.timeoutSeconds), Count: n, Transient: true}))
	}
	return msgs
}
