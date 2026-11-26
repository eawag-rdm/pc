package checks

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sync"

	"github.com/eawag-rdm/pc/pkg/output"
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
// written to: archive members and extracted text. A run's Session owns one; a
// secrets check run outside a session makes its own. Either way it is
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
// private spool's defer and RemoveScanTempDirs may all reach one spool, and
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

// scanInput is what one scanner run sees: files scanned where they are, and
// copies written to the spool.
type scanInput struct {
	spool   *spool
	paths   []string
	sources map[string]structs.File // scanner path -> the File a finding is reported against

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
	cause, err := "a temporary copy could not be written", in.spool.writeErr()
	if in.spool.err != nil {
		cause, err = "no temporary directory could be created", in.spool.err
	}
	output.GlobalLogger.Warning("IsFreeOfSecrets: %d file(s) not scanned: %v", in.lost, err)
	m := structs.Skip(structs.Repository{}, fmt.Sprintf("Secrets scan incomplete: %s; %d file(s) were not scanned.", cause, in.lost))
	m.Transient = true
	return m, true
}

// addFile hands a file to the scanner where it is, by its absolute,
// symlink-resolved path: the scanner refuses a relative path and silently
// skips a symlink, and it reports findings under the path it was handed,
// which is the key source looks them up by. It fails when the path cannot be
// made absolute (the working directory is gone) or resolved.
func (in *scanInput) addFile(f structs.File) error {
	p, err := filepath.Abs(f.Path)
	if err != nil {
		// A PathError, so the transient classifier can judge it.
		return &fs.PathError{Op: "abs", Path: f.Path, Err: err}
	}
	if p, err = filepath.EvalSymlinks(p); err != nil {
		return err
	}
	if _, seen := in.sources[p]; seen {
		return nil // two inputs, one target: the first source wins
	}
	in.register(p, f)
	return nil
}

// addCopy writes parts to the spool as name and hands the copy to the
// scanner; findings in it are reported against src.
func (in *scanInput) addCopy(src structs.File, name string, parts [][]byte) error {
	p, err := in.spool.write(name, parts)
	if err != nil {
		return err
	}
	in.register(p, src)
	return nil
}

func (in *scanInput) register(p string, f structs.File) {
	if in.sources == nil {
		in.sources = make(map[string]structs.File)
	}
	in.sources[p] = f
	in.paths = append(in.paths, p)
}

// source returns the File a finding in path is reported against.
func (in *scanInput) source(path string) (structs.File, bool) {
	f, ok := in.sources[path]
	return f, ok
}
