package checks

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"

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
// written to: archive members and extracted text.
type spool struct {
	dir string        // created by makeDir, 0o700; "" until then
	err error         // why makeDir failed; it is not retried
	seq int           // numbers the files, so equal names never collide
	buf *bufio.Writer // write's buffer, reset for each file
}

// makeDir creates the directory unless it exists; write calls it too. A
// failure is remembered and returned again, without a retry.
func (s *spool) makeDir() error {
	if s.dir != "" || s.err != nil {
		return s.err
	}
	s.dir, s.err = os.MkdirTemp("", "pc-secrets-")
	return s.err
}

// write is THE one writer of a temp file: it writes parts, separated by "\n",
// to a new file named by the sequence number and name (a scanFileName), and
// returns its path. The parts are written through the spool's one buffer, never
// joined into one copy. A file that could not be written in full is removed.
func (s *spool) write(name string, parts [][]byte) (string, error) {
	if err := s.makeDir(); err != nil {
		return "", err
	}
	p := filepath.Join(s.dir, fmt.Sprintf("%05d_%s", s.seq, name))
	s.seq++
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if s.buf == nil {
		s.buf = bufio.NewWriterSize(f, 32<<10)
	} else {
		s.buf.Reset(f)
	}
	w := s.buf
	for i, part := range parts {
		if i > 0 {
			if err = w.WriteByte('\n'); err != nil {
				break
			}
		}
		if _, err = w.Write(part); err != nil {
			break
		}
	}
	if err == nil {
		err = w.Flush()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(p)
		return "", err
	}
	return p, nil
}

// remove removes the directory, if one was created.
func (s *spool) remove() {
	if s.dir != "" {
		os.RemoveAll(s.dir)
	}
}

// scanInput is what one scanner run sees: files scanned where they are, and
// copies written to the spool.
type scanInput struct {
	spool   spool
	paths   []string
	sources map[string]structs.File // scanner path -> the File a finding is reported against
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
