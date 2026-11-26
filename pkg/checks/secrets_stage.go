package checks

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"

	"github.com/eawag-rdm/pc/pkg/structs"
)

// scanNameUnsafe strips characters that are unsafe in a temp file name.
var scanNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// scanInput is what one scanner run sees: files scanned where they are, and
// bytes pc produced (archive members, extracted text) written to one private
// temp directory.
type scanInput struct {
	dir     string // created by makeDir, 0o700; "" until then
	dirErr  error  // why makeDir failed; it is not retried
	seq     int    // numbers the temp files, so equal base names never collide
	paths   []string
	sources map[string]structs.File // scanner path -> the File a finding is reported against
}

// addFile hands a file to the scanner where it is.
func (in *scanInput) addFile(f structs.File) {
	in.register(f.Path, f)
}

// addData writes data to a new file in the temp directory and hands that to
// the scanner; findings in it are reported against src. extracted marks text
// pc extracted from a pdf/xlsx/docx: the copy then ends in .txt, so a scanner
// that skips those formats by extension does not skip the text extracted for it.
func (in *scanInput) addData(src structs.File, name string, data []byte, extracted bool) error {
	if err := in.makeDir(); err != nil {
		return err
	}
	base := scanNameUnsafe.ReplaceAllString(path.Base(name), "_")
	if extracted {
		base += ".txt"
	}
	tmpPath := filepath.Join(in.dir, fmt.Sprintf("%05d_%s", in.seq, base))
	in.seq++
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	in.register(tmpPath, src)
	return nil
}

// makeDir creates the temp directory unless it exists; addData calls it too.
// A failure is remembered and returned again, without a retry.
func (in *scanInput) makeDir() error {
	if in.dir != "" || in.dirErr != nil {
		return in.dirErr
	}
	in.dir, in.dirErr = os.MkdirTemp("", "pc-leakcheck-")
	return in.dirErr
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

// cleanup removes the temp directory, if one was created.
func (in *scanInput) cleanup() {
	if in.dir != "" {
		os.RemoveAll(in.dir)
	}
}
