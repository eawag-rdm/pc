package helpers

import (
	"strings"
	"sync"

	"github.com/eawag-rdm/pc/pkg/structs"
)

// FileTracker lists the files named like PDFs, in the order they were added.
// Its zero value is ready to use. Each run owns one (the engine's run state in
// pkg/utils); it is safe for concurrent use.
type FileTracker struct {
	// files is unexported on purpose: it is mutated under mu, so an exported
	// field would be a racy bypass of SnapshotFiles.
	files  []string
	Header string
	mu     sync.Mutex
}

func NewFileTracker(header string) *FileTracker {
	return &FileTracker{
		files:  make([]string, 0),
		Header: header,
	}
}

func (ft *FileTracker) AddFileIfPDF(note string, file structs.File) {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	if file.Suffix == ".pdf" {
		ft.files = append(ft.files, note+file.Name)
	} else if strings.HasSuffix(file.Name, ".pdf") {
		ft.files = append(ft.files, note+file.Name)
	}
}

// SnapshotFiles returns a copy of the tracked files taken under the tracker's
// lock. It is the only way out of the tracker: ft.files is mutated under ft.mu
// by AddFileIfPDF, so any unsynchronized read would be a data race.
func (ft *FileTracker) SnapshotFiles() []string {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return append([]string(nil), ft.files...)
}
