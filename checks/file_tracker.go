package checks

import (
	"strings"
	"sync"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// fileTracker lists the files named like PDFs, in the order they were added.
// Its zero value is ready to use. Each run owns one (the engine's run state in
// diagSink); it is safe for concurrent use.
type fileTracker struct {
	// files is unexported on purpose: it is mutated under mu, so an exported
	// field would be a racy bypass of snapshotFiles.
	files []model.File
	mu    sync.Mutex
}

// addFileIfPDF records file if its name ends in ".pdf", ignoring case. A
// member is recorded as the File the walk built for it, ArchiveName and all.
func (ft *fileTracker) addFileIfPDF(file model.File) {
	if !strings.EqualFold(file.Suffix, ".pdf") && !parsers.HasSuffixFold(file.Name, ".pdf") {
		return
	}
	ft.mu.Lock()
	ft.files = append(ft.files, file)
	ft.mu.Unlock()
}

// snapshotFiles returns a copy of the tracked files taken under the tracker's
// lock. It is the only way out of the tracker: ft.files is mutated under ft.mu
// by addFileIfPDF, so any unsynchronized read would be a data race.
func (ft *fileTracker) snapshotFiles() []model.File {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return append([]model.File(nil), ft.files...)
}
