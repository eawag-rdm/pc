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
	files []structs.File
	mu    sync.Mutex
}

// AddFileIfPDF records file if its name ends in ".pdf", ignoring case. A
// member is recorded as the File the walk built for it, ArchiveName and all.
func (ft *FileTracker) AddFileIfPDF(file structs.File) {
	if !strings.EqualFold(file.Suffix, ".pdf") && !hasSuffixFold(file.Name, ".pdf") {
		return
	}
	ft.mu.Lock()
	ft.files = append(ft.files, file)
	ft.mu.Unlock()
}

// SnapshotFiles returns a copy of the tracked files taken under the tracker's
// lock. It is the only way out of the tracker: ft.files is mutated under ft.mu
// by AddFileIfPDF, so any unsynchronized read would be a data race.
func (ft *FileTracker) SnapshotFiles() []structs.File {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	return append([]structs.File(nil), ft.files...)
}

// hasSuffixFold reports whether s ends in suffix, ignoring case.
func hasSuffixFold(s, suffix string) bool {
	return len(s) >= len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}
