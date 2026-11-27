package helpers

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/pkg/structs"
)

func names(files []structs.File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Name
	}
	return out
}

func TestFileTracker_ZeroValueEmpty(t *testing.T) {
	var tracker FileTracker
	if got := tracker.SnapshotFiles(); len(got) != 0 {
		t.Errorf("Expected no files, got %v", got)
	}
}

// TestFileTracker_AddFileIfPDF pins which files count as PDFs: a name or a
// suffix ending in ".pdf", in any case, and nothing else. The tracker keeps
// them as added, in order.
func TestFileTracker_AddFileIfPDF(t *testing.T) {
	var tracker FileTracker
	for _, file := range []structs.File{
		{Name: "document.pdf", Path: "/path/document.pdf", Suffix: ".pdf"},
		{Name: "named.pdf", Path: "/path/named.pdf"}, // no Suffix field
		{Name: "document.txt", Suffix: ".txt"},
		{Name: "document.PDF", Suffix: ".PDF"},
		{Name: "scan.Pdf", Suffix: ".Pdf"},
		{Name: "docs/report.PDF"}, // a member name, no Suffix set
		{Name: "doc4.doc", Suffix: ".doc"},
		{Name: "", Suffix: ".pdf"},                   // the suffix alone decides
		{Name: "mypdf"},                              // "pdf" without the dot
		{Name: "file.pdf.backup", Suffix: ".backup"}, // ".pdf" not at the end
	} {
		tracker.AddFileIfPDF(file)
	}

	got := tracker.SnapshotFiles()
	if want := []string{"document.pdf", "named.pdf", "document.PDF", "scan.Pdf", "docs/report.PDF", ""}; !slices.Equal(names(got), want) {
		t.Errorf("tracked %q, want %q", names(got), want)
	}
	if want := (structs.File{Name: "document.pdf", Path: "/path/document.pdf", Suffix: ".pdf"}); len(got) == 0 || got[0] != want {
		t.Errorf("the file must be kept as added, got %+v", got)
	}
}

func TestFileTracker_AddFileIfPDF_Member(t *testing.T) {
	var tracker FileTracker
	archive := structs.File{Name: "data.zip", Path: "/path/data.zip", DisplayName: "data.zip"}
	member := structs.NewMember(archive, "docs/guide.pdf", 100)

	tracker.AddFileIfPDF(member)

	got := tracker.SnapshotFiles()
	if len(got) != 1 || got[0] != member {
		t.Errorf("Expected the member as built, got %+v", got)
	}
}

func TestFileTracker_ConcurrentAccess(t *testing.T) {
	var tracker FileTracker
	var wg sync.WaitGroup
	numGoroutines := 100

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tracker.AddFileIfPDF(structs.File{Name: fmt.Sprintf("doc%d.pdf", id), Suffix: ".pdf"})
		}(i)
	}

	wg.Wait()

	if got := tracker.SnapshotFiles(); len(got) != numGoroutines {
		t.Errorf("Expected %d files, got %d", numGoroutines, len(got))
	}
}
