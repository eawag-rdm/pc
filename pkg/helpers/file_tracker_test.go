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

func TestFileTracker_AddFileIfPDF_WithSuffix(t *testing.T) {
	var tracker FileTracker
	pdfFile := structs.File{Name: "document.pdf", Path: "/path/document.pdf", Suffix: ".pdf"}

	tracker.AddFileIfPDF(pdfFile)

	got := tracker.SnapshotFiles()
	if len(got) != 1 || got[0] != pdfFile {
		t.Errorf("Expected [%+v], got %+v", pdfFile, got)
	}
}

func TestFileTracker_AddFileIfPDF_WithoutSuffix(t *testing.T) {
	var tracker FileTracker
	// .pdf in the name but no suffix field
	pdfFile := structs.File{Name: "document.pdf", Path: "/path/document.pdf"}

	tracker.AddFileIfPDF(pdfFile)

	if got := names(tracker.SnapshotFiles()); !slices.Equal(got, []string{"document.pdf"}) {
		t.Errorf("Expected [document.pdf], got %q", got)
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

func TestFileTracker_AddFileIfPDF_NonPDF(t *testing.T) {
	var tracker FileTracker
	tracker.AddFileIfPDF(structs.File{Name: "document.txt", Path: "/path/document.txt", Suffix: ".txt"})

	if got := tracker.SnapshotFiles(); len(got) != 0 {
		t.Errorf("Expected 0 files for non-PDF, got %d", len(got))
	}
}

func TestFileTracker_AddFileIfPDF_CaseInsensitive(t *testing.T) {
	var tracker FileTracker
	for _, file := range []structs.File{
		{Name: "document.PDF", Path: "/path/document.PDF", Suffix: ".PDF"},
		{Name: "scan.Pdf", Path: "/path/scan.Pdf", Suffix: ".Pdf"},
		{Name: "docs/report.PDF"}, // a member name, no Suffix set
	} {
		tracker.AddFileIfPDF(file)
	}

	if got := names(tracker.SnapshotFiles()); !slices.Equal(got, []string{"document.PDF", "scan.Pdf", "docs/report.PDF"}) {
		t.Errorf("Expected every PDF whatever its case, got %q", got)
	}
}

func TestFileTracker_AddFileIfPDF_MultipleFiles(t *testing.T) {
	var tracker FileTracker
	for _, file := range []structs.File{
		{Name: "doc1.pdf", Suffix: ".pdf"},
		{Name: "doc2.txt", Suffix: ".txt"},
		{Name: "doc3.pdf", Suffix: ".pdf"},
		{Name: "doc4.doc", Suffix: ".doc"},
	} {
		tracker.AddFileIfPDF(file)
	}

	if got := names(tracker.SnapshotFiles()); !slices.Equal(got, []string{"doc1.pdf", "doc3.pdf"}) {
		t.Errorf("Expected [doc1.pdf doc3.pdf], got %q", got)
	}
}

func TestFileTracker_EdgeCases(t *testing.T) {
	// Empty file name with a .pdf suffix
	var tracker FileTracker
	tracker.AddFileIfPDF(structs.File{Name: "", Suffix: ".pdf"})
	if got := tracker.SnapshotFiles(); len(got) != 1 {
		t.Errorf("Expected 1 file even with empty name, got %d", len(got))
	}

	// A name ending in 'pdf' but not '.pdf'
	var tracker2 FileTracker
	tracker2.AddFileIfPDF(structs.File{Name: "mypdf"})
	if got := tracker2.SnapshotFiles(); len(got) != 0 {
		t.Errorf("Expected 0 files for name ending in 'pdf' but not '.pdf', got %d", len(got))
	}

	// A name containing .pdf but not ending with it
	var tracker3 FileTracker
	tracker3.AddFileIfPDF(structs.File{Name: "file.pdf.backup", Suffix: ".backup"})
	if got := tracker3.SnapshotFiles(); len(got) != 0 {
		t.Errorf("Expected 0 files for name containing '.pdf' but not ending with it, got %d", len(got))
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
