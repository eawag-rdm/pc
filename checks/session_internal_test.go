package checks

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/eawag-rdm/pc/model"
)

func names(files []model.File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Name
	}
	return out
}

func TestAddPDF(t *testing.T) {
	var sess Session
	for _, file := range []model.File{
		{Name: "document.pdf", Path: "/path/document.pdf", Suffix: ".pdf"},
		{Name: "document.txt", Suffix: ".txt"},
		{Name: "document.PDF", Suffix: ".PDF"},
		{Name: "scan.Pdf", Suffix: ".Pdf"},
		{Name: "docs/report.PDF"},                    // a member name, no Suffix set
		{Name: "", Suffix: ".pdf"},                   // the suffix alone decides
		{Name: "file.pdf.backup", Suffix: ".backup"}, // ".pdf" not at the end
	} {
		sess.addPDF(file)
	}

	got := sess.pdfFiles()
	if want := []string{"document.pdf", "document.PDF", "scan.Pdf", "docs/report.PDF", ""}; !slices.Equal(names(got), want) {
		t.Errorf("tracked %q, want %q", names(got), want)
	}
	if want := (model.File{Name: "document.pdf", Path: "/path/document.pdf", Suffix: ".pdf"}); len(got) == 0 || got[0] != want {
		t.Errorf("the file must be kept as added, got %+v", got)
	}
}

// TestAddPDF_Concurrent: archive workers add members at once; the list loses none.
func TestAddPDF_Concurrent(t *testing.T) {
	var sess Session
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() { sess.addPDF(model.File{Name: fmt.Sprintf("doc%d.pdf", i)}) })
	}
	wg.Wait()
	if got := len(sess.pdfFiles()); got != 100 {
		t.Errorf("got %d PDFs, want 100", got)
	}
}
