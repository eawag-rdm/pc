package checks

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

func TestRunListsPDFFiles(t *testing.T) {
	files := []model.File{
		{Name: "document.pdf", Path: "/path/document.pdf", Suffix: ".pdf"},
		{Name: "document.txt", Suffix: ".txt"},
		{Name: "document.PDF", Suffix: ".PDF"},
		{Name: "scan.Pdf", Suffix: ".Pdf"},
		{Name: "docs/report.PDF"},                    // no Suffix set: the name decides
		{Name: "", Suffix: ".pdf"},                   // the suffix alone decides
		{Name: "file.pdf.backup", Suffix: ".backup"}, // ".pdf" not at the end
	}
	// Several archives: the list phase's workers add their members at once.
	var wantMembers []string
	for i := range 8 {
		name := fmt.Sprintf("bundle%d.zip", i)
		path := testkit.WriteZip(t, filepath.Join(t.TempDir(), name), testkit.Member{"docs/report.PDF", "x"}, testkit.Member{"notes.txt", "x"})
		files = append(files, model.NewFile(path, "", -1, ""))
		wantMembers = append(wantMembers, name+">docs/report.PDF")
	}

	got := Run(context.Background(), &model.Logger{}, compileFakes(t, config.Config{}, listNames), files, nil, nil, nil).PDFFiles

	var top, members []string
	for _, f := range got {
		if f.ArchiveName == "" {
			top = append(top, f.Name)
		} else {
			members = append(members, f.ArchiveName+">"+f.Name)
		}
	}
	if want := []string{"document.pdf", "document.PDF", "scan.Pdf", "docs/report.PDF", ""}; !slices.Equal(top, want) {
		t.Errorf("tracked %q, want %q", top, want)
	}
	if len(got) == 0 || got[0] != files[0] {
		t.Errorf("the file must be kept as added, got %+v", got)
	}
	slices.Sort(members)
	if !slices.Equal(members, wantMembers) {
		t.Errorf("tracked members %q, want %q", members, wantMembers)
	}
}
