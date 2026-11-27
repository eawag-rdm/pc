package readers

import (
	"context"
	"testing"

	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// TestIteratorDiagnosticCarriesArchive: with Archive set, the walk's
// diagnostics carry the archive's File; without it, only its name.
func TestIteratorDiagnosticCarriesArchive(t *testing.T) {
	output.GlobalLogger.SetJSONMode(true)
	output.GlobalLogger.ClearMessages()
	t.Cleanup(func() {
		output.GlobalLogger.ClearMessages()
		output.GlobalLogger.SetJSONMode(false)
	})
	archive := structs.File{Path: "/scan/a/x.rar", Name: "x.rar", RelPath: "a/x.rar", DisplayName: "x.rar"}

	withFile := InitArchiveIterator(context.Background(), archive.Path, archive.Name, testMemberLimits, nil)
	withFile.Archive = archive
	withFile.HasFilesToUnpack()
	nameOnly := InitArchiveIterator(context.Background(), archive.Path, archive.Name, testMemberLimits, nil)
	nameOnly.HasFilesToUnpack()

	diags := output.GlobalLogger.Drain()
	if len(diags) != 2 {
		t.Fatalf("want 2 diagnostics, got %+v", diags)
	}
	if d := diags[0]; d.Subject != "x.rar" || d.File == nil || *d.File != archive {
		t.Errorf("with Archive: %+v (file %+v)", d, d.File)
	}
	if d := diags[1]; d.Subject != "x.rar" || d.File != nil {
		t.Errorf("without Archive: %+v", d)
	}
}
