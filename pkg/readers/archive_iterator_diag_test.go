package readers

import (
	"context"
	"testing"

	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// TestIteratorDiagnosticCarriesArchive: the walk's diagnostics carry the
// archive's File.
func TestIteratorDiagnosticCarriesArchive(t *testing.T) {
	archive := structs.File{Path: "/scan/a/x.rar", Name: "x.rar", RelPath: "a/x.rar", DisplayName: "x.rar"}

	var logger output.Logger
	WalkArchive(context.Background(), &logger, archive, testMemberLimits, nil, nil, func(Member) bool { return true })

	diags := logger.Drain()
	if len(diags) != 1 {
		t.Fatalf("want 1 diagnostic, got %+v", diags)
	}
	if d := diags[0]; d.Subject != "x.rar" || d.File == nil || *d.File != archive {
		t.Errorf("diagnostic %+v (file %+v)", d, d.File)
	}
}
