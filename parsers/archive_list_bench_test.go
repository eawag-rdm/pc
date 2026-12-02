package parsers

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// benchMemberForms are member-path shaped names, 60-130 bytes, the range
// real archive member paths fall in - short base names flatter every scan.
var benchMemberForms = []string{
	"campaign_2024/site_alpha/raw_measurements/sensor_%04d/timeseries_%04d.csv",
	"deliverables/reports/quarterly/2024_q3/analysis_summary_%04d_v%04d.pdf",
	"processing/intermediate/scratch/temp_run_%04d/checkpoint_%04d.log",
	"documentation/methods/supplementary/protocol_%04d/section_%04d.md",
	"archive/scans/high_resolution/plate_%04d/microscopy_capture_%04d.tif",
}

// benchMemberNames builds n member paths from benchMemberForms.
func benchMemberNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf(benchMemberForms[i%len(benchMemberForms)], i, i)
	}
	return names
}

// benchWalkZip writes a zip holding one tiny member per name.
func benchWalkZip(b *testing.B, names []string) string {
	b.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			b.Fatalf("create member %q: %v", name, err)
		}
		if _, err := w.Write([]byte("x")); err != nil {
			b.Fatalf("write member %q: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		b.Fatalf("close zip: %v", err)
	}
	path := filepath.Join(b.TempDir(), "walk1000.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		b.Fatalf("write zip: %v", err)
	}
	return path
}

// BenchmarkArchiveNameWalk1000 is the reference cost the member filter is
// judged against: one file-list walk over a 1000-member archive.
func BenchmarkArchiveNameWalk1000(b *testing.B) {
	names := benchMemberNames(1000)
	path := benchWalkZip(b, names)
	archive := model.NewFile(path, "walk1000.zip", -1, "")

	b.ReportAllocs()
	for b.Loop() {
		list, stop, err := ListArchive(b.Context(), archive, config.Limits{MaxArchiveMemberCount: 10000, MaxUnpackedSize: 100 * 1024 * 1024}, nil, nil)
		if err != nil || stop != 0 || len(list) != len(names) {
			b.Fatalf("walk returned %d members (stop %v): %v", len(list), stop, err)
		}
		benchMemberSink += len(list)
	}
}
