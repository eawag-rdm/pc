package parsers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

var benchMemberSink int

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

// benchWalkTarGz writes a tar.gz holding one small text member per name.
func benchWalkTarGz(b *testing.B, names []string) string {
	b.Helper()
	body := []byte("station report: placeholder text for the scanner to read\n")
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, name := range names {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}); err != nil {
			b.Fatalf("write header %q: %v", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			b.Fatalf("write member %q: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		b.Fatalf("close tar: %v", err)
	}
	if err := gw.Close(); err != nil {
		b.Fatalf("close gzip: %v", err)
	}
	path := filepath.Join(b.TempDir(), "walk1000.tar.gz")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		b.Fatalf("write tar.gz: %v", err)
	}
	return path
}

// BenchmarkArchiveContentWalkTarGz1000 drains a 1000-member tar.gz of small
// text members, unfiltered: the stream walk's per-member cost (header, sniff,
// read, hand-over), which the zip benchmarks above do not reach.
func BenchmarkArchiveContentWalkTarGz1000(b *testing.B) {
	names := make([]string, 1000)
	for i := range names {
		names[i] = fmt.Sprintf("campaign/site_%03d/report_%04d.txt", i%20, i)
	}
	path := benchWalkTarGz(b, names)

	b.ReportAllocs()
	for b.Loop() {
		scanned := 0
		WalkArchive(context.Background(), nil, archiveAt(path, "walk1000.tar.gz"),
			WalkRequest{Limits: config.Limits{MaxFileSize: 1024, MaxUnpackedSize: 100 * 1024 * 1024, MaxArchiveMemberCount: 10000}},
			func(Member) bool { scanned++; return true })
		if scanned != len(names) {
			b.Fatalf("scanned %d of %d members - the benchmark measures the wrong thing", scanned, len(names))
		}
		benchMemberSink += scanned
	}
}
