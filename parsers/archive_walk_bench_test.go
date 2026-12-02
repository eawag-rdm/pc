package parsers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/config"
)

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
