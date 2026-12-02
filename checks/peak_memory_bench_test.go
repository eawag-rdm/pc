package checks

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/metrics"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/model"
)

// The peak-memory harness: how much RAM one run takes for 40 text files of 9
// MiB each, as plain files, as one zip and as one tar.gz: the baseline a RAM
// pool (maxMemory 64 MiB and 1 GiB) would be judged against.

// peakFileCount and peakFileSize are the workload: 40 files of 9 MiB, just
// under the default maxFileSize (20 MiB).
const (
	peakFileCount = 40
	peakFileSize  = 9 << 20
)

// heapSampler records the largest heap-object total and live heap seen.
type heapSampler struct {
	done       chan struct{}
	finished   chan struct{}
	heap, live uint64
}

// startHeapSampler samples runtime/metrics every interval until stop. Reading
// runtime/metrics does not stop the world, unlike runtime.ReadMemStats.
func startHeapSampler(interval time.Duration) *heapSampler {
	s := &heapSampler{done: make(chan struct{}), finished: make(chan struct{})}
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/heap/live:bytes"},
	}
	read := func() {
		metrics.Read(samples)
		s.heap = max(s.heap, samples[0].Value.Uint64())
		s.live = max(s.live, samples[1].Value.Uint64())
	}
	read()
	go func() {
		defer close(s.finished)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				read()
				return
			case <-ticker.C:
				read()
			}
		}
	}()
	return s
}

// stop ends the sampling and returns the peaks.
func (s *heapSampler) stop() (heap, live uint64) {
	close(s.done)
	<-s.finished
	return s.heap, s.live
}

// peakBody is one peakFileSize text: log lines whose numbers vary, so it
// compresses about as well as real measurement logs, with one keyword hit in
// the last line - a scan that stops early misses it.
func peakBody() []byte {
	var buf bytes.Buffer
	buf.Grow(peakFileSize)
	const hit = "note: password rotated last week\n"
	for i := 0; buf.Len() < peakFileSize-len(hit); i++ {
		fmt.Fprintf(&buf, "2026-08-11T09:%02d:%02dZ sensor=s%03d depth_m=%d.%d temperature_c=%d.%02d conductivity=%d status=ok\n",
			i/60%60, i%60, i%997, i%40, i%10, 4+i%17, i%100, 200+i%313)
	}
	buf.Truncate(peakFileSize - len(hit))
	buf.WriteString(hit)
	return buf.Bytes()
}

// peakMember is the name of the i-th file of the workload.
func peakMember(i int) string { return fmt.Sprintf("logs/station_%02d.txt", i) }

// writePeakArchive streams the workload into one archive at dir/name through
// add, so the 360 MiB never sit in memory at once.
func writePeakArchive(b testing.TB, dir, name string, add func(w io.Writer, body []byte) error) []model.File {
	b.Helper()
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	bw := bufio.NewWriter(f)
	if err := add(bw, peakBody()); err != nil {
		b.Fatalf("write %s: %v", name, err)
	}
	if err := bw.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	return []model.File{model.ToFile(path, "", -1, "")}
}

// writePeakZipOf writes the workload's files from up to to as one zip.
func writePeakZipOf(b testing.TB, dir, name string, from, to int) []model.File {
	return writePeakArchive(b, dir, name, func(w io.Writer, body []byte) error {
		zw := zip.NewWriter(w)
		zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
			return flate.NewWriter(w, flate.BestSpeed)
		})
		for i := from; i < to; i++ {
			mw, err := zw.Create(peakMember(i))
			if err != nil {
				return err
			}
			if _, err := mw.Write(body); err != nil {
				return err
			}
		}
		return zw.Close()
	})
}

// writePeakTarGzOf writes the workload's files from up to to as one tar.gz.
func writePeakTarGzOf(b testing.TB, dir, name string, from, to int) []model.File {
	return writePeakArchive(b, dir, name, func(w io.Writer, body []byte) error {
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			return err
		}
		tw := tar.NewWriter(gz)
		for i := from; i < to; i++ {
			if err := tw.WriteHeader(&tar.Header{Name: peakMember(i), Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
				return err
			}
			if _, err := tw.Write(body); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return gz.Close()
	})
}
