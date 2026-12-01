package checks

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// The peak-memory harness: how much RAM one run takes for 40 text files of
// 9 MiB each, as plain files, as one zip and as one tar.gz: the baseline a
// RAM pool (maxMemory 64 MiB and 1 GiB) would be judged against. Run each form
// in its own process, a few iterations at most - the fixture is 360 MiB:
//
//	go test -run '^$' -bench 'PeakMemory/zip/' -benchtime 3x ./checks/
//
// Three numbers per form, each the maximum over the iterations:
//
//   - peak-rss-MiB: the process's resident-set high-water mark (VmHWM) over
//     the run, reset just before it. The most honest number: it is what the
//     machine gave pc, garbage, stacks and runtime included, and nothing is
//     missed between samples. Linux only; the reset needs /proc/self/clear_refs.
//     Where it cannot be read the metric is left out, and the benchmark fails
//     under PC_REQUIRE_TOOLS=1. base-rss-MiB is the resident set at the reset
//     (test binary plus the fixture's file list), so peak minus base is about
//     what the run added - about, as the two maxima may come from different
//     iterations.
//   - peak-heap-MiB: the largest heap-object total (live data plus garbage not
//     yet swept), sampled every millisecond. It moves with GOGC; a spike
//     shorter than a sample can be missed.
//   - peak-live-MiB: the largest live heap a GC marked during the run. It does
//     not move with GOGC and is the closest to what a pool would count, but it
//     is only updated at the end of a GC cycle.
//
// The run's concurrency is GOMAXPROCS (the -N suffix): more workers hold more
// files at once.

// peakFileCount and peakFileSize are the workload: 40 files of 9 MiB, just
// under the default member limit (maxArchiveFileSize, 10 MiB).
const (
	peakFileCount = 40
	peakFileSize  = 9 << 20
)

// peakConfigs raise the per-archive total and the content-scan gate over the
// workload so every member is read; unlimited runs in the default pool (1 GiB),
// pool64 in the smallest, where one 9 MiB member (36 MiB held) fits at a time.
var peakConfigs = []struct {
	name    string
	general config.GeneralConfig
}{
	{"unlimited", config.GeneralConfig{MaxUnpackedSize: 1 << 30, MaxContentScanFileSize: 1 << 30}},
	{"pool64", config.GeneralConfig{MaxUnpackedSize: 1 << 30, MaxContentScanFileSize: 1 << 30, MaxMemory: 64 << 20}},
}

// peakForms write the workload in one form into dir and return the files a
// collector would hand over.
var peakForms = []struct {
	name  string
	write func(b *testing.B, dir string) []model.File
}{
	{"files", writePeakFiles},
	{"zip", writePeakZip},
	{"targz", writePeakTarGz},
}

func BenchmarkPeakMemory(b *testing.B) {
	for _, form := range peakForms {
		b.Run(form.name, func(b *testing.B) {
			files := form.write(b, b.TempDir())
			for _, c := range peakConfigs {
				b.Run(c.name, func(b *testing.B) {
					plan := benchLimitsPlan(b, c.general, false, benchKeywordSpec())
					res := measurePeak(b, plan, files)
					requireNoSkips(b, res.Messages)
					if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != peakFileCount {
						b.Fatalf("%d keyword findings, want %d - not every file was read", got, peakFileCount)
					}
				})
			}
		})
	}
}

// measurePeak runs the engine over files once per iteration and reports the
// peak metrics described above.
func measurePeak(b *testing.B, plan *Plan, files []model.File) Result {
	b.Helper()
	var peakRSS, baseRSS, peakHeap, peakLive uint64
	rssOK := true
	noRSS := func(reason string) {
		if os.Getenv("PC_REQUIRE_TOOLS") == "1" {
			b.Fatalf("no peak RSS, and PC_REQUIRE_TOOLS=1 requires it: %s", reason)
		}
		b.Logf("no peak RSS: %s", reason)
		rssOK = false
	}
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		// Return the fixture's and the last iteration's memory to the OS, so
		// the high-water mark starts from what is really in use.
		runtime.GC()
		debug.FreeOSMemory()
		if rssOK {
			if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0); err != nil {
				noRSS(err.Error())
			}
		}
		base := procStatusBytes("VmRSS")
		if rssOK && base == 0 {
			noRSS("VmRSS not readable from /proc/self/status")
		}
		sampler := startHeapSampler(time.Millisecond)
		b.StartTimer()

		benchLimitsResult = Run(context.Background(), &model.Logger{}, plan, files, nil, nil)

		b.StopTimer()
		heap, live := sampler.stop()
		peakHeap, peakLive = max(peakHeap, heap), max(peakLive, live)
		if rssOK {
			hwm := procStatusBytes("VmHWM")
			if hwm == 0 {
				noRSS("VmHWM not readable from /proc/self/status")
			}
			peakRSS, baseRSS = max(peakRSS, hwm), max(baseRSS, base)
		}
		b.StartTimer()
	}
	const mib = 1 << 20
	b.ReportMetric(float64(peakHeap)/mib, "peak-heap-MiB")
	b.ReportMetric(float64(peakLive)/mib, "peak-live-MiB")
	if rssOK {
		b.ReportMetric(float64(peakRSS)/mib, "peak-rss-MiB")
		b.ReportMetric(float64(baseRSS)/mib, "base-rss-MiB")
	}
	return benchLimitsResult
}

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

// procStatusBytes is the /proc/self/status field key (a kB value) in bytes,
// or 0 where it cannot be read.
func procStatusBytes(key string) uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(data)) {
		value, ok := strings.CutPrefix(line, key+":")
		if !ok {
			continue
		}
		kb, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(value), " kB"), 10, 64)
		if err != nil {
			return 0
		}
		return kb << 10
	}
	return 0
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

func writePeakFiles(b *testing.B, dir string) []model.File {
	b.Helper()
	body := peakBody()
	files := make([]model.File, 0, peakFileCount)
	for i := range peakFileCount {
		path := testkit.WriteFile(b, filepath.Join(dir, filepath.Base(peakMember(i))), body)
		files = append(files, model.ToFile(path, "", -1, ""))
	}
	return files
}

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

func writePeakZip(b *testing.B, dir string) []model.File {
	return writePeakZipOf(b, dir, "logs.zip", 0, peakFileCount)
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

func writePeakTarGz(b *testing.B, dir string) []model.File {
	return writePeakTarGzOf(b, dir, "logs.tar.gz", 0, peakFileCount)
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
