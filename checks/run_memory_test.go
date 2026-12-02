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
	"runtime/metrics"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
	"github.com/eawag-rdm/pc/testkit"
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

// TestTextFileReservesFlat: a top-level text file reserves textFileReserve
// (one byte less is the ReasonPool note); a binary file reserves nothing.
func TestTextFileReservesFlat(t *testing.T) {
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)
	b := *batch
	b.pool = parsers.NewMemoryPool(textFileReserve - 1)
	runInPool := func(f model.File) []model.Message { return def.RunFile(context.Background(), f, ScopeFile, &b, rules) }
	msgs := runInPool(writeAckFile(t, "small.txt", []byte("password = x\n")))
	want := fmt.Sprintf("Skipped content scan of file: it needs more memory than the memory pool allows (%d bytes, from maxMemory).", textFileReserve-1)
	if len(msgs) != 1 || msgs[0].Content != want {
		t.Errorf("one byte short: want the pool note, got %+v", msgs)
	}
	b.pool = parsers.NewMemoryPool(1)
	if msgs := runInPool(writeAckFile(t, "blob.bin", []byte{0, 1, 2, 3, 0xff, 0xfe, 0, 0})); len(msgs) != 1 || !strings.Contains(msgs[0].Content, "binary") {
		t.Errorf("a binary file reserves nothing: got %+v", msgs)
	}
}

// TestSecretsExtractionUsesPool: the secrets scan's own extraction draws from
// the run's pool and words its note as a secrets-scan skip.
func TestSecretsExtractionUsesPool(t *testing.T) {
	pdf := writeAckFile(t, "a.pdf", testkit.PDF("text"))
	in := testInput(t, newSpool(0, nil), pdf)
	in.run.pool = parsers.NewMemoryPool(100)
	msgs := stageFile(context.Background(), &in, 0, ackLimits)
	want := "Skipped secrets scan of file: it needs more memory than the memory pool allows (100 bytes, from maxMemory)."
	if len(msgs) != 1 || msgs[0].Content != want {
		t.Errorf("want %q, got %+v", want, msgs)
	}
	in.run.pool = parsers.NewMemoryPool(1 << 30) // fits: released once staged
	stageFile(context.Background(), &in, 0, ackLimits)
	if n := in.run.pool.Used(); n != 0 {
		t.Errorf("%d bytes still reserved", n)
	}
}

// TestPoolReachesEveryWalk: a run's pool reaches the keyword walk and the
// secrets scan's own walk (secrets alone): each words the member's pool note.
func TestPoolReachesEveryWalk(t *testing.T) {
	zip := model.ToFile(testkit.WriteFile(t, filepath.Join(t.TempDir(), "a.zip"), testkit.Zip(t, testkit.Member{"m.txt", strings.Repeat("x", 1000)})), "", -1, "")
	for _, keywords := range []bool{true, false} {
		cfg := batchConfig(keywords, config.RuleSpec{Name: "one"})
		cfg.General.MaxMemory = 4000 // a 3000-byte pool beside the secrets spool; the member needs 4000
		r := runBatched(t, context.Background(), cfg, []model.File{zip}, 0, batchScanners(nil))
		got := fmt.Sprint(r.secrets, r.keywords)
		for _, scan := range map[bool][]string{true: {"content", "secrets"}, false: {"secrets"}}[keywords] {
			if want := "Skipped " + scan + " scan of archive member: it needs more memory than the memory pool allows (3000 bytes"; !strings.Contains(got, want) {
				t.Errorf("keywords %v: no %q in\n%s", keywords, want, got)
			}
		}
	}
}

// poolPackage is batchFiles plus PDFs at top level and in a zip: each needs
// over 30 MiB, so a 48 MiB pool makes workers wait.
func poolPackage(t *testing.T) []model.File {
	files, dir := batchFiles(t), t.TempDir()
	var members []testkit.Member
	for i := range 6 {
		members = append(members, testkit.Member{fmt.Sprintf("p%d.pdf", i), string(testkit.PDF(fmt.Sprintf("token SECRET %d", i)))})
		files = append(files, model.ToFile(testkit.WriteFile(t, filepath.Join(dir, fmt.Sprintf("top%d.pdf", i)), testkit.PDF("token here")), "", -1, ""))
	}
	return append(files, model.ToFile(testkit.WriteFile(t, filepath.Join(dir, "docs.zip"), testkit.Zip(t, members...)), "", -1, ""))
}

// TestPoolResultsDoNotDependOnCores: one package at maxMemory 64 MiB gives the
// same messages on 1 core and on 8, and the pool is empty at the end of
// either run.
func TestPoolResultsDoNotDependOnCores(t *testing.T) {
	files := poolPackage(t)
	cfg := batchConfig(true, config.RuleSpec{Name: "one"})
	cfg.General.MaxMemory = 64 << 20
	run := func(procs int) []string {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(procs))
		r := runBatched(t, context.Background(), cfg, files, 0, batchScanners(nil))
		if got, want := r.sess.pool.Capacity(), int64(48<<20); got != want {
			t.Fatalf("pool capacity %d, want %d (3/4 with a secrets rule)", got, want)
		}
		if n := r.sess.pool.Used(); n != 0 {
			t.Fatalf("%d cores: %d bytes still reserved at the end of the run", procs, n)
		}
		out := slices.Clone(r.secrets)
		for _, m := range r.keywords {
			out = append(out, renderSecret(m))
		}
		slices.Sort(out)
		return out
	}
	one, eight := run(1), run(8)
	if len(one) < 20 {
		t.Fatalf("the fixture must find something, got %q", one)
	}
	if !slices.Equal(one, eight) {
		t.Errorf("1 core and 8 cores differ:\n1: %q\n8: %q", one, eight)
	}
}

// TestPoolBoundsPeakHeap: 16 text members of 9 MiB in eight zips, then eight
// tar.gz, walked by eight workers at maxMemory 64 MiB, keep the heap (garbage
// included) under the limit plus 64 MiB; without the pool they pass it.
func TestPoolBoundsPeakHeap(t *testing.T) {
	if os.Getenv("PC_HEAVY_TESTS") != "1" {
		t.Skip("heavy (writes 2 x 144 MiB): set PC_HEAVY_TESTS=1")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(16)) // eight archive workers
	const maxMemory, files = 64 << 20, 16
	rules := []config.RuleSpec{benchKeywordSpec()}
	for _, name := range benchNameChecks {
		rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: false})
	}
	plan := compilePlan(t, config.Config{Rules: rules, General: &config.GeneralConfig{MaxUnpackedSize: 1 << 30, MaxFileSize: 1 << 30, MaxMemory: maxMemory}})
	for ext, write := range map[string]func(testing.TB, string, string, int, int) []model.File{".zip": writePeakZipOf, ".tar.gz": writePeakTarGzOf} {
		var archives []model.File
		for p := range 8 {
			archives = append(archives, write(t, t.TempDir(), fmt.Sprintf("logs%d%s", p, ext), 2*p, 2*p+2)...)
		}
		runtime.GC()
		sampler := startHeapSampler(time.Millisecond)
		res := Run(t.Context(), &model.Logger{}, plan, archives, nil, nil)
		heap, _ := sampler.stop()
		if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != files {
			t.Fatalf("%s: %d keyword findings, want %d", ext, got, files)
		}
		if heap > 2*maxMemory {
			t.Errorf("%s: peak heap %d MiB, want under %d MiB", ext, heap>>20, 2*maxMemory>>20)
		}
	}
}
