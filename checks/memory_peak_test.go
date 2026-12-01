package checks

import (
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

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
	plan := compilePlan(t, config.Config{Rules: rules, General: &config.GeneralConfig{MaxUnpackedSize: 1 << 30, MaxContentScanFileSize: 1 << 30, MaxMemory: maxMemory}})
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
