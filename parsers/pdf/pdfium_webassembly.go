//go:build !pdfium_native

package pdf

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/eawag-rdm/pc/config"
	pdfium "github.com/klippa-app/go-pdfium"
	"github.com/klippa-app/go-pdfium/webassembly"
	"github.com/tetratelabs/wazero"
)

// wasmPage is the size of one wasm memory page (bytes).
const wasmPage = 64 << 10

// initPDFWorkerRuntime builds the worker's one wasm instance: CloseOnContextDone stays off
// (checkpoints cost ~2.3x), ReuseWorkers is on (pdfium's ~18 MB is zeroed once per process).
func initPDFWorkerRuntime() (pdfium.Pool, string, error) {
	runtimeConfig := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(config.PDFWasmMemory / wasmPage)
	var note string
	cache, err := pdfCompilationCache()
	if err != nil {
		note = fmt.Sprintf("compilation cache unavailable: %v; compiling in memory", err)
	} else {
		runtimeConfig = runtimeConfig.WithCompilationCache(cache)
	}
	pool, err := webassembly.Init(webassembly.Config{
		RuntimeConfig: runtimeConfig,
		MinIdle:       1,
		MaxIdle:       1,
		MaxTotal:      1,
		ReuseWorkers:  true,
		// Empty FSConfig: the library default would mount the HOST ROOT into the sandbox.
		FSConfig: wazero.NewFSConfig(),
		Stdout:   io.Discard,
		Stderr:   io.Discard,
	})
	return pool, note, err
}

// pdfCompilationCache is the disk-backed wazero cache: without it every worker
// process recompiles the module (~2.4 s); with it, startup is <100 ms. wazero
// namespaces the directory by its own version and CPU features.
func pdfCompilationCache() (wazero.CompilationCache, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	root := filepath.Join(dir, "pc", "wazero")
	sweepStaleCacheTemps(root)
	cache, err := wazero.NewCompilationCacheWithDir(root)
	if err != nil {
		return nil, err
	}
	return cache, nil
}

// sweepStaleCacheTemps removes cache entries left half-written. wazero writes
// each compiled module to a temp file and renames it into place, so a worker
// SIGKILLed mid-compile strands one, and nothing else ever cleans them up.
func sweepStaleCacheTemps(root string) {
	versions, err := os.ReadDir(root)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-config.CacheTempAge)
	for _, version := range versions {
		if !version.IsDir() {
			continue
		}
		dir := filepath.Join(root, version.Name())
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tmp") {
				continue
			}
			info, err := entry.Info()
			if err != nil || info.ModTime().After(cutoff) {
				continue
			}
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}
