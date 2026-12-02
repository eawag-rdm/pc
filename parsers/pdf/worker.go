package pdf

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/eawag-rdm/pc/config"
	pdfium "github.com/klippa-app/go-pdfium"
	"github.com/klippa-app/go-pdfium/requests"
	"github.com/klippa-app/go-pdfium/webassembly"
	"github.com/tetratelabs/wazero"
)

// pdfWorkerArg turns a pc binary into an extraction worker. An argv sentinel
// rather than a flag: it is how the pool starts its own processes, not CLI
// surface, and the underscores keep it clear of any real argument.
const pdfWorkerArg = "__pc-pdf-worker"

// pdfProtocolVersion is the wire contract between parent and worker. Bump it on
// any change to the job header, pdfResult or an error code's meaning.
const pdfProtocolVersion uint8 = 3

// pdfJobHeaderBytes is the fixed little-endian job header: data length, page
// ceiling, text cap per page, timeout - four int64s, then the document itself.
const pdfJobHeaderBytes = 32

// pdfWorkerSentinelInstalled records that this binary hands over to the worker
// loop before doing anything else, and pdfWorkerSelf that this process IS one.
var (
	pdfWorkerSentinelInstalled atomic.Bool
	pdfWorkerSelf              atomic.Bool
)

// pdfHello is the worker's first message: it has a runtime and can take jobs,
// or it has none and says why, and dies. Nothing is dispatched before it.
type pdfHello struct {
	ProtocolVersion uint8
	Err             string
	Note            string
}

type pdfJob struct {
	Data         []byte
	MaxPages     int
	MaxPageText  int64
	TimeoutNanos int64
}

// Cut names the pages cut at the text cap: the first, 1-based, and how many.
type Cut struct{ First, Pages int }

type pdfResult struct {
	Pages        [][]byte
	Cut          Cut
	ExtractNanos int64
	ErrCode      uint8
	Detail       string
}

// Wire codes for the outcome: an error value does not survive a gob round trip
// as itself, so every sentinel the worker can report gets a code and keeps its
// identity on the far side.
const (
	pdfErrNone uint8 = iota
	pdfErrTimeout
	pdfErrTooManyPages
	pdfErrRuntime
	pdfErrOther
)

// pdfErrFromWire rebuilds the error the caller sees: callers match sentinels
// with errors.Is and print the text, so both have to come back.
func pdfErrFromWire(code uint8, detail string) error {
	var sentinel error
	switch code {
	case pdfErrNone:
		return nil
	case pdfErrTimeout:
		sentinel = ErrTimeout
	case pdfErrTooManyPages:
		sentinel = ErrTooManyPages
	case pdfErrRuntime:
		sentinel = ErrRuntime
	default:
		if detail == "" {
			return errors.New("pdf worker reported an unspecified error")
		}
		return errors.New(detail)
	}
	if detail == "" {
		return sentinel
	}
	return fmt.Errorf("%w: %s", sentinel, detail)
}

// RunWorker hands this process over to the worker loop when it
// was started as one. Every pc main and every TestMain driving the checks must
// call it first: the PDF pool re-executes the running binary.
func RunWorker() {
	pdfWorkerSentinelInstalled.Store(true)
	if len(os.Args) > 1 && os.Args[1] == pdfWorkerArg {
		pdfWorkerSelf.Store(true)
		runPDFWorker()
		os.Exit(0)
	}
}

// runPDFWorker greets the parent, then answers framed extraction jobs on stdin
// with gob-encoded results on stdout until the parent closes the pipe.
func runPDFWorker() {
	// Results own fd 1 from here on: any stray write to os.Stdout - a logger, a
	// library banner - would corrupt the stream mid-message. Stderr is where
	// the parent collects worker chatter.
	results := os.Stdout
	os.Stdout = os.Stderr

	enc := gob.NewEncoder(results)
	pool, note, err := initPDFWorkerRuntime()
	if err != nil {
		_ = enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion, Err: err.Error()})
		return
	}
	if err := enc.Encode(&pdfHello{ProtocolVersion: pdfProtocolVersion, Note: note}); err != nil {
		return
	}

	in := bufio.NewReader(os.Stdin)
	var buf []byte
	for {
		job, err := readPDFJob(in, &buf)
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return // the parent closed the pipe or died: nothing left to answer
		case err != nil:
			// A stream this worker cannot make sense of - only a protocol fault
			// gets here.
			fmt.Fprintf(os.Stderr, "pdf worker: %v\n", err)
			os.Exit(2)
		}
		res := runPDFJob(pool, job)
		if err := enc.Encode(&res); err != nil {
			return
		}
	}
}

// readPDFJob reads one framed job into a buffer that outlives it: documents are
// read back to back, and the parent retires a worker whose document was big
// enough for the buffer to be worth freeing.
func readPDFJob(r io.Reader, buf *[]byte) (pdfJob, error) {
	var hdr [pdfJobHeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return pdfJob{}, err
	}
	dataLen := int64(binary.LittleEndian.Uint64(hdr[0:]))
	// A length outside the parent's own admission gate means the stream is not
	// what this worker thinks it is; answering would be worse than dying.
	if dataLen < 0 || dataLen > config.PDFInputMax {
		return pdfJob{}, fmt.Errorf("job declares %d bytes, past the %d-byte admission gate", dataLen, int64(config.PDFInputMax))
	}
	if int64(cap(*buf)) < dataLen {
		*buf = make([]byte, dataLen)
	}
	job := pdfJob{
		Data:         (*buf)[:dataLen],
		MaxPages:     int(binary.LittleEndian.Uint64(hdr[8:])),
		MaxPageText:  int64(binary.LittleEndian.Uint64(hdr[16:])),
		TimeoutNanos: int64(binary.LittleEndian.Uint64(hdr[24:])),
	}
	if _, err := io.ReadFull(r, job.Data); err != nil {
		return pdfJob{}, err
	}
	return job, nil
}

// wasmPage is the size of one wasm memory page (bytes).
const wasmPage = 64 << 10

// initPDFWorkerRuntime builds the worker's one wasm instance. CloseOnContextDone
// is off (checkpoints cost ~2.3x; the parent's SIGKILL interrupts); ReuseWorkers
// is on (pdfium's ~18 MB is zeroed once per process).
func initPDFWorkerRuntime() (pdfium.Pool, string, error) {
	runtimeConfig := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(config.PDFWasmMemory / wasmPage)
	var note string
	cache, err := pdfCompilationCache()
	if err != nil {
		// Not fatal, but not free either: every worker then recompiles the
		// module, and the parent is the only place that can say so.
		note = fmt.Sprintf("compilation cache unavailable: %v; compiling in memory", err)
	} else {
		runtimeConfig = runtimeConfig.WithCompilationCache(cache)
	}
	pool, err := webassembly.Init(webassembly.Config{
		RuntimeConfig: runtimeConfig,
		// One instance, pre-created at init so the first job does not pay for
		// it, and never destroyed: this process handles one job at a time.
		MinIdle:      1,
		MaxIdle:      1,
		MaxTotal:     1,
		ReuseWorkers: true,
		// Empty FSConfig: the library default would mount the HOST ROOT into
		// the sandbox. Input is bytes-only; no filesystem.
		FSConfig: wazero.NewFSConfig(),
		// pdfium chatter must never reach the result pipe.
		Stdout: io.Discard,
		Stderr: io.Discard,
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

// runPDFJob answers one job. The instance is borrowed per job and handed back
// (ReuseWorkers keeps it alive), which is also what closes whatever pdfium
// still holds from the document just read.
func runPDFJob(pool pdfium.Pool, job pdfJob) pdfResult {
	start := time.Now()
	// The pool holds exactly one instance for this process alone, so there is
	// nothing to queue behind and no wait to bound.
	instance, err := pool.GetInstanceWithContext(context.Background())
	if err != nil {
		return pdfResult{ExtractNanos: int64(time.Since(start)), ErrCode: pdfErrRuntime, Detail: err.Error()}
	}
	defer instance.Close()

	pages, cut, code, detail := extractPDF(instance, job, start.Add(time.Duration(job.TimeoutNanos)))
	return pdfResult{
		Pages:        pages,
		Cut:          cut,
		ExtractNanos: int64(time.Since(start)),
		ErrCode:      code,
		Detail:       detail,
	}
}

// extractPDF is the extraction itself: the page-count gate, the page loop and
// the text cap per page, on one pdfium instance.
func extractPDF(instance pdfium.Pdfium, job pdfJob, deadline time.Time) (pages [][]byte, cut Cut, code uint8, detail string) {
	expired := func() bool { return !time.Now().Before(deadline) }
	if expired() {
		return nil, Cut{}, pdfErrTimeout, ""
	}

	docRes, err := instance.OpenDocument(&requests.OpenDocument{File: &job.Data})
	if err != nil {
		if expired() {
			return nil, Cut{}, pdfErrTimeout, ""
		}
		return nil, Cut{}, pdfErrOther, err.Error()
	}
	defer func() {
		_, _ = instance.FPDF_CloseDocument(&requests.FPDF_CloseDocument{Document: docRes.Document})
	}()

	countRes, err := instance.FPDF_GetPageCount(&requests.FPDF_GetPageCount{Document: docRes.Document})
	if err != nil {
		if expired() {
			return nil, Cut{}, pdfErrTimeout, ""
		}
		return nil, Cut{}, pdfErrOther, err.Error()
	}
	// All-or-nothing: reject before loading a single page. The count is ~1% of
	// an extraction, so a long document is cheap to turn away, and the caller
	// never has to reason about a partially-scanned report.
	if countRes.PageCount > job.MaxPages {
		return nil, Cut{}, pdfErrTooManyPages, fmt.Sprintf("%d pages", countRes.PageCount)
	}

	pages = make([][]byte, 0, countRes.PageCount)
	for i := 0; i < countRes.PageCount; i++ {
		if expired() {
			return nil, Cut{}, pdfErrTimeout, ""
		}
		tp, err := instance.FPDFText_LoadPage(&requests.FPDFText_LoadPage{
			Page: requests.Page{ByIndex: &requests.PageByIndex{Document: docRes.Document, Index: i}},
		})
		if err != nil {
			if expired() {
				return nil, Cut{}, pdfErrTimeout, ""
			}
			// Unreadable page: scan the rest, but keep its placeholder so
			// later pages keep their index.
			pages = append(pages, nil)
			continue
		}

		// Raw single-call extraction: the convenience GetPageText crosses the
		// wasm boundary once PER CHARACTER.
		var pageText string
		capped := false
		if cc, err := instance.FPDFText_CountChars(&requests.FPDFText_CountChars{TextPage: tp.TextPage}); err == nil && cc.Count > 0 {
			n := cc.Count
			if int64(n) > job.MaxPageText {
				n = int(job.MaxPageText)
				capped = true
			}
			if res, err := instance.FPDFText_GetText(&requests.FPDFText_GetText{TextPage: tp.TextPage, StartIndex: 0, Count: n}); err == nil {
				pageText = res.Text
			}
		}
		_, _ = instance.FPDFText_ClosePage(&requests.FPDFText_ClosePage{TextPage: tp.TextPage})

		if pageText == "" {
			// Keep page indexes aligned with the document even when a page
			// carries no text.
			pages = append(pages, nil)
			continue
		}
		b := []byte(pageText)
		if int64(len(b)) > job.MaxPageText {
			b = b[:job.MaxPageText]
			capped = true
		}
		pages = append(pages, b)
		if capped {
			if cut.Pages == 0 {
				cut.First = i + 1
			}
			cut.Pages++
		}
	}

	return pages, cut, pdfErrNone, ""
}
