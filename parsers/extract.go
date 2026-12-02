package parsers

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// ExtractText returns a top-level xlsx/docx/PDF's text, held in pool until the caller releases
// held, and CauseFile skips for what it missed; ok false: no such container, scan it as a file.
// OOXML sees ctx only while waiting on the pool; cancelled, ok comes without text or skips.
func ExtractText(ctx context.Context, logger *model.Logger, file model.File, limits config.Limits, pool *MemoryPool) (text [][]byte, held Reservation, skips []model.Cause, ok bool) {
	if kind := ooxmlKind(file.Name); kind != "" {
		// Library, text and its lowercase copy each take up to the declared size.
		ol := ooxmlLimits{MaxDeclared: limits.ContainerBudget() / 3}
		if text, held, skips, ok := extractOOXMLFile(ctx, logger, file, ol, kind, pool); ok {
			return text, held, skips, true
		}
	}
	if strings.EqualFold(filepath.Ext(file.Name), ".pdf") {
		return extractPDFFile(ctx, logger, file, limits, pool)
	}
	return nil, Reservation{}, nil, false
}

// ReserveFile reserves n bytes of pool for one read. ok false: do not read;
// skips holds the ReasonPool note, or nothing when ctx was cancelled.
func ReserveFile(ctx context.Context, pool *MemoryPool, n int64) (held Reservation, skips []model.Cause, ok bool) {
	held, err := pool.Reserve(ctx, n)
	if errors.Is(err, errExceedsPool) {
		return held, []model.Cause{{Reason: model.ReasonPool, Limit: pool.Capacity()}}, false
	}
	return held, nil, err == nil
}

// ExtractsText reports whether ExtractText tries to extract a file of this
// name: an xlsx/docx or a pdf. A file so named that is no such container is
// then scanned where it is.
func ExtractsText(name string) bool {
	return ooxmlKind(name) != "" || strings.EqualFold(filepath.Ext(name), ".pdf")
}

// ooxmlSkip is the skip an xlsx/docx read that failed with err gets, top-level
// file and archive member alike.
func ooxmlSkip(err error, limits ooxmlLimits) model.Cause {
	switch {
	case errors.Is(err, errOOXMLDeclaredSize):
		return model.Cause{Reason: model.ReasonOOXMLDeclared, Limit: limits.MaxDeclared}
	case IsTransientReadError(err):
		return model.Cause{Reason: model.ReasonUnreadable, Transient: true}
	}
	return model.Cause{Reason: model.ReasonOOXMLUnparsable}
}

// incompleteSkip is the kind of an xlsx/docx container that read only in part.
func incompleteSkip(kind string) model.Reason {
	if kind == "xlsx" {
		return model.ReasonWorkbookIncomplete
	}
	return model.ReasonDocumentIncomplete
}

// pdfSkip is the skip a PDF extraction that failed with err gets, top-level
// file and archive member alike. ok is false for a cancelled scan.
func pdfSkip(err error, limits pdfLimits) (s model.Cause, ok bool) {
	switch {
	case errors.Is(err, errPDFTooLarge):
		return model.Cause{Reason: model.ReasonPDFTooLarge, Limit: limits.MaxFileBytes}, true
	case errors.Is(err, errPDFTooManyPages):
		return model.Cause{Reason: model.ReasonPDFPages, Limit: int64(limits.MaxPages)}, true
	case errors.Is(err, errPDFRuntime):
		return model.Cause{Reason: model.ReasonPDFEngine, Transient: true}, true
	case errors.Is(err, errPDFTimeout):
		return model.Cause{Reason: model.ReasonPDFTimeout, Limit: int64(limits.Timeout / time.Second)}, true
	case errors.Is(err, errPDFWorkerCrashed):
		return model.Cause{Reason: model.ReasonPDFCrashed}, true
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return model.Cause{}, false
	}
	return model.Cause{Reason: model.ReasonPDFUnparsable}, true
}

// pdfTextSkip is the skip a PDF that extracted without error gets: n is the
// length of its text, and ok is false when it read in full.
func pdfTextSkip(n int, cut pdfCut, limits pdfLimits) (s model.Cause, ok bool) {
	switch {
	case n == 0:
		// Scanned/image-only PDF: the highest-risk shape (secrets live in
		// the image), so it must not read as "scanned and clean".
		return model.Cause{Reason: model.ReasonPDFNoText}, true
	case cut.Pages == 1:
		return model.Cause{Reason: model.ReasonPDFTruncated, Limit: limits.MaxPageText, Page: cut.First}, true
	case cut.Pages > 1:
		return model.Cause{Reason: model.ReasonPDFPagesTruncated, Limit: limits.MaxPageText, Page: cut.First, More: cut.Pages - 1}, true
	}
	return model.Cause{}, false
}

// extractOOXMLFile reads a top-level xlsx/docx; ok = false: not a zip at all.
// Once the index is read it reserves 3x the declared size of the parts it reads.
func extractOOXMLFile(ctx context.Context, logger *model.Logger, file model.File, limits ooxmlLimits, kind string, pool *MemoryPool) (text [][]byte, held Reservation, skips []model.Cause, ok bool) {
	failed := func(err error) ([][]byte, Reservation, []model.Cause, bool) {
		s := ooxmlSkip(err, limits)
		if s.Reason != model.ReasonOOXMLDeclared {
			logger.FileWarningOf(file, "Error reading %s file '%s': %v", kind, file.Path, err)
		}
		return nil, Reservation{}, []model.Cause{s}, true
	}
	f, err := os.Open(file.Path)
	if err != nil {
		return failed(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return failed(err)
	}
	zr, declared, err := ooxmlZipReader(f, fi.Size(), kind, limits)
	if errors.Is(err, errOOXMLNotZip) {
		return nil, Reservation{}, nil, false
	}
	if err != nil {
		return failed(err)
	}
	r, poolSkips, reserved := ReserveFile(ctx, pool, 3*declared)
	if !reserved {
		return nil, Reservation{}, poolSkips, true
	}
	defer holdWithText(&text, &held, r)
	limits.MaxText = declared
	content, truncated, incomplete, err := readOOXMLZip(zr, limits, kind)
	if err != nil {
		return failed(err)
	}
	if incomplete {
		skips = append(skips, model.Cause{Reason: incompleteSkip(kind)})
	}
	if truncated {
		// Partial content WAS scanned - walk-cap wording, not "Skipped".
		skips = append(skips, model.Cause{Reason: model.ReasonTextTruncated, Limit: limits.MaxText})
	}
	return content, Reservation{}, skips, true
}

// holdWithText hands r to the caller in held when text goes out with it;
// otherwise (a failure, a panic, no text) r goes back to the pool.
func holdWithText(text *[][]byte, held *Reservation, r Reservation) {
	if len(*text) == 0 {
		r.Release()
		return
	}
	*held = r
}

// readOOXMLZip reads an opened xlsx or docx container.
func readOOXMLZip(zr *zip.Reader, limits ooxmlLimits, kind string) ([][]byte, bool, bool, error) {
	if kind == "xlsx" {
		return readXLSXZip(zr, limits)
	}
	return readDOCXZip(zr, limits)
}

// totalTextLen sums extracted page blocks (nil placeholders keep page
// numbering aligned, so len(pages) alone says nothing about content).
func totalTextLen(pages [][]byte) int {
	n := 0
	for _, p := range pages {
		n += len(p)
	}
	return n
}

// extractPDFFile reads a top-level PDF. ok = false means the bytes carry no PDF
// magic (PDFium accepts "%PDF" at any offset up to 1024 - a prefix-only check
// would be a one-byte-prepend evasion vector).
func extractPDFFile(ctx context.Context, logger *model.Logger, file model.File, al config.Limits, pool *MemoryPool) (text [][]byte, held Reservation, skips []model.Cause, ok bool) {
	// The effective PDF extraction bounds: the page knob, the text cap per
	// page the pool reservation assumes, and the internal wall-time backstop.
	limits := pdfLimits{
		MaxFileBytes: al.MaxPDFFileSize,
		MaxPages:     al.MaxPDFPages,
		MaxPageText:  config.PDFPageText,
		Timeout:      defaultPDFTimeout,
	}
	readAck := func(err error) []model.Cause {
		logger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
		return []model.Cause{{Reason: model.ReasonUnreadable, Transient: IsTransientReadError(err)}}
	}

	f, err := os.Open(file.Path)
	if err != nil {
		return nil, Reservation{}, readAck(err), true
	}
	defer f.Close()

	head := make([]byte, pdfMagicWindow)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, Reservation{}, readAck(err), true
	}
	head = head[:n]
	if !bytes.Contains(head, pdfMagic) {
		return nil, Reservation{}, nil, false
	}

	// The document is a PDF, so this file is ours to report on - but a scan
	// nobody is waiting for must not pay the whole-document read below.
	if ctx.Err() != nil {
		return nil, Reservation{}, nil, true
	}

	// Stat failure is fail-closed: without a size the oversize gate cannot
	// run, and an unbounded read is exactly what it exists to prevent.
	st, serr := f.Stat()
	if serr != nil {
		return nil, Reservation{}, readAck(serr), true
	}
	// Gate on size before reading the body at all: an over-limit PDF costs
	// one stat, not a full read.
	if st.Size() > limits.MaxFileBytes {
		return nil, Reservation{}, []model.Cause{{Reason: model.ReasonPDFTooLarge, Limit: limits.MaxFileBytes}}, true
	}
	r, poolSkips, reserved := ReserveFile(ctx, pool, al.PDFNeed(st.Size()))
	if !reserved {
		return nil, Reservation{}, poolSkips, true
	}
	defer holdWithText(&text, &held, r)
	// Exact-size buffer, filled in one read: bytes.Buffer.ReadFrom would
	// reallocate to 2x and memcpy the whole document (it always grows by
	// MinRead past the end).
	data := make([]byte, st.Size())
	copy(data, head)
	if int64(len(head)) < st.Size() {
		rest, err := io.ReadFull(f, data[len(head):])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, Reservation{}, readAck(err), true
		}
		data = data[:len(head)+rest] // file shrank between stat and read
	}

	pages, cut, err := readPDF(ctx, logger, data, limits)
	if err != nil {
		s, ok := pdfSkip(err, limits)
		if !ok {
			return nil, Reservation{}, nil, true
		}
		switch s.Reason {
		case model.ReasonPDFEngine:
			logger.FileWarningOf(file, "PDF engine unavailable: %v", err)
		case model.ReasonPDFUnparsable:
			logger.FileWarningOf(file, "Error reading PDF '%s': %v", file.Path, err)
		}
		return nil, Reservation{}, []model.Cause{s}, true
	}
	textLen := totalTextLen(pages)
	if s, ok := pdfTextSkip(textLen, cut, limits); ok {
		if textLen == 0 {
			return nil, Reservation{}, []model.Cause{s}, true
		}
		return pages, Reservation{}, []model.Cause{s}, true
	}
	return pages, Reservation{}, nil, true
}

// IsTransientReadError reports whether a failed read of a file may succeed on a
// retry: an *fs.PathError in the chain, as os.Open, os.Stat, os.ReadFile,
// File.Read and File.ReadAt return.
func IsTransientReadError(err error) bool {
	var pe *fs.PathError
	if !errors.As(err, &pe) {
		return false
	}
	return !errors.Is(err, syscall.EISDIR) &&
		!errors.Is(err, syscall.ENOTDIR) &&
		!errors.Is(err, syscall.ENAMETOOLONG) &&
		!errors.Is(err, syscall.ELOOP)
}
