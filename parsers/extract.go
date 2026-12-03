package parsers

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers/office"
	"github.com/eawag-rdm/pc/parsers/pdf"
)

// ExtractText returns a top-level xlsx/docx/PDF's text, held in pool until the caller releases
// held, and CauseFile skips for what it missed; ok false: no such container, scan it as a file.
// OOXML sees ctx only while waiting on the pool; cancelled, ok comes without text or skips.
func ExtractText(ctx context.Context, logger *model.Logger, file model.File, limits config.Limits, pool *MemoryPool) (text [][]byte, held Reservation, skips []model.Cause, ok bool) {
	if kind := office.Kind(file.Name); kind != "" {
		if text, held, skips, ok := extractOOXMLFile(ctx, logger, file, kind, pool); ok {
			return text, held, skips, true
		}
	}
	if strings.EqualFold(filepath.Ext(file.Name), ".pdf") {
		return extractPDFFile(ctx, logger, file, limits, pool, nil)
	}
	return nil, Reservation{}, nil, false
}

// ExtractPDF is ExtractText for a top-level file found to be a PDF by its
// content: head is its first bytes, as sniffed. ok false: no PDF magic in head,
// or the PDF reader cannot parse it - a binary file then, as in an archive.
func ExtractPDF(ctx context.Context, logger *model.Logger, file model.File, limits config.Limits, pool *MemoryPool, head []byte) (text [][]byte, held Reservation, skips []model.Cause, ok bool) {
	if !pdf.HasMagic(head) {
		return nil, Reservation{}, nil, false
	}
	return extractPDFFile(ctx, logger, file, limits, pool, head)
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
// then scanned where it is; a PDF by content only is ExtractPDF's.
func ExtractsText(name string) bool {
	return office.Kind(name) != "" || strings.EqualFold(filepath.Ext(name), ".pdf")
}

// ooxmlLimits lets an xlsx/docx declare parts whose three copies (library,
// text, lowercase) fit in the pool beside the held bytes.
func ooxmlLimits(pool *MemoryPool, held int64) office.Limits {
	return office.Limits{MaxDeclared: (pool.Capacity() - held) / config.OOXMLCopies}
}

// ooxmlSkip is the skip an xlsx/docx read that failed with err gets, top-level
// file and archive member alike.
func ooxmlSkip(err error, pool *MemoryPool) model.Cause {
	switch {
	case errors.Is(err, office.ErrDeclaredSize):
		return model.Cause{Reason: model.ReasonPool, Limit: pool.Capacity()}
	case model.IsTransientRead(err):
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
func pdfSkip(err error, limits pdf.Limits) (s model.Cause, ok bool) {
	switch {
	case errors.Is(err, pdf.ErrTooManyPages):
		return model.Cause{Reason: model.ReasonPDFPages, Limit: int64(limits.MaxPages)}, true
	case errors.Is(err, pdf.ErrRuntime):
		return model.Cause{Reason: model.ReasonPDFEngine, Transient: true}, true
	case errors.Is(err, pdf.ErrTimeout):
		return model.Cause{Reason: model.ReasonPDFTimeout, Limit: int64(limits.Timeout / time.Second)}, true
	case errors.Is(err, pdf.ErrCrashed):
		return model.Cause{Reason: model.ReasonPDFCrashed}, true
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return model.Cause{}, false
	}
	return model.Cause{Reason: model.ReasonPDFUnparsable}, true
}

// pdfTextSkip is the skip a PDF that extracted without error gets: n is the
// length of its text, and ok is false when it read in full.
func pdfTextSkip(n int, cut pdf.Cut, limits pdf.Limits) (s model.Cause, ok bool) {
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
func extractOOXMLFile(ctx context.Context, logger *model.Logger, file model.File, kind string, pool *MemoryPool) (text [][]byte, held Reservation, skips []model.Cause, ok bool) {
	limits := ooxmlLimits(pool, 0)
	failed := func(err error) ([][]byte, Reservation, []model.Cause, bool) {
		s := ooxmlSkip(err, pool)
		if s.Reason != model.ReasonPool {
			logger.WarnFile(file, "Error reading %s file '%s': %v", kind, file.Path, err)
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
	zr, declared, err := office.Open(f, fi.Size(), kind, limits)
	if errors.Is(err, office.ErrNotZip) {
		return nil, Reservation{}, nil, false
	}
	if err != nil {
		return failed(err)
	}
	r, poolSkips, reserved := ReserveFile(ctx, pool, config.OOXMLCopies*declared)
	if !reserved {
		return nil, Reservation{}, poolSkips, true
	}
	defer holdWithText(&text, &held, r)
	limits.MaxText = declared
	content, truncated, incomplete, err := office.Read(zr, limits, kind)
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

// totalTextLen sums extracted page blocks (nil placeholders keep page
// numbering aligned, so len(pages) alone says nothing about content).
func totalTextLen(pages [][]byte) int {
	n := 0
	for _, p := range pages {
		n += len(p)
	}
	return n
}

// extractPDFFile reads a top-level PDF; head: its first bytes when found by content,
// nil to read them here. ok = false: no PDF magic (PDFium accepts "%PDF" up to offset
// 1024), or found by content and unparsable, a binary file as in an archive.
func extractPDFFile(ctx context.Context, logger *model.Logger, file model.File, al config.Limits, pool *MemoryPool, head []byte) (text [][]byte, held Reservation, skips []model.Cause, ok bool) {
	// The effective PDF extraction bounds: the page knob, the text cap per
	// page the pool reservation assumes, and the internal wall-time backstop.
	limits := pdf.Limits{
		MaxFileBytes: al.MaxPDFFileSize,
		MaxPages:     al.MaxPDFPages,
		MaxPageText:  config.PDFPageText,
		Timeout:      config.PDFTimeout,
	}
	readAck := func(err error) []model.Cause {
		logger.WarnFile(file, "Error reading file '%s': %v", file.Path, err)
		return []model.Cause{{Reason: model.ReasonUnreadable, Transient: model.IsTransientRead(err)}}
	}

	f, err := os.Open(file.Path)
	if err != nil {
		return nil, Reservation{}, readAck(err), true
	}
	defer f.Close()

	byContent := head != nil
	if !byContent {
		head = make([]byte, pdf.MagicWindow)
		n, err := io.ReadFull(f, head)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, Reservation{}, readAck(err), true
		}
		head = head[:n]
		if !pdf.HasMagic(head) {
			return nil, Reservation{}, nil, false
		}
	} else if _, err := f.Seek(int64(len(head)), io.SeekStart); err != nil {
		return nil, Reservation{}, readAck(err), true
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
	if st.Size() > config.PDFInputMax {
		return nil, Reservation{}, []model.Cause{{Reason: model.ReasonPDFInputMax, Limit: config.PDFInputMax}}, true
	}
	r, poolSkips, reserved := ReserveFile(ctx, pool, al.PDFNeed(st.Size()))
	if !reserved {
		return nil, Reservation{}, poolSkips, true
	}
	defer func() { holdWithText(&text, &held, r) }() // r as shrunk below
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

	pages, cut, err := pdf.Read(ctx, logger, data, limits)
	if err != nil {
		s, ok := pdfSkip(err, limits)
		if !ok {
			return nil, Reservation{}, nil, true
		}
		switch s.Reason {
		case model.ReasonPDFEngine:
			logger.WarnFile(file, "PDF engine unavailable: %v", err)
		case model.ReasonPDFUnparsable:
			if byContent {
				return nil, Reservation{}, nil, false
			}
			logger.WarnFile(file, "Error reading PDF '%s': %v", file.Path, err)
		}
		return nil, Reservation{}, []model.Cause{s}, true
	}
	textLen := totalTextLen(pages)
	// The bytes and the helper are done with: only the text's copies stay.
	r.shrink(config.PDFTextCopies * int64(textLen))
	if s, ok := pdfTextSkip(textLen, cut, limits); ok {
		if textLen == 0 {
			return nil, Reservation{}, []model.Cause{s}, true
		}
		return pages, Reservation{}, []model.Cause{s}, true
	}
	return pages, Reservation{}, nil, true
}
