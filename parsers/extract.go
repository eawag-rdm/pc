package parsers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// ExtractText returns the text of a top-level OOXML or PDF file - OOXML: one
// unit per block; PDF: one per page - and what its extraction could not read
// in full, each at the zero Level, SkipFile; the caller words them.
// ok == false: not a container pc extracts (an .xlsx/.docx that is not a zip,
// a .pdf without PDF magic, any other name): the caller treats it as an
// ordinary file. What it cannot read it also reports to logger.
//
// Only the PDF path observes ctx: once the file is known to be a PDF, a
// cancelled ctx yields ok with neither text nor skips - the request they would
// appear in is already dead. OOXML extraction does not take ctx.
//
// Known OOXML containers route by the name's extension, before any text sniff:
// deterministic, and a container that happens to pass the printable heuristic
// is never raw-scanned. A text file misnamed .xlsx is not a zip, so it falls
// through to the caller's ordinary flow.
func ExtractText(ctx context.Context, logger *model.Logger, file model.File, limits config.Limits) (text [][]byte, skips []Skip, ok bool) {
	if kind := ooxmlKind(file.Name); kind != "" {
		ol := ooxmlLimits{MaxPartBytes: limits.MaxArchiveFileSize, MaxTotalBytes: limits.MaxTotalArchiveMemory}
		if text, skips, ok := extractOOXMLFile(logger, file, ol, kind); ok {
			return text, skips, true
		}
	}
	if strings.EqualFold(filepath.Ext(file.Name), ".pdf") {
		return extractPDFFile(ctx, logger, file, limits)
	}
	return nil, nil, false
}

// ExtractsText reports whether ExtractText tries to extract a file of this
// name: an xlsx/docx or a pdf. A file so named that is no such container is
// then scanned where it is.
func ExtractsText(name string) bool {
	return ooxmlKind(name) != "" || strings.EqualFold(filepath.Ext(name), ".pdf")
}

// ooxmlSkip is the skip an xlsx/docx read that failed with err gets, top-level
// file and archive member alike. Every kind but SkipOOXMLDeclared is a failure
// the caller also reports as a diagnostic. A member is read from memory, so it
// never fails transiently.
func ooxmlSkip(err error, limits ooxmlLimits) Skip {
	switch {
	case errors.Is(err, errOOXMLDeclaredSize):
		return Skip{Kind: SkipOOXMLDeclared, Limit: limits.MaxPartBytes, Limit2: limits.MaxTotalBytes}
	case IsTransientReadError(err):
		return Skip{Kind: SkipUnreadable, Transient: true}
	}
	return Skip{Kind: SkipOOXMLUnparsable}
}

// incompleteSkip is the kind of an xlsx/docx container that read only in part.
func incompleteSkip(kind string) SkipKind {
	if kind == "xlsx" {
		return SkipWorkbookIncomplete
	}
	return SkipDocumentIncomplete
}

// pdfSkip is the skip a PDF extraction that failed with err gets, top-level
// file and archive member alike. ok is false for a cancelled scan: the scan
// was abandoned, not the document, and the request an ack would appear in is
// already dead.
func pdfSkip(err error, limits pdfLimits) (s Skip, ok bool) {
	switch {
	case errors.Is(err, errPDFTooLarge):
		return Skip{Kind: SkipPDFTooLarge, Limit: limits.MaxFileBytes}, true
	case errors.Is(err, errPDFTooManyPages):
		return Skip{Kind: SkipPDFPages, Limit: int64(limits.MaxPages)}, true
	case errors.Is(err, errPDFRuntime):
		return Skip{Kind: SkipPDFEngine, Transient: true}, true
	case errors.Is(err, errPDFTimeout):
		return Skip{Kind: SkipPDFTimeout}, true
	case errors.Is(err, errPDFWorkerCrashed):
		return Skip{Kind: SkipPDFCrashed}, true
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return Skip{}, false
	}
	return Skip{Kind: SkipPDFUnparsable}, true
}

// pdfTextSkip is the skip a PDF that extracted without error gets: n is the
// length of its text, and ok is false when it read in full.
func pdfTextSkip(n int, truncated bool, limits pdfLimits) (s Skip, ok bool) {
	switch {
	case n == 0:
		// Scanned/image-only PDF: the highest-risk shape (secrets live in
		// the image), so it must not read as "scanned and clean".
		return Skip{Kind: SkipPDFNoText}, true
	case truncated:
		return Skip{Kind: SkipPDFTruncated, Limit: int64(limits.MaxPages), Limit2: limits.MaxTextBytes}, true
	}
	return Skip{}, false
}

// extractOOXMLFile reads a top-level xlsx/docx. ok = false means the file did
// not open as a zip container at all.
func extractOOXMLFile(logger *model.Logger, file model.File, limits ooxmlLimits, kind string) ([][]byte, []Skip, bool) {
	var content [][]byte
	var truncated, incomplete bool
	var err error
	if kind == "xlsx" {
		content, truncated, incomplete, err = readXLSXFile(file, limits)
	} else {
		content, truncated, incomplete, err = readDOCXFile(file, limits)
	}
	if errors.Is(err, errOOXMLNotZip) {
		return nil, nil, false
	}
	if err != nil {
		s := ooxmlSkip(err, limits)
		if s.Kind != SkipOOXMLDeclared {
			logger.FileWarningOf(file, "Error reading %s file '%s': %v", kind, file.Path, err)
		}
		return nil, []Skip{s}, true
	}
	var skips []Skip
	if incomplete {
		skips = append(skips, Skip{Kind: incompleteSkip(kind)})
	}
	if truncated {
		// Partial content WAS scanned - walk-cap wording, not "Skipped".
		skips = append(skips, Skip{Kind: SkipTextTruncated, Limit: limits.MaxPartBytes})
	}
	return content, skips, true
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

// extractPDFFile reads a top-level PDF. ok = false means the bytes carry no
// PDF magic (PDFium accepts "%PDF" at any offset up to 1024 - a prefix-only
// check would be a one-byte-prepend evasion vector). The magic is sniffed from
// the first 1028 bytes (1024 + the 4 magic bytes) BEFORE the whole-file read,
// so a large non-PDF named .pdf costs ~1 KiB of I/O here instead of a full
// read that gets discarded.
func extractPDFFile(ctx context.Context, logger *model.Logger, file model.File, al config.Limits) ([][]byte, []Skip, bool) {
	// The effective PDF extraction bounds: the page knob, the shared
	// per-member text cap, and the internal wall-time backstop.
	limits := pdfLimits{
		MaxFileBytes: al.MaxPDFFileSize,
		MaxPages:     al.MaxPDFPages,
		MaxTextBytes: al.MaxArchiveFileSize,
		Timeout:      defaultPDFTimeout,
	}
	readAck := func(err error) []Skip {
		logger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
		return []Skip{{Kind: SkipUnreadable, Transient: IsTransientReadError(err)}}
	}

	f, err := os.Open(file.Path)
	if err != nil {
		return nil, readAck(err), true
	}
	defer f.Close()

	head := make([]byte, pdfMagicWindow)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, readAck(err), true
	}
	head = head[:n]
	if !bytes.Contains(head, pdfMagic) {
		return nil, nil, false
	}

	// The document is a PDF, so this file is ours to report on - but a scan
	// nobody is waiting for must not pay the whole-document read below.
	if ctx.Err() != nil {
		return nil, nil, true
	}

	// Stat failure is fail-closed: without a size the oversize gate cannot
	// run, and an unbounded read is exactly what it exists to prevent.
	st, serr := f.Stat()
	if serr != nil {
		return nil, readAck(serr), true
	}
	// Gate on size before reading the body at all: an over-limit PDF costs
	// one stat, not a full read.
	if st.Size() > limits.MaxFileBytes {
		return nil, []Skip{{Kind: SkipPDFTooLarge, Limit: limits.MaxFileBytes}}, true
	}
	// Exact-size buffer, filled in one read: bytes.Buffer.ReadFrom would
	// reallocate to 2x and memcpy the whole document (it always grows by
	// MinRead past the end).
	data := make([]byte, st.Size())
	copy(data, head)
	if int64(len(head)) < st.Size() {
		rest, err := io.ReadFull(f, data[len(head):])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, readAck(err), true
		}
		data = data[:len(head)+rest] // file shrank between stat and read
	}

	pages, truncated, err := readPDF(ctx, logger, data, limits)
	if err != nil {
		s, ok := pdfSkip(err, limits)
		if !ok {
			return nil, nil, true
		}
		switch s.Kind {
		case SkipPDFEngine:
			logger.FileWarningOf(file, "PDF engine unavailable: %v", err)
		case SkipPDFUnparsable:
			logger.FileWarningOf(file, "Error reading PDF '%s': %v", file.Path, err)
		}
		return nil, []Skip{s}, true
	}
	textLen := totalTextLen(pages)
	if s, ok := pdfTextSkip(textLen, truncated, limits); ok {
		if textLen == 0 {
			return nil, []Skip{s}, true
		}
		return pages, []Skip{s}, true
	}
	return pages, nil, true
}
