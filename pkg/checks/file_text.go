package checks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

// fileText is the text pc extracts from a top-level container file.
type fileText struct {
	units [][]byte // OOXML: one per block; PDF: one per page
}

// extractFileText returns the text of a top-level OOXML or PDF file and what
// its extraction could not read in full, each at the zero Level, SkipFile; the
// caller words them through acks.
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
func extractFileText(ctx context.Context, logger *model.Logger, file model.File, limits parsers.ArchiveLimits) (text fileText, skips []parsers.Skip, ok bool) {
	if kind := parsers.OOXMLKind(file.Name); kind != "" {
		if text, skips, ok := extractOOXML(logger, file, limits, kind); ok {
			return text, skips, true
		}
	}
	if strings.EqualFold(filepath.Ext(file.Name), ".pdf") {
		return extractPDF(ctx, logger, file, limits)
	}
	return fileText{}, nil, false
}

// extractsText reports whether extractFileText tries to extract a file of this
// name: an xlsx/docx or a pdf. A file so named that is no such container is
// then scanned where it is.
func extractsText(name string) bool {
	return parsers.OOXMLKind(name) != "" || strings.EqualFold(filepath.Ext(name), ".pdf")
}

// extractOOXML reads a top-level xlsx/docx. ok = false means the file did not
// open as a zip container at all.
func extractOOXML(logger *model.Logger, file model.File, limits parsers.ArchiveLimits, kind string) (fileText, []parsers.Skip, bool) {
	var content [][]byte
	var truncated, incomplete bool
	var err error
	if kind == "xlsx" {
		content, truncated, incomplete, err = parsers.ReadXLSXFile(file, limits)
	} else {
		content, truncated, incomplete, err = parsers.ReadDOCXFile(file, limits)
	}
	if errors.Is(err, parsers.ErrOOXMLNotZip) {
		return fileText{}, nil, false
	}

	if errors.Is(err, parsers.ErrOOXMLDeclaredSize) {
		return fileText{}, []parsers.Skip{{Kind: parsers.SkipOOXMLDeclared, Limit: limits.MaxMemberSize, Limit2: limits.MaxTotalMemory}}, true
	}
	if err != nil {
		logger.FileWarningOf(file, "Error reading %s file '%s': %v", kind, file.Path, err)
		if parsers.IsTransientReadError(err) {
			return fileText{}, []parsers.Skip{{Kind: parsers.SkipUnreadable, Transient: true}}, true
		}
		return fileText{}, []parsers.Skip{{Kind: parsers.SkipOOXMLUnparsable}}, true
	}
	var skips []parsers.Skip
	if incomplete {
		k := parsers.SkipWorkbookIncomplete
		if kind != "xlsx" {
			k = parsers.SkipDocumentIncomplete
		}
		skips = append(skips, parsers.Skip{Kind: k})
	}
	if truncated {
		// Partial content WAS scanned - walk-cap wording, not "Skipped".
		skips = append(skips, parsers.Skip{Kind: parsers.SkipTextTruncated, Limit: limits.MaxMemberSize})
	}
	return fileText{units: content}, skips, true
}

// pdfLimits packs the effective PDF extraction bounds: the new page knob,
// the shared per-member text cap, and the internal wall-time backstop.
func pdfLimits(limits parsers.ArchiveLimits) parsers.PDFLimits {
	return parsers.PDFLimits{
		MaxFileBytes: limits.MaxPDFFileSize,
		MaxPages:     limits.MaxPDFPages,
		MaxTextBytes: limits.MaxMemberSize,
		Timeout:      parsers.DefaultPDFTimeout,
	}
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

// extractPDF reads a top-level PDF. ok = false means the bytes carry no PDF
// magic (PDFium accepts "%PDF" at any offset up to 1024 - a prefix-only check
// would be a one-byte-prepend evasion vector). The magic is sniffed from the
// first 1028 bytes (1024 + the 4 magic bytes) BEFORE the whole-file read, so a
// large non-PDF named .pdf costs ~1 KiB of I/O here instead of a full read that
// gets discarded.
func extractPDF(ctx context.Context, logger *model.Logger, file model.File, al parsers.ArchiveLimits) (fileText, []parsers.Skip, bool) {
	limits := pdfLimits(al)
	// The one skip a PDF that is not read gets.
	skip := func(kind parsers.SkipKind, limit int64) []parsers.Skip {
		return []parsers.Skip{{Kind: kind, Limit: limit}}
	}
	readAck := func(err error) []parsers.Skip {
		logger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
		return []parsers.Skip{{Kind: parsers.SkipUnreadable, Transient: parsers.IsTransientReadError(err)}}
	}

	f, err := os.Open(file.Path)
	if err != nil {
		return fileText{}, readAck(err), true
	}
	defer f.Close()

	head := make([]byte, parsers.PDFMagicWindow)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fileText{}, readAck(err), true
	}
	head = head[:n]
	if !bytes.Contains(head, parsers.PDFMagic) {
		return fileText{}, nil, false
	}

	// The document is a PDF, so this file is ours to report on - but a scan
	// nobody is waiting for must not pay the whole-document read below.
	if ctx.Err() != nil {
		return fileText{}, nil, true
	}

	// Stat failure is fail-closed: without a size the oversize gate cannot
	// run, and an unbounded read is exactly what it exists to prevent.
	st, serr := f.Stat()
	if serr != nil {
		return fileText{}, readAck(serr), true
	}
	// Gate on size before reading the body at all: an over-limit PDF costs
	// one stat, not a full read.
	if st.Size() > limits.MaxFileBytes {
		return fileText{}, skip(parsers.SkipPDFTooLarge, limits.MaxFileBytes), true
	}
	// Exact-size buffer, filled in one read: bytes.Buffer.ReadFrom would
	// reallocate to 2x and memcpy the whole document (it always grows by
	// MinRead past the end).
	data := make([]byte, st.Size())
	copy(data, head)
	if int64(len(head)) < st.Size() {
		rest, err := io.ReadFull(f, data[len(head):])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fileText{}, readAck(err), true
		}
		data = data[:len(head)+rest] // file shrank between stat and read
	}

	pages, truncated, err := parsers.ReadPDF(ctx, logger, data, limits)

	switch {
	case errors.Is(err, parsers.ErrPDFTooLarge):
		return fileText{}, skip(parsers.SkipPDFTooLarge, limits.MaxFileBytes), true
	case errors.Is(err, parsers.ErrPDFTooManyPages):
		return fileText{}, skip(parsers.SkipPDFPages, int64(limits.MaxPages)), true
	case errors.Is(err, parsers.ErrPDFRuntime):
		logger.FileWarningOf(file, "PDF engine unavailable: %v", err)
		return fileText{}, []parsers.Skip{{Kind: parsers.SkipPDFEngine, Transient: true}}, true
	case errors.Is(err, parsers.ErrPDFTimeout):
		return fileText{}, skip(parsers.SkipPDFTimeout, 0), true
	case errors.Is(err, parsers.ErrPDFWorkerCrashed):
		return fileText{}, skip(parsers.SkipPDFCrashed, 0), true
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		// The scan was abandoned, not the document: no ack, because the
		// request it would appear in is already dead.
		return fileText{}, nil, true
	case err != nil:
		logger.FileWarningOf(file, "Error reading PDF '%s': %v", file.Path, err)
		return fileText{}, skip(parsers.SkipPDFUnparsable, 0), true
	}
	if totalTextLen(pages) == 0 {
		// Scanned/image-only PDF: the highest-risk shape (secrets live in
		// the image), so it must not read as "scanned and clean".
		return fileText{}, skip(parsers.SkipPDFNoText, 0), true
	}
	var skips []parsers.Skip
	if truncated {
		skips = []parsers.Skip{{Kind: parsers.SkipPDFTruncated, Limit: int64(limits.MaxPages), Limit2: limits.MaxTextBytes}}
	}
	return fileText{units: pages}, skips, true
}
