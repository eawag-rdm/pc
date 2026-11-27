package checks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// fileText is the text pc extracts from a top-level container file.
type fileText struct {
	units [][]byte // OOXML: one per block; PDF: one per page
	paged bool     // units are PDF pages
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
func extractFileText(ctx context.Context, logger *output.Logger, file structs.File, limits readers.ArchiveLimits) (text fileText, skips []readers.Skip, ok bool) {
	if kind := readers.OOXMLKind(file.Name); kind != "" {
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
	return readers.OOXMLKind(name) != "" || strings.EqualFold(filepath.Ext(name), ".pdf")
}

// extractOOXML reads a top-level xlsx/docx. ok = false means the file did not
// open as a zip container at all.
func extractOOXML(logger *output.Logger, file structs.File, limits readers.ArchiveLimits, kind string) (fileText, []readers.Skip, bool) {
	var content [][]byte
	var truncated, incomplete bool
	var err error
	if kind == "xlsx" {
		content, truncated, incomplete, err = readers.ReadXLSXFile(file, limits)
	} else {
		content, truncated, incomplete, err = readers.ReadDOCXFile(file, limits)
	}
	if errors.Is(err, readers.ErrOOXMLNotZip) {
		return fileText{}, nil, false
	}

	if errors.Is(err, readers.ErrOOXMLDeclaredSize) {
		return fileText{}, []readers.Skip{{Kind: readers.SkipOOXMLDeclared, Limit: limits.MaxMemberSize, Limit2: limits.MaxTotalMemory}}, true
	}
	if err != nil {
		logger.FileWarningOf(file, "Error reading %s file '%s': %v", kind, file.Path, err)
		if readers.IsTransientReadError(err) {
			return fileText{}, []readers.Skip{{Kind: readers.SkipUnreadable, Transient: true}}, true
		}
		return fileText{}, []readers.Skip{{Kind: readers.SkipOOXMLUnparsable}}, true
	}
	var skips []readers.Skip
	if incomplete {
		k := readers.SkipWorkbookIncomplete
		if kind != "xlsx" {
			k = readers.SkipDocumentIncomplete
		}
		skips = append(skips, readers.Skip{Kind: k})
	}
	if truncated {
		// Partial content WAS scanned - walk-cap wording, not "Skipped".
		skips = append(skips, readers.Skip{Kind: readers.SkipTextTruncated, Limit: limits.MaxMemberSize})
	}
	return fileText{units: content}, skips, true
}

// pdfLimits packs the effective PDF extraction bounds: the new page knob,
// the shared per-member text cap, and the internal wall-time backstop.
func pdfLimits(limits readers.ArchiveLimits) readers.PDFLimits {
	return readers.PDFLimits{
		MaxFileBytes: limits.MaxPDFFileSize,
		MaxPages:     limits.MaxPDFPages,
		MaxTextBytes: limits.MaxMemberSize,
		Timeout:      readers.DefaultPDFTimeout,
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
func extractPDF(ctx context.Context, logger *output.Logger, file structs.File, al readers.ArchiveLimits) (fileText, []readers.Skip, bool) {
	limits := pdfLimits(al)
	// The one skip a PDF that is not read gets.
	skip := func(kind readers.SkipKind, limit int64) []readers.Skip {
		return []readers.Skip{{Kind: kind, Limit: limit}}
	}
	readAck := func(err error) []readers.Skip {
		logger.FileWarningOf(file, "Error reading file '%s': %v", file.Path, err)
		return []readers.Skip{{Kind: readers.SkipUnreadable, Transient: readers.IsTransientReadError(err)}}
	}

	f, err := os.Open(file.Path)
	if err != nil {
		return fileText{}, readAck(err), true
	}
	defer f.Close()

	head := make([]byte, readers.PDFMagicWindow)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fileText{}, readAck(err), true
	}
	head = head[:n]
	if !bytes.Contains(head, readers.PDFMagic) {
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
		return fileText{}, skip(readers.SkipPDFTooLarge, limits.MaxFileBytes), true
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

	pages, truncated, err := readers.ReadPDF(ctx, logger, data, limits)

	switch {
	case errors.Is(err, readers.ErrPDFTooLarge):
		return fileText{}, skip(readers.SkipPDFTooLarge, limits.MaxFileBytes), true
	case errors.Is(err, readers.ErrPDFTooManyPages):
		return fileText{}, skip(readers.SkipPDFPages, int64(limits.MaxPages)), true
	case errors.Is(err, readers.ErrPDFRuntime):
		logger.FileWarningOf(file, "PDF engine unavailable: %v", err)
		return fileText{}, []readers.Skip{{Kind: readers.SkipPDFEngine, Transient: true}}, true
	case errors.Is(err, readers.ErrPDFPassword):
		return fileText{}, skip(readers.SkipPDFPassword, 0), true
	case errors.Is(err, readers.ErrPDFTimeout):
		return fileText{}, skip(readers.SkipPDFTimeout, 0), true
	case errors.Is(err, readers.ErrPDFWorkerCrashed):
		return fileText{}, skip(readers.SkipPDFCrashed, 0), true
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		// The scan was abandoned, not the document: no ack, because the
		// request it would appear in is already dead.
		return fileText{}, nil, true
	case err != nil:
		logger.FileWarningOf(file, "Error reading PDF '%s': %v", file.Path, err)
		return fileText{}, skip(readers.SkipPDFUnparsable, 0), true
	}
	if totalTextLen(pages) == 0 {
		// Scanned/image-only PDF: the highest-risk shape (secrets live in
		// the image), so it must not read as "scanned and clean".
		return fileText{}, skip(readers.SkipPDFNoText, 0), true
	}
	var skips []readers.Skip
	if truncated {
		skips = []readers.Skip{{Kind: readers.SkipPDFTruncated, Limit: int64(limits.MaxPages), Limit2: limits.MaxTextBytes}}
	}
	return fileText{units: pages, paged: true}, skips, true
}
