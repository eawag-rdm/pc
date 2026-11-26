package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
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

// extractFileText returns the text of a top-level OOXML or PDF file and the
// skip/ack reasons its extraction produced. ok == false: not a container pc
// extracts (an .xlsx/.docx that is not a zip, a .pdf without PDF magic, any
// other name): the caller treats it as an ordinary file.
//
// The notes are built once per file, as every content acknowledgement is: they
// carry the file as Source and no check name, which the caller's dispatch
// stamps.
//
// Only the PDF path observes ctx: once the file is known to be a PDF, a
// cancelled ctx yields ok with neither text nor notes - the request they would
// appear in is already dead. OOXML extraction does not take ctx.
//
// Known OOXML containers route by the name's extension, before any text sniff:
// deterministic, and a container that happens to pass the printable heuristic
// is never raw-scanned. A text file misnamed .xlsx is not a zip, so it falls
// through to the caller's ordinary flow.
func extractFileText(ctx context.Context, file structs.File, limits readers.ArchiveLimits) (text fileText, notes []structs.Message, ok bool) {
	if kind := readers.OOXMLKind(file.Name); kind != "" {
		if text, notes, ok := extractOOXML(file, limits, kind); ok {
			return text, notes, true
		}
	}
	if strings.EqualFold(filepath.Ext(file.Name), ".pdf") {
		return extractPDF(ctx, file, limits)
	}
	return fileText{}, nil, false
}

// extractOOXML reads a top-level xlsx/docx. ok = false means the file did not
// open as a zip container at all.
func extractOOXML(file structs.File, limits readers.ArchiveLimits, kind string) (fileText, []structs.Message, bool) {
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

	var notes []structs.Message
	if errors.Is(err, readers.ErrOOXMLDeclaredSize) {
		reason := fmt.Sprintf("Skipped content scan of file: container declares more data than allowed (member limit %d bytes, total limit %d bytes).", limits.MaxMemberSize, limits.MaxTotalMemory)
		return fileText{}, append(notes, structs.Message{Content: reason, Source: file, Skipped: true, Reason: reason}), true
	}
	if err != nil {
		output.GlobalLogger.FileWarning(file.GetDisplayName(), "Error reading %s file '%s': %v", kind, file.Path, err)
		if readers.IsTransientReadError(err) {
			return fileText{}, append(notes, unreadableSkip(file, fileUnreadableReason, true)), true
		}
		reason := "Skipped content scan of file: container could not be parsed."
		return fileText{}, append(notes, structs.Message{Content: reason, Source: file, Skipped: true, Reason: reason}), true
	}
	if incomplete {
		part := "workbook"
		if kind != "xlsx" {
			part = "document"
		}
		reason := "Content scan of file incomplete: parts of the " + part + " could not be read; scanned the rest."
		notes = append(notes, structs.Message{Content: reason, Source: file, Skipped: true, Reason: reason})
	}
	if truncated {
		// Partial content WAS scanned - walk-cap wording, not "Skipped".
		reason := fmt.Sprintf("Stopped content scan of file: extracted text exceeds %d bytes; scanned the first part only.", limits.MaxMemberSize)
		notes = append(notes, structs.Message{Content: reason, Source: file, Skipped: true, Reason: reason})
	}
	return fileText{units: content}, notes, true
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

// pdfTooLargeReason acknowledges documents past the configured size gate;
// shared by the pre-read Stat gate and the ReadPDF sentinel mapping.
func pdfTooLargeReason(limit int64) string {
	return fmt.Sprintf("Skipped content scan of file: PDF exceeds the maximum PDF size (%d bytes).", limit)
}

// extractPDF reads a top-level PDF. ok = false means the bytes carry no PDF
// magic (PDFium accepts "%PDF" at any offset up to 1024 - a prefix-only check
// would be a one-byte-prepend evasion vector). The magic is sniffed from the
// first 1028 bytes (1024 + the 4 magic bytes) BEFORE the whole-file read, so a
// large non-PDF named .pdf costs ~1 KiB of I/O here instead of a full read that
// gets discarded.
func extractPDF(ctx context.Context, file structs.File, al readers.ArchiveLimits) (fileText, []structs.Message, bool) {
	ack := func(reason string) []structs.Message {
		return []structs.Message{{Content: reason, Source: file, Skipped: true, Reason: reason}}
	}
	readAck := func(err error) []structs.Message {
		output.GlobalLogger.FileWarning(file.GetDisplayName(), "Error reading file '%s': %v", file.Path, err)
		return []structs.Message{unreadableSkip(file, fileUnreadableReason, readers.IsTransientReadError(err))}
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

	limits := pdfLimits(al)

	// Stat failure is fail-closed: without a size the oversize gate cannot
	// run, and an unbounded read is exactly what it exists to prevent.
	st, serr := f.Stat()
	if serr != nil {
		return fileText{}, readAck(serr), true
	}
	// Gate on size before reading the body at all: an over-limit PDF costs
	// one stat, not a full read.
	if st.Size() > limits.MaxFileBytes {
		return fileText{}, ack(pdfTooLargeReason(limits.MaxFileBytes)), true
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

	pages, truncated, err := readers.ReadPDF(ctx, data, limits)

	var notes []structs.Message
	switch {
	case errors.Is(err, readers.ErrPDFTooLarge):
		return fileText{}, ack(pdfTooLargeReason(limits.MaxFileBytes)), true
	case errors.Is(err, readers.ErrPDFTooManyPages):
		return fileText{}, ack(fmt.Sprintf("Skipped content scan of file: PDF exceeds the maximum page count (%d).", limits.MaxPages)), true
	case errors.Is(err, readers.ErrPDFRuntime):
		output.GlobalLogger.FileWarning(file.GetDisplayName(), "PDF engine unavailable: %v", err)
		reason := "Skipped content scan of file: PDF engine unavailable."
		return fileText{}, []structs.Message{{Content: reason, Source: file, Skipped: true, Transient: true, Reason: reason}}, true
	case errors.Is(err, readers.ErrPDFPassword):
		return fileText{}, ack("Skipped content scan of file: PDF is password-protected."), true
	case errors.Is(err, readers.ErrPDFTimeout):
		return fileText{}, ack("Skipped content scan of file: PDF extraction timed out."), true
	case errors.Is(err, readers.ErrPDFWorkerCrashed):
		return fileText{}, ack("Skipped content scan of file: PDF worker crashed on the document."), true
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		// The scan was abandoned, not the document: no ack, because the
		// request it would appear in is already dead.
		return fileText{}, nil, true
	case err != nil:
		output.GlobalLogger.FileWarning(file.GetDisplayName(), "Error reading PDF '%s': %v", file.Path, err)
		return fileText{}, ack("Skipped content scan of file: PDF could not be parsed."), true
	}
	if truncated {
		reason := fmt.Sprintf("Stopped content scan of file: PDF exceeds %d pages or %d extracted bytes; scanned the first part only.", limits.MaxPages, limits.MaxTextBytes)
		notes = append(notes, structs.Message{Content: reason, Source: file, Skipped: true, Reason: reason})
	}
	if totalTextLen(pages) == 0 {
		// Scanned/image-only PDF: the highest-risk shape (secrets live in
		// the image), so it must not read as "scanned and clean".
		return fileText{}, ack("Skipped content scan of file: PDF contains no extractable text."), true
	}
	return fileText{units: pages, paged: true}, notes, true
}
