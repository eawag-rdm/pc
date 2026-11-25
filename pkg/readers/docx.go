package readers

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/eawag-rdm/pc/pkg/structs"
)

var (
	errDOCXNoDocument    = errors.New("docx has no word/document.xml part")
	errDOCXDuplicatePart = errors.New("docx has a duplicate part")
)

// ReadDOCX extracts the text of a docx container: word/document.xml, then
// the headers, footers, footnotes, endnotes and comments in zip order, one
// block per non-empty paragraph (deleted, moved-from text and field
// instructions in a separate block after it; a nested paragraph, as in a text
// box, splits the outer one), then the Target of every relationship with
// TargetMode="External" in their relationships parts, in zip order. Nothing
// else is read. A part other than the document that cannot be read is
// skipped and reported as incomplete; a transient read error fails the read.
// No tree is built: parts are streamed one encoding/xml token at a time. That
// token and the open paragraph's buffers are bounded by the gate's per-entry
// limit; the returned text stops at MaxMemberSize, in whole blocks.
func ReadDOCX(r io.ReaderAt, size int64, limits ArchiveLimits) (content [][]byte, truncated bool, incomplete bool, err error) {
	zr, err := ooxmlZipReader(r, size, limits)
	if err != nil {
		return nil, false, false, err
	}
	return readDOCXZip(zr, limits)
}

// readDOCXZip is ReadDOCX after the declared-size gate, so the archive
// iterator can reuse the container it opened for its own budget.
func readDOCXZip(zr *zip.Reader, limits ArchiveLimits) (content [][]byte, truncated bool, incomplete bool, err error) {
	var doc *zip.File
	var texts, rels []*zip.File
	seen := make(map[string]bool)
	for _, f := range zr.File {
		isRels, read := docxPart(f.Name)
		if !read {
			continue
		}
		if seen[f.Name] {
			return nil, false, false, fmt.Errorf("%w: %s", errDOCXDuplicatePart, f.Name)
		}
		seen[f.Name] = true
		switch {
		case isRels:
			rels = append(rels, f)
		case f.Name == "word/document.xml":
			doc = f
		default:
			texts = append(texts, f)
		}
	}
	if doc == nil {
		return nil, false, false, errDOCXNoDocument
	}

	t := docxText{textCap: limits.MaxMemberSize}
	if err := t.readTextPart(doc); err != nil {
		return nil, false, false, err
	}
	for i, f := range append(texts, rels...) {
		if t.truncated {
			break
		}
		read := t.readTextPart
		if i >= len(texts) {
			read = t.readExternalTargets
		}
		if err := read(f); err != nil {
			if IsTransientReadError(err) {
				return nil, false, false, err
			}
			incomplete = true // text this part added before the error is kept
		}
	}
	return t.content, t.truncated, incomplete, nil
}

// docxPart reports whether a zip entry is read: a text part directly in word/
// (document, headers, footers, footnotes, endnotes, comments) or, with isRels,
// the word/_rels/<base>.rels relationships part of one.
func docxPart(name string) (isRels, read bool) {
	base, ok := strings.CutPrefix(name, "word/")
	if !ok {
		return false, false
	}
	if r, ok := strings.CutPrefix(base, "_rels/"); ok {
		if base, ok = strings.CutSuffix(r, ".rels"); !ok {
			return false, false
		}
		isRels = true
	}
	if strings.Contains(base, "/") {
		return false, false
	}
	switch base {
	case "document.xml", "footnotes.xml", "endnotes.xml", "comments.xml":
		return isRels, true
	}
	return isRels, strings.HasSuffix(base, ".xml") && (strings.HasPrefix(base, "header") || strings.HasPrefix(base, "footer"))
}

// docxDeclaredTotal sums the declared uncompressed sizes of the entries
// docxPart selects, the only ones readDOCXZip decompresses; the declared-size
// gate already bounds the sum by MaxTotalMemory.
func docxDeclaredTotal(zr *zip.Reader) int64 {
	var sum uint64
	for _, f := range zr.File {
		if _, read := docxPart(f.Name); read {
			sum += f.UncompressedSize64
		}
	}
	return int64(sum)
}

// docxText collects extracted blocks under one running text cap.
type docxText struct {
	content   [][]byte
	total     int64
	textCap   int64
	truncated bool
}

// add takes ownership of block unless it would cross the cap; false means stop.
// The document part alone never crosses it: the gate limits each part to the
// same MaxMemberSize, and extracted text is never longer than its XML.
func (t *docxText) add(block []byte) bool {
	if t.total+int64(len(block)) > t.textCap {
		t.truncated = true
		return false
	}
	t.content = append(t.content, block)
	t.total += int64(len(block))
	return true
}

// readTextPart streams a text part with RawToken, which keeps no
// element stack, matching local names only so any prefix (w:, a:, m:) counts.
func (t *docxText) readTextPart(f *zip.File) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	d := xml.NewDecoder(rc)
	var text, hidden []byte // visible text; deleted text and field instructions
	var dst *[]byte         // where character data goes, nil outside a text element
	inMoveFrom := false     // the old copy of moved text is hidden text
	// flush ends a paragraph; false means the cap was hit.
	flush := func() bool {
		if len(text) > 0 && !t.add(bytes.Clone(text)) {
			return false
		}
		if len(hidden) > 0 && !t.add(bytes.Clone(hidden)) {
			return false
		}
		text, hidden = text[:0], hidden[:0]
		return true
	}
	sawElement := false
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch v := tok.(type) {
		case xml.StartElement:
			sawElement = true
			switch v.Name.Local {
			case "p":
				if !flush() {
					return nil
				}
			case "t":
				dst = &text
				if inMoveFrom {
					dst = &hidden
				}
			case "moveFrom":
				inMoveFrom = true
			case "delText", "instrText", "delInstrText":
				dst = &hidden
			case "tab":
				// A tab in a run has no attributes; a tab-stop definition always has some.
				if len(v.Attr) == 0 {
					text = append(text, '\t')
				}
			case "br", "cr":
				text = append(text, '\n')
			}
		case xml.EndElement:
			switch v.Name.Local {
			case "t", "delText", "instrText", "delInstrText":
				dst = nil
			case "moveFrom":
				inMoveFrom = false
			case "p":
				if !flush() {
					return nil
				}
			}
		case xml.CharData:
			if dst != nil {
				*dst = append(*dst, v...)
			}
		}
	}
	if !sawElement {
		return io.ErrUnexpectedEOF // empty or not XML: never read as a clean document
	}
	flush()
	return nil
}

// readExternalTargets adds the Target of every external relationship, so
// link URLs are scanned like document text.
func (t *docxText) readExternalTargets(f *zip.File) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	d := xml.NewDecoder(rc)
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var target string
		external := false
		for _, a := range el.Attr {
			switch a.Name.Local {
			case "Target":
				target = a.Value
			case "TargetMode":
				external = a.Value == "External"
			}
		}
		if external && target != "" && !t.add([]byte(target)) {
			return nil
		}
	}
}

// ReadDOCXFile is the path-based wrapper around ReadDOCX; the *os.File keeps
// the container streaming from disk exactly as before. The truncated flag is
// forwarded (the dormant secret-scan consumer will want it on reactivation).
func ReadDOCXFile(file structs.File, limits ArchiveLimits) ([][]byte, bool, bool, error) {
	f, err := os.Open(file.Path)
	if err != nil {
		return nil, false, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, false, err
	}
	return ReadDOCX(f, fi.Size(), limits)
}
