package readers

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"

	"github.com/eawag-rdm/pc/pkg/structs"
)

var (
	errDOCXNoDocument    = errors.New("docx has no word/document.xml part")
	errDOCXDuplicatePart = errors.New("docx has a duplicate word/document.xml or word/_rels/document.xml.rels part")
)

// ReadDOCX extracts the main document text of a docx container, reading only
// word/document.xml and its relationships part: one block per non-empty
// paragraph (deleted, moved-from text and field instructions in a separate
// block after it; a nested paragraph, as in a text box, splits the outer one),
// then the Target of every relationship with TargetMode="External". No tree is
// built: parts are streamed one encoding/xml token at a time. That token and
// the open paragraph's buffers are bounded by the gate's per-entry limit; the
// returned text stops at MaxMemberSize, in whole blocks.
func ReadDOCX(r io.ReaderAt, size int64, limits ArchiveLimits) (content [][]byte, truncated bool, err error) {
	zr, err := ooxmlZipReader(r, size, limits)
	if err != nil {
		return nil, false, err
	}
	return readDOCXZip(zr, limits)
}

// readDOCXZip is ReadDOCX after the declared-size gate, so the archive
// iterator can reuse the container it opened for its own budget.
func readDOCXZip(zr *zip.Reader, limits ArchiveLimits) ([][]byte, bool, error) {
	var doc, rels *zip.File
	for _, f := range zr.File {
		switch f.Name {
		case "word/document.xml":
			if doc != nil {
				return nil, false, errDOCXDuplicatePart
			}
			doc = f
		case "word/_rels/document.xml.rels":
			if rels != nil {
				return nil, false, errDOCXDuplicatePart
			}
			rels = f
		}
	}
	if doc == nil {
		return nil, false, errDOCXNoDocument
	}

	t := docxText{textCap: limits.MaxMemberSize}
	if err := t.readDocument(doc); err != nil {
		return nil, false, err
	}
	if rels != nil && !t.truncated {
		if err := t.readExternalTargets(rels); err != nil {
			return nil, false, err
		}
	}
	return t.content, t.truncated, nil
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

// readDocument streams the document part with RawToken, which keeps no
// element stack, matching local names only so any prefix (w:, a:, m:) counts.
func (t *docxText) readDocument(f *zip.File) error {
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
func ReadDOCXFile(file structs.File, limits ArchiveLimits) ([][]byte, bool, error) {
	f, err := os.Open(file.Path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	return ReadDOCX(f, fi.Size(), limits)
}
