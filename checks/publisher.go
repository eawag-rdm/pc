package checks

import (
	"bytes"
	"context"
	"iter"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
)

// pdfWindow is how much of each end of a PDF IsNotPublisherPDF reads.
// Publishers write the document's XMP packet and Info dictionary near one end
// or the other, and the Crossmark link on the first page.
const pdfWindow = 256 << 10

// windows recycles the buffers readEnds reads into: two windows per PDF.
var windows = sync.Pool{New: func() any { b := make([]byte, 2*pdfWindow); return &b }}

// maxInfoString bounds the bytes one Info string is decoded from, and
// maxDOISuffix the suffix of one DOI, so crafted bytes cannot make a window's
// scan quadratic.
const (
	maxInfoString = 2048
	maxDOISuffix  = 256
)

var (
	pdfHeader     = []byte("%PDF")
	xmpOpen       = []byte("<x:xmpmeta")
	xmpClose      = []byte("</x:xmpmeta>")
	dcFormat      = []byte("dc:format")
	pdfFormat     = []byte("application/pdf")
	javVersion    = []byte("jav:journal_article_version")
	crossmarkLink = []byte("crossmark.crossref.org/dialog")
	doiQuery      = []byte("?doi=")
	doiStart      = []byte("10.")

	// infoKeys are the Info dictionary keys publishers write the article's
	// DOI into.
	infoKeys = [][]byte{[]byte("/doi"), []byte("/WPS-ARTICLEDOI"), []byte("/Subject"), []byte("/Keywords")}
)

// bindPublisherPDF binds IsNotPublisherPDF, which takes no parameters: every
// rule of it is the same scan.
func bindPublisherPDF(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	if err := rejectParams(spec); err != nil {
		return nil, err
	}
	return &BoundRule{
		Rule:  spec.Name,
		Rules: []string{spec.Name},
		units: []unit{{scan: scanPublisherPDF, key: unitKeyOf(noParams{})}},
	}, nil
}

// runPublisherPDF is RunFile for IsNotPublisherPDF: at file scope it reads the
// two ends of a file named .pdf once and hands them to the entry's unit, with
// the name.
func runPublisherPDF(ctx context.Context, file model.File, scope Scope, batch *Batch, rules []*BoundRule) []model.Message {
	if !strings.EqualFold(filepath.Ext(file.Name), ".pdf") {
		return nil
	}
	var ends [][]byte
	if scope == ScopeFile {
		buf := windows.Get().(*[]byte)
		defer windows.Put(buf) // every finding copies what it keeps
		var err error
		if ends, err = readEnds(file.Path, *buf); err != nil {
			batch.logger.FileWarningOf(file, "IsNotPublisherPDF: cannot read '%s': %v", file.Path, err)
		}
		// 1028 mirrors pdfMagicWindow in parsers/pdf.go: "%PDF" at any offset up to 1024.
		if len(ends) > 0 && !bytes.Contains(ends[0][:min(len(ends[0]), 1028)], pdfHeader) {
			ends = nil // no PDF: only its name is checked
		}
	}
	var src model.Source // the file boxed once, shared by every finding
	return scanUnits(ctx, nil, file, batch, rules, ends, nil, &src)
}

// readEnds reads into buf, 2*pdfWindow bytes long, the first and the last
// pdfWindow bytes of a regular file, or the whole file when it is no longer
// than the two windows.
func readEnds(path string, buf []byte) ([][]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	size := info.Size()
	if size <= 2*pdfWindow {
		buf = buf[:size]
		if _, err := f.ReadAt(buf, 0); err != nil {
			return nil, err
		}
		return [][]byte{buf}, nil
	}
	if _, err := f.ReadAt(buf[:pdfWindow], 0); err != nil {
		return nil, err
	}
	if _, err := f.ReadAt(buf[pdfWindow:], size-pdfWindow); err != nil {
		return nil, err
	}
	return [][]byte{buf[:pdfWindow], buf[pdfWindow:]}, nil
}

// licenceAdvice ends every finding of IsNotPublisherPDF.
const licenceAdvice = " Check its licence before republishing; otherwise use the accepted manuscript or a DOI link."

// scanPublisherPDF is the unit of IsNotPublisherPDF: one finding when the
// PDF's own metadata names a DOI of a listed publisher, or else when its name
// is a publisher's download name.
func scanPublisherPDF(_ context.Context, file model.File, ends, _ [][]byte) []model.Message {
	if doi := publisherDOI(ends); doi != "" {
		publisher := publishers[doi[:strings.IndexByte(doi, '/')]]
		return []model.Message{model.NewFinding(nil, "Looks like the publisher's version of an article ("+publisher+", DOI "+doi+")."+licenceAdvice)}
	}
	base := filepath.Base(file.Name)
	for _, d := range downloads {
		if d.name.MatchString(base) {
			return []model.Message{model.NewFinding(nil, "File name looks like a publisher's download ("+d.publisher+")."+licenceAdvice)}
		}
	}
	return nil
}

// publisherDOI returns the DOI of a listed publisher that a PDF's own metadata
// names, or "". ends are raw bytes of the PDF; nothing is decompressed.
func publisherDOI(ends [][]byte) string {
	var doi string
	for _, end := range ends {
		for {
			start := bytes.Index(end, xmpOpen)
			if start < 0 {
				break
			}
			stop := bytes.Index(end[start:], xmpClose)
			if stop < 0 {
				break // a packet cut off by the window
			}
			packet := end[start : start+stop]
			end = end[start+stop+len(xmpClose):]
			if !documentPacket(packet) {
				continue
			}
			if acceptedManuscript(packet) {
				return ""
			}
			if doi == "" {
				doi = listedDOI(packet)
			}
		}
	}
	if doi != "" {
		return doi
	}
	var buf [maxInfoString]byte // one decoded Info string at a time
	for _, key := range infoKeys {
		for _, end := range ends {
			// The scan resumes after the bytes a string was decoded from: a key
			// inside a string is the string's, and crafted strings full of keys
			// cost one decode of the window, not one per key.
			for i := bytes.Index(end, key); i >= 0; i = bytes.Index(end, key) {
				var s []byte
				s, end = pdfString(buf[:0], end[i+len(key):])
				if doi := listedDOI(s); doi != "" {
					return doi
				}
			}
		}
	}
	for _, end := range ends {
		for rest := range after(end, crossmarkLink) {
			if query, ok := bytes.CutPrefix(bytes.TrimPrefix(rest, []byte("/")), doiQuery); ok {
				if doi := parseDOI(query); doi != "" {
					return doi
				}
			}
		}
	}
	return ""
}

// after yields what follows each occurrence of needle in b.
func after(b, needle []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		rest := b
		for i := bytes.Index(rest, needle); i >= 0; i = bytes.Index(rest, needle) {
			rest = rest[i+len(needle):]
			if !yield(rest) {
				return
			}
		}
	}
}

// documentPacket reports whether an XMP packet describes the PDF itself rather
// than an embedded figure, which may carry the DOI of another paper: it
// declares no dc:format, or application/pdf.
func documentPacket(packet []byte) bool {
	i := bytes.Index(packet, dcFormat)
	return i < 0 || bytes.HasPrefix(xmpValue(packet[i+len(dcFormat):]), pdfFormat)
}

// acceptedManuscript reports whether an XMP packet labels the file an
// accepted manuscript (AM) or an author's original (AO). A proof (P) is the
// publisher's file like the version of record.
func acceptedManuscript(packet []byte) bool {
	i := bytes.Index(packet, javVersion)
	if i < 0 {
		return false
	}
	v := xmpValue(packet[i+len(javVersion):])
	return len(v) >= 2 && (string(v[:2]) == "AM" || string(v[:2]) == "AO") && (len(v) == 2 || !isLetter(v[2]))
}

// xmpValue skips from the end of a property name to its value, written as an
// element (name>value) or as an attribute (name="value").
func xmpValue(b []byte) []byte {
	return bytes.TrimLeft(b, "=>\"' \t\r\n")
}

// listedDOI returns the first DOI in b whose prefix is listed, or "". A DOI
// starts a token: "210.1016/x" is none.
func listedDOI(b []byte) string {
	for i := 0; ; i += len(doiStart) {
		j := bytes.Index(b[i:], doiStart)
		if j < 0 {
			return ""
		}
		if i += j; i > 0 && (isLetter(b[i-1]) || '0' <= b[i-1] && b[i-1] <= '9') {
			continue
		}
		if doi := parseDOI(b[i:]); doi != "" {
			return doi
		}
	}
}

// parseDOI returns the DOI b starts with when its prefix is listed, or "".
func parseDOI(b []byte) string {
	if !bytes.HasPrefix(b, doiStart) {
		return ""
	}
	n := len(doiStart)
	for n < len(b) && '0' <= b[n] && b[n] <= '9' {
		n++
	}
	if _, listed := publishers[string(b[:n])]; !listed || n == len(b) || b[n] != '/' {
		return ""
	}
	end, depth := n+1, 0
scan:
	for ; end < len(b) && end-n <= maxDOISuffix && !doiStop(b[end]); end++ {
		switch b[end] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				break scan // a parenthesis the DOI did not open is the text's
			}
			depth--
		}
	}
	suffix := bytes.TrimRight(b[n+1:end], ".,;")
	if len(suffix) == 0 || bytes.HasPrefix(suffix, []byte("essoar.")) {
		return ""
	}
	return string(b[:n+1+len(suffix)])
}

// doiStop reports whether c ends a DOI: white space, a control or non-ASCII
// byte, or a delimiter of XML, a URL query or a PDF string.
func doiStop(c byte) bool {
	return c <= ' ' || c >= 0x7f || strings.IndexByte(`"'<>&\]}`, c) >= 0
}

func isLetter(c byte) bool { return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' }

// pdfString appends to out the literal string b starts with, after any white
// space: escapes resolved, nested parentheses kept.
func pdfString(out, b []byte) ([]byte, []byte) {
	b = bytes.TrimLeft(b, " \t\r\n\f")
	if len(b) == 0 || b[0] != '(' {
		return nil, b
	}
	lit := b[1:min(len(b), maxInfoString)]
	depth, i := 0, 0
loop:
	for ; i < len(lit); i++ {
		c := lit[i]
		switch c {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				break loop
			}
			depth--
		case '\\':
			if i++; i == len(lit) {
				break loop
			}
			c = lit[i]
			switch {
			case '0' <= c && c <= '7':
				c = 0
				for end := i + 3; i < end && i < len(lit) && '0' <= lit[i] && lit[i] <= '7'; i++ {
					c = c<<3 | (lit[i] - '0')
				}
				i--
			case strings.IndexByte("nrtbf", c) >= 0:
				c = ' '
			}
		}
		out = append(out, c)
	}
	rest := b[1+min(i+1, len(lit)):] // after the closing parenthesis, if read
	if bytes.HasPrefix(out, []byte{0xfe, 0xff}) {
		out = slices.DeleteFunc(out[2:], func(c byte) bool { return c == 0 })
	}
	return out, rest
}

// publishers maps the DOI prefixes of subscription and hybrid journal
// publishers to the publisher's name.
var publishers = map[string]string{
	"10.1016": "Elsevier",
	"10.1006": "Elsevier", // Academic Press back files
	"10.1053": "Elsevier", // W.B. Saunders back files
	"10.1007": "Springer Nature",
	"10.1038": "Springer Nature",
	"10.1057": "Springer Nature",
	"10.1023": "Springer Nature", // Kluwer back files
	"10.1140": "Springer Nature", // EPJ
	"10.1002": "Wiley",
	"10.1111": "Wiley",
	"10.1046": "Wiley", // Blackwell back files
	"10.1034": "Wiley", // Munksgaard back files
	"10.4319": "Wiley", // ASLO
	"10.1890": "Wiley", // ESA
	"10.2134": "Wiley", // ASA, CSSA, SSSA
	"10.1029": "American Geophysical Union",
	"10.1080": "Taylor & Francis",
	"10.1081": "Taylor & Francis", // Marcel Dekker
	"10.1021": "American Chemical Society",
	"10.1039": "Royal Society of Chemistry",
	"10.1093": "Oxford University Press",
	"10.1017": "Cambridge University Press",
	"10.2166": "IWA Publishing",
	"10.3354": "Inter-Research",
	"10.1139": "Canadian Science Publishing",
	"10.1127": "Schweizerbart",
	"10.1128": "American Society for Microbiology",
	"10.1061": "American Society of Civil Engineers",
	"10.1175": "American Meteorological Society",
	"10.1177": "SAGE",
	"10.1126": "AAAS",
	"10.1073": "PNAS",
	"10.1088": "IOP Publishing",
	"10.1515": "De Gruyter",
	"10.1146": "Annual Reviews",
	"10.1098": "Royal Society",
	"10.1063": "AIP Publishing",
}

// downloads are the names publishers give an article's PDF on download, matched
// against a file's base name in any case.
var downloads = []struct {
	publisher string
	name      *regexp.Regexp
}{
	{"Elsevier", regexp.MustCompile(`(?i)^1-s2\.0-S\d{7}[\dX]\d{7}[\dX]-main\.pdf$`)},
	{"Springer Nature", regexp.MustCompile(`(?i)^s\d{5}-0\d\d-\d{4,5}-[\da-z]\.pdf$`)},
	{"American Chemical Society", regexp.MustCompile(`(?i)^acs(\.[a-z]+|[a-z]+)\.\d[a-z]\d{5}\.pdf$`)},
}
