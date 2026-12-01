package parsers

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestMembersAndFilesAreTextAlike pins the one text rule: a top-level file
// (IsText on its first bytes) and an archive member (the walk's sniff) with the
// same name and bytes are text or binary alike. The one exception is a PDF
// found by its content, which a member walk extracts instead.
func TestMembersAndFilesAreTextAlike(t *testing.T) {
	utf16 := append([]byte{0xff, 0xfe}, []byte("h\x00i\x00\n\x00")...)
	tests := []struct {
		name string
		data []byte
		text bool
	}{
		{"plot.eps", []byte("%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 100 100\nnewpath 0 0 moveto\n"), true},
		{"notes", []byte("plain notes\n"), true},
		{"utf16.dat", utf16, false},
		{"data.csv", []byte("a,b\x00,c\n"), true}, // the name decides
		{"blob.bin", bytes.Repeat([]byte{0x01, 0x02, 0x03, 0x10}, 64), false},
		{"empty", nil, true},
		{"mostly.dat", append(bytes.Repeat([]byte("a"), 95), bytes.Repeat([]byte{0x01}, 5)...), true},
		{"less.dat", append(bytes.Repeat([]byte("a"), 94), bytes.Repeat([]byte{0x01}, 6)...), false},
	}
	w := newWalker(context.Background(), nil, archiveAt("x", "x.zip"), WalkRequest{Limits: testLimits(1 << 20)})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := IsText(tt.name, func() ([]byte, error) { return tt.data, nil })
			if err != nil {
				t.Fatal(err)
			}
			member, _, _, err := w.sniffThenRead(bytes.NewReader(tt.data), tt.name, int64(len(tt.data)))
			if err != nil {
				t.Fatal(err)
			}
			if file != tt.text || member != tt.text {
				t.Errorf("file text %v, member text %v, want %v", file, member, tt.text)
			}
		})
	}

	// A PDF without its extension: text by its printable share at the top
	// level, extracted as a PDF in an archive.
	pdf := []byte("%PDF-1.4\n" + strings.Repeat("1 0 obj << /Type /Page >> endobj\n", 10))
	if member, _, _, _ := w.sniffThenRead(bytes.NewReader(pdf), "attachment", int64(len(pdf))); member {
		t.Error("a member holding a PDF must not be read as text")
	}
}

// TestIsTextReadsOnlyWhenTheNameDoesNotDecide: a text name decides without the
// sample, so a top-level text file is not opened to classify it.
func TestIsTextReadsOnlyWhenTheNameDoesNotDecide(t *testing.T) {
	read := false
	sample := func() ([]byte, error) { read = true; return nil, nil }
	if ok, _ := IsText("NOTES.TXT", sample); !ok || read {
		t.Errorf("text name: text %v, sample read %v", ok, read)
	}
	if _, _ = IsText("blob", sample); !read {
		t.Error("a name that does not decide must read the sample")
	}
}
