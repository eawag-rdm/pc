package checks

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/testkit"
	"github.com/eawag-rdm/pc/pkg/readers"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// TestMain hands over to the PDF worker loop when this binary was re-executed
// as one: extraction runs in a subprocess started from the running executable,
// which under `go test` is this test binary, and it must not run the suite
// again. Without the handover the pool refuses to start workers at all, so
// every PDF here would report an unavailable engine.
func TestMain(m *testing.M) {
	readers.HandlePDFWorkerSentinel()
	os.Exit(m.Run())
}

func writePDFFixture(t *testing.T, data []byte) structs.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "doc.pdf")
	testkit.WriteFile(t, path, data)
	return structs.File{Path: path, Name: "doc.pdf"}
}

// TestTopLevelPDFReportsLikeTextFile: a top-level PDF is reported like a text
// file with the same text - one finding per rule, each keyword quoted once, no
// page cited - however many pages the keywords are spread over.
func TestTopLevelPDFReportsLikeTextFile(t *testing.T) {
	text := findingsOf(t, "notes.txt", []byte("a Password here\nnothing\nPASSWORD again\nroot and password\n"))
	if len(text) != 1 {
		t.Fatalf("the text file: want one finding, got %q", text)
	}
	got := findingsOf(t, "notes.pdf", testkit.PDF("a Password here", "nothing", "PASSWORD again", "root and password"))
	if !slices.Equal(got, text) {
		t.Errorf("findings %q, want the text file's %q", got, text)
	}
}

func TestKeywordDetectedInPDF(t *testing.T) {
	file := writePDFFixture(t, testkit.PDF("clean first page", "the password lives here"))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("keyword on page 2 must be found, got %v", msgs)
	}

	// Negative control.
	for _, m := range runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeFile, file) {
		if !m.Skipped {
			t.Errorf("no finding expected for absent keyword, got %v", m)
		}
	}
}

func TestPDFOverPageCountSkippedWhole(t *testing.T) {
	// Over the ceiling the whole document is skipped: the keyword on page 1
	// must NOT be reported either, and the ack must say so.
	file := writePDFFixture(t, testkit.PDF("password on page one", "page two", "page three"))
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFPages = 2

	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file)
	foundKeyword, foundSkip := false, false
	for _, m := range msgs {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			foundKeyword = true
		}
		if m.Skipped && strings.Contains(m.Content, "maximum page count") {
			foundSkip = true
			if m.Transient {
				t.Errorf("a page-count skip is deterministic and must stay cacheable, got %+v", m)
			}
		}
	}
	if foundKeyword {
		t.Errorf("no page may be scanned in an over-length PDF, got %v", msgs)
	}
	if !foundSkip {
		t.Errorf("expected page-count skip acknowledgement, got %v", msgs)
	}

	// At the ceiling the document scans normally.
	cfg.General.MaxPDFPages = 3
	found := false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Error("a PDF exactly at the page ceiling must be scanned")
	}
}

func TestPDFOverSizeLimitSkipped(t *testing.T) {
	data := testkit.PDF("password inside a big pdf")
	file := writePDFFixture(t, data)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(data)) - 1

	foundKeyword, foundSkip := false, false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeFile, file) {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			foundKeyword = true
		}
		if m.Skipped && strings.Contains(m.Content, "maximum PDF size") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Error("an over-size PDF must not be scanned")
	}
	if !foundSkip {
		t.Error("expected size skip acknowledgement")
	}
}

func TestPDFJunkPrefixStillParsed(t *testing.T) {
	// PDFium accepts the magic anywhere in the first 1024 bytes; a junk
	// prefix must not evade scanning.
	data := append([]byte("JUNKJUNK"), testkit.PDF("hidden password here")...)
	file := writePDFFixture(t, data)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("junk-prefixed PDF must still be scanned, got %v", msgs)
	}
}

func TestMisnamedTextPDFFallsBack(t *testing.T) {
	// No PDF magic at all: the generic text flow must keep scanning it.
	file := writePDFFixture(t, []byte("plain text with a password inside\n"))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("text file misnamed .pdf must still be keyword-scanned, got %v", msgs)
	}
}

// packageArchive writes members as package.<format> ("zip", "tar" or
// "tar.gz") and returns it as the archive the walk is handed.
func packageArchive(t *testing.T, format string, members ...testkit.Member) structs.File {
	t.Helper()
	name := "package." + format
	path := testkit.WriteFile(t, filepath.Join(t.TempDir(), name), testkit.Archive(t, format, members...))
	return structs.File{Path: path, Name: name, IsArchive: true}
}

func TestKeywordDetectedInArchivedPDF(t *testing.T) {
	for _, format := range []string{"zip", "tar", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			archive := packageArchive(t, format,
				testkit.Member{"docs/secret.pdf", string(testkit.PDF("clean cover page", "the password lives here"))},
				testkit.Member{"decoy.txt", "nothing to see here\n"},
			)
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
			found := false
			for _, m := range msgs {
				if m.Skipped {
					continue
				}
				src, ok := m.Source.(structs.File)
				if !ok {
					continue
				}
				if src.Name == "docs/secret.pdf" && strings.Contains(strings.ToLower(m.Content), "password") {
					found = true
					if src.ArchiveName == "" {
						t.Errorf("PDF finding must be attributed to the archive, got %+v", src)
					}
				}
			}
			if !found {
				t.Errorf("[%s] keyword in archived PDF must be detected, got %v", format, msgs)
			}

			none := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"zzz-not-present"}), ScopeArchiveMember, archive)
			for _, m := range none {
				if !m.Skipped {
					t.Errorf("[%s] no finding expected for absent keyword, got %v", format, m)
				}
			}
		})
	}
}

func TestArchivedPDFOverPageCountSkippedWhole(t *testing.T) {
	archive := packageArchive(t, "zip",
		testkit.Member{"long.pdf", string(testkit.PDF("password on page one", "page two"))},
	)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFPages = 1

	msgs := runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive)
	foundKeyword, foundSkip := false, false
	for _, m := range msgs {
		if !m.Skipped && strings.Contains(strings.ToLower(m.Content), "password") {
			foundKeyword = true
		}
		if m.Skipped && strings.Contains(m.Content, "maximum page count") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Errorf("no page may be scanned in an over-length PDF member, got %v", msgs)
	}
	if !foundSkip {
		t.Errorf("expected member page-count skip ack, got %v", msgs)
	}
}

func TestArchivedPDFOverSizeLimitSkipped(t *testing.T) {
	pdf := testkit.PDF("password in a big member")
	archive := packageArchive(t, "zip",
		testkit.Member{"big.pdf", string(pdf)},
		testkit.Member{"keep.txt", "still scanned\n"},
	)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(pdf)) - 1

	foundKeyword, foundSkip := false, false
	for _, m := range runRule(t, "IsFreeOfKeywords", cfg, ScopeArchiveMember, archive) {
		if !m.Skipped && strings.Contains(strings.ToLower(m.Content), "password") {
			foundKeyword = true
		}
		if m.Skipped && strings.Contains(m.Content, "maximum PDF size") {
			foundSkip = true
		}
	}
	if foundKeyword {
		t.Error("an over-size PDF member must not be scanned")
	}
	if !foundSkip {
		t.Error("expected member size skip acknowledgement")
	}
}

func TestArchivedMisnamedTextPDFStillScanned(t *testing.T) {
	archive := packageArchive(t, "zip",
		testkit.Member{"notes.pdf", "plain text with a password inside\n"},
	)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
	found := false
	for _, m := range msgs {
		if !m.Skipped && strings.Contains(strings.ToLower(m.Content), "password") {
			found = true
		}
	}
	if !found {
		t.Errorf("text member misnamed .pdf must still be keyword-scanned, got %v", msgs)
	}
}

func TestArchivedMalformedPDFEmitsMemberAck(t *testing.T) {
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x13, 0x00, 0x42}, 2048)...)
	archive := packageArchive(t, "zip",
		testkit.Member{"broken.pdf", string(junk)},
		testkit.Member{"decoy.txt", "nothing to see here\n"},
	)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeArchiveMember, archive)
	found := false
	for _, m := range msgs {
		if m.Skipped && strings.Contains(m.Content, "PDF could not be parsed") {
			found = true
		}
	}
	if !found {
		t.Errorf("malformed PDF member must produce a parse skip ack, got %v", msgs)
	}
}

func TestPDFMagicWindowBoundary(t *testing.T) {
	// PDFium accepts the magic at offsets up to 1024 and rejects 1025, so
	// the routing window must be exactly 1028 bytes: narrower would be a
	// prepend-evasion hole, wider would send the engine files it cannot
	// read. The PDF path scans the extracted text; the generic fallthrough
	// scans the raw bytes and so finds the PDF syntax ("endstream"), which is
	// how the routing decision is observable. (A text keyword is found either
	// way here - the fixture's content streams are uncompressed. A real PDF
	// with Flate streams would hide it, which is why the window matters.)
	for _, tc := range []struct {
		offset     int
		viaPDFPath bool
	}{{1024, true}, {1025, false}} {
		t.Run(fmt.Sprintf("offset%d", tc.offset), func(t *testing.T) {
			data := append(bytes.Repeat([]byte{' '}, tc.offset), testkit.PDF("hidden password here")...)
			file := writePDFFixture(t, data)
			msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"endstream"}), ScopeFile, file)
			raw := false
			for _, m := range msgs {
				if !m.Skipped && strings.Contains(m.Content, "endstream") {
					raw = true
				}
			}
			if raw == tc.viaPDFPath {
				t.Errorf("magic at offset %d: extracted via PDF path=%v, want %v (msgs %v)", tc.offset, !raw, tc.viaPDFPath, msgs)
			}
		})
	}
}

func TestImageOnlyPDFEmitsSkipAck(t *testing.T) {
	// No extractable text: must not read as "scanned and clean".
	file := writePDFFixture(t, testkit.PDF("", ""))
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Skipped && strings.Contains(m.Content, "no extractable text") {
			found = true
		}
	}
	if !found {
		t.Errorf("image-only PDF must be acknowledged, got %v", msgs)
	}
}

func TestUnreadablePDFEmitsSkipAck(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0 does not block root")
	}
	file := writePDFFixture(t, testkit.PDF("some text"))
	if err := os.Chmod(file.Path, 0); err != nil {
		t.Fatal(err)
	}
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Skipped && m.Transient && strings.Contains(m.Content, "could not be read") {
			found = true
		}
	}
	if !found {
		t.Errorf("unreadable PDF must produce a transient read skip ack, got %v", msgs)
	}
}

func TestMalformedPDFEmitsSkipAck(t *testing.T) {
	junk := append([]byte("%PDF-1.4\n"), bytes.Repeat([]byte{0x13, 0x00, 0x42}, 2048)...)
	file := writePDFFixture(t, junk)
	msgs := runRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile, file)
	found := false
	for _, m := range msgs {
		if m.Skipped && strings.Contains(m.Content, "could not be parsed") {
			found = true
		}
	}
	if !found {
		t.Errorf("malformed PDF must produce a parse skip ack, got %v", msgs)
	}
}

func TestCancelledScanOfPDFReportsNothing(t *testing.T) {
	file := writePDFFixture(t, testkit.PDF("the password lives here"))
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", keywordConfig([]string{"password"}), ScopeFile)

	found := false
	for _, m := range def.RunFile(context.Background(), file, ScopeFile, batch, rules) {
		if !m.Skipped && strings.Contains(m.Content, "password") {
			found = true
		}
	}
	if !found {
		t.Fatal("control: a live scan must find the keyword in the PDF")
	}

	// The same file for a request that dies mid-scan: the first Err() call is
	// the gate before the whole-document read, the second ReadPDF's own
	// pre-pool gate, the third the one it makes holding a worker. A cut
	// after the second leaves the document read, admitted and past every skip
	// gate, so only the extraction can still report - and it must report
	// nothing: no finding, and no acknowledgement either, since a perfectly
	// readable document must not be blamed for the caller's cancellation.
	ctx := &errAfter{Context: context.Background(), limit: 2}
	for _, m := range def.RunFile(ctx, file, ScopeFile, batch, rules) {
		t.Errorf("a cancelled scan must report nothing, got %+v", m)
	}
}

func TestCancelledScanOfPDFStopsBeforeTheSizeAck(t *testing.T) {
	// The gate before the whole-document read is silent, so it shows only where
	// a LATER gate would have spoken: under a size limit below the fixture, a
	// scan that gets past it acknowledges "maximum PDF size". Cut at the very
	// first Err() call - that gate itself - and the run stays silent, because
	// the request the ack would appear in is already dead.
	data := testkit.PDF("the password lives here")
	file := writePDFFixture(t, data)
	cfg := keywordConfig([]string{"password"})
	cfg.General.MaxPDFFileSize = int64(len(data)) - 1
	def, rules, batch := bindTestRule(t, "IsFreeOfKeywords", cfg, ScopeFile)

	found := false
	for _, m := range def.RunFile(context.Background(), file, ScopeFile, batch, rules) {
		if m.Skipped && strings.Contains(m.Content, "maximum PDF size") {
			found = true
		}
	}
	if !found {
		t.Fatal("control: a live scan must acknowledge the over-size PDF")
	}

	ctx := &errAfter{Context: context.Background(), limit: 0}
	for _, m := range def.RunFile(ctx, file, ScopeFile, batch, rules) {
		t.Errorf("a cancelled scan must not reach the size gate, got %+v", m)
	}
}
