package analysis

import "testing"

// TestRun_SevenZipHeaderTooLarge pins both acknowledgements of a 7z header
// over its limits.
func TestRun_SevenZipHeaderTooLarge(t *testing.T) {
	// FilesInfo declaring 131,073 files, one over the limit.
	next := []byte{0x01, 0x05, 0xc2, 0x01, 0x00, 0x00, 0x00}
	got := runOne(t, write7z(t, nil, next))
	for _, want := range []string{
		"Skipped name checks of archive members: 7z header exceeds the parser's limits.",
		"Skipped content scan of archive: 7z header exceeds the parser's limits.",
	} {
		if !got[want] {
			t.Errorf("missing acknowledgement %q in %v", want, got)
		}
	}
}
