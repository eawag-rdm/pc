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

// TestRun_SevenZipDictionaryLimit pins that both archive passes cap 7z
// dictionaries at the configured total archive memory: the encoded header's
// LZMA coder declares 1 GiB.
func TestRun_SevenZipDictionaryLimit(t *testing.T) {
	next := []byte{
		0x17,                         // EncodedHeader
		0x06, 0x00, 0x01, 0x09, 0x10, // PackInfo: at 0, one stream of 16 bytes
		0x00, 0x07, 0x0b, 0x01, 0x00, 0x01, // End, UnpackInfo, Folder: one folder, not external, one coder
		0x23, 0x03, 0x01, 0x01, 0x05, 0x5d, 0x00, 0x00, 0x00, 0x40, // LZMA, 1 GiB dictionary
		0x0c, 0x40, 0x00, 0x00, // CodersUnpackSize 64, End, End
	}
	got := runOne(t, write7z(t, make([]byte, 16), next))
	for _, want := range []string{
		"Skipped name checks of archive members: 7z dictionary exceeds the total archive memory limit (104857600 bytes).",
		"Skipped content scan of archive: 7z dictionary exceeds the total archive memory limit (104857600 bytes).",
	} {
		if !got[want] {
			t.Errorf("missing acknowledgement %q in %v", want, got)
		}
	}
}
