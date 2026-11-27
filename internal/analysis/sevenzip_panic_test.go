package analysis

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/internal/testkit"
	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// write7z writes a 7z archive of body followed by the header next. The name
// contains "b" so the test config's content rule admits it.
func write7z(t *testing.T, body, next []byte) structs.File {
	t.Helper()
	start := binary.LittleEndian.AppendUint64(nil, uint64(len(body)))
	start = binary.LittleEndian.AppendUint64(start, uint64(len(next)))
	start = binary.LittleEndian.AppendUint32(start, crc32.ChecksumIEEE(next))
	out := []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(start))
	out = append(append(append(out, start...), body...), next...)
	path := filepath.Join(t.TempDir(), "bad.7z")
	testkit.WriteFile(t, path, out)
	return structs.ToFile(path, "", -1, "")
}

// runOne runs the pipeline over one archive and returns the reasons of its
// skip acknowledgements; any other message on the archive fails the test.
func runOne(t *testing.T, f structs.File) map[string]bool {
	t.Helper()
	cfg := testConfig(t)
	res := Run(context.Background(), &output.Logger{}, cfg, planFor(t, cfg), []structs.File{f}, nil, nil)
	reasons := map[string]bool{}
	for _, m := range res.Messages {
		if m.TestName == "HasReadme" { // the package has no readme
			continue
		}
		if !m.Skipped || m.Transient {
			t.Errorf("want a cached skip, got %+v", m)
		}
		reasons[m.Content] = true
	}
	return reasons
}

// TestRun_SevenZipPanicAcknowledged pins that a 7z the library panics on in
// OpenReader is acknowledged on both paths and the run survives. Both inputs
// trigger upstream parser bugs; a library upgrade that fixes them needs new ones.
func TestRun_SevenZipPanicAcknowledged(t *testing.T) {
	for name, a := range map[string]struct{ body, next []byte }{
		// Files section, no streams section, one non-empty file.
		"no streams": {nil, []byte{0x01, 0x05, 0x01, 0x00, 0x00}},
		// Substreams without CRCs: the digest index is out of range.
		"no digest": {[]byte{'x'}, []byte{0x01, 0x04,
			0x06, 0x00, 0x01, 0x09, 0x01, 0x00,
			0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0c, 0x01, 0x00,
			0x08, 0x00,
			0x00,
			0x05, 0x01, 0x00, 0x00}},
	} {
		t.Run(name, func(t *testing.T) {
			got := runOne(t, write7z(t, a.body, a.next))
			for _, want := range []string{
				"Skipped: the check failed with an internal error on the archive members.",
				"Skipped: the check failed with an internal error.",
			} {
				if !got[want] {
					t.Errorf("missing acknowledgement %q in %v", want, got)
				}
			}
		})
	}
}
