package checks

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"maps"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// write7z writes a 7z archive of body followed by the header next. The name
// contains "b" so the test config's content rule admits it.
func write7z(t *testing.T, body, next []byte) model.File {
	t.Helper()
	start := binary.LittleEndian.AppendUint64(nil, uint64(len(body)))
	start = binary.LittleEndian.AppendUint64(start, uint64(len(next)))
	start = binary.LittleEndian.AppendUint32(start, crc32.ChecksumIEEE(next))
	out := []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(start))
	out = append(append(append(out, start...), body...), next...)
	path := filepath.Join(t.TempDir(), "bad.7z")
	testkit.WriteFile(t, path, out)
	return model.ToFile(path, "", -1, "")
}

// runOne runs the pipeline over one archive and returns its skip
// acknowledgements as "check: reason"; any other message on the archive fails
// the test.
func runOne(t *testing.T, f model.File) map[string]bool {
	t.Helper()
	cfg := testConfig(t)
	res := Run(context.Background(), &model.Logger{}, planFor(t, cfg), []model.File{f}, nil, nil)
	reasons := map[string]bool{}
	for _, m := range res.Messages {
		if m.TestName == "HasReadme" { // the package has no readme
			continue
		}
		if !m.Skipped || m.Transient {
			t.Errorf("want a cached skip, got %+v", m)
		}
		reasons[m.TestName+": "+m.Content] = true
	}
	return reasons
}

// TestRun_SevenZipPanicAcknowledged pins that a 7z the library panics on in
// OpenReader is acknowledged on both paths and the run survives. The input
// triggers an upstream parser bug; a library upgrade that fixes it needs a new one.
func TestRun_SevenZipPanicAcknowledged(t *testing.T) {
	for name, a := range map[string]struct{ body, next []byte }{
		// Files section, no streams section, one non-empty file.
		"no streams": {nil, []byte{0x01, 0x05, 0x01, 0x00, 0x00}},
	} {
		t.Run(name, func(t *testing.T) {
			got := runOne(t, write7z(t, a.body, a.next))
			// Both passes report it, each per check, in the same words: the
			// member-content check and every name check of the file-list pass.
			const reason = "Skipped: the check failed with an internal error on the archive members."
			want := map[string]bool{"IsFreeOfKeywords: " + reason: true}
			for _, name := range []string{"HasOnlyASCII", "HasNoWhiteSpace", "IsValidName", "HasFileNameSpecialChars", "IsFileNameTooLong"} {
				want[name+": "+reason] = true
			}
			if !maps.Equal(got, want) {
				t.Errorf("acknowledgements\n %v\nwant %v", got, want)
			}
		})
	}
}
