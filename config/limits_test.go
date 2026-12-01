package config

import (
	"fmt"
	"strings"
	"testing"
)

// TestMaxMemoryValidation pins the floor of maxMemory and that one PDF must
// fit the pool the run will have: all of maxMemory, or 3/4 of it when an
// enabled secrets rule takes its temporary space.
func TestMaxMemoryValidation(t *testing.T) {
	const mem = 64 << 20
	pdfText := int64(3 * defaultMaxPDFPages << 20) // PDFNeed beside the file
	secrets := "[[rule]]\nname = \"s\"\ncheck = \"IsFreeOfSecrets\"\n"
	tooSmall := "[general] maxMemory (67108864 bytes) is too small for maxPDFFileSize and maxPDFPages: one PDF needs up to %d bytes, the memory pool has %d"
	for _, tc := range []struct {
		name, toml, want string
	}{
		{"floor", "maxMemory = 67108863\n", "[general] maxMemory must be at least 67108864 bytes (64 MiB), got 67108863"},
		{"at the floor", "maxMemory = 67108864\n", ""},
		{"PDF one byte over", fmt.Sprintf("maxMemory = %d\nmaxPDFFileSize = %d\n", mem, mem-pdfText+1), fmt.Sprintf(tooSmall, mem+1, mem)},
		{"secrets: one byte over", fmt.Sprintf("maxMemory = %d\nmaxPDFFileSize = %d\n%s", mem, mem*3/4-pdfText+1, secrets), fmt.Sprintf(tooSmall, mem*3/4+1, mem*3/4)},
		{"pages overflow", "maxPDFPages = 4611686018427387904\n", "[general] maxPDFPages (4611686018427387904) is too large"},
		{"disabled secrets rule takes nothing", fmt.Sprintf("maxMemory = %d\nmaxPDFFileSize = %d\n%senabled = false\n", mem, mem-pdfText, secrets), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig(createTempConfigFile(t, "[general]\n"+tc.toml))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want a load, got %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("want an error containing %q, got %v", tc.want, err)
			}
		})
	}
}
