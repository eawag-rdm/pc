package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestMaxMemoryValidation(t *testing.T) {
	need := (&GeneralConfig{}).Limits().PDFNeed(defaultMaxPDFFileSize) // default PDF limits
	secrets := "[[rule]]\nname = \"s\"\ncheck = \"IsFreeOfSecrets\"\n"
	for _, tc := range []struct {
		name, toml, want string
	}{
		{"one byte under the PDF need", fmt.Sprintf("maxMemory = %d\n", need-1),
			fmt.Sprintf("[general] maxMemory (%d bytes) is too small for maxPDFFileSize and maxPDFPages: one PDF and its PDF worker need up to %d bytes, the memory pool has %d", need-1, need, need-1)},
		{"at the PDF need", fmt.Sprintf("maxMemory = %d\n", need), ""},
		{"secrets rule: a quarter is taken off", fmt.Sprintf("maxMemory = %d\n%s", need, secrets), fmt.Sprintf("the memory pool has %d", need-need/4)},
		{"secrets rule: a third more loads", fmt.Sprintf("maxMemory = %d\n%s", 4*(need/3+1), secrets), ""},
		{"disabled secrets rule takes nothing", fmt.Sprintf("maxMemory = %d\n%senabled = false\n", need, secrets), ""},
		{"too many pages", "maxPDFPages = 2000\n", "[general] maxPDFPages (2000) is too large for the memory pool (1073741824 bytes)"},
		{"huge maxPDFFileSize", "maxPDFFileSize = 9223372036854775807\n", "one PDF and its PDF worker need up to 9223372036854775807 bytes"},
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
