package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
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

// TestParseGeneralLimitKeys pins the [general] count and size keys alike: a
// configured value is kept, a missing one or 0 takes the default, and a
// negative or wrongly typed value fails the load naming the key.
func TestParseGeneralLimitKeys(t *testing.T) {
	for _, tc := range []struct {
		key   string
		value int64
		def   int64
		get   func(*GeneralConfig) int64
	}{
		{"maxFileSize", 99, defaultMaxFileSize,
			func(g *GeneralConfig) int64 { return g.Limits().MaxFileSize }},
		{"maxUnpackedSize", 3 << 30, defaultMaxUnpackedSize,
			func(g *GeneralConfig) int64 { return g.Limits().MaxUnpackedSize }},
		{"maxMemory", 128 << 20, defaultMaxMemory,
			func(g *GeneralConfig) int64 { return g.Limits().MaxMemory }},
		{"maxArchiveMemberCount", 250, defaultMaxArchiveMemberCount,
			func(g *GeneralConfig) int64 { return int64(g.Limits().MaxArchiveMemberCount) }},
		{"maxPDFPages", 42, defaultMaxPDFPages,
			func(g *GeneralConfig) int64 { return int64(g.Limits().MaxPDFPages) }},
		{"maxPDFFileSize", 1234567, defaultMaxPDFFileSize,
			func(g *GeneralConfig) int64 { return g.Limits().MaxPDFFileSize }},
		{"maxCores", 2, defaultMaxCores,
			func(g *GeneralConfig) int64 { return int64(g.EffectiveMaxCores()) }},
		{"maxSizeZip", 7, defaultMaxSizeZip, func(g *GeneralConfig) int64 { return g.Limits().MaxSizeZip }},
		{"maxSize7z", 7, defaultMaxSize7z, func(g *GeneralConfig) int64 { return g.Limits().MaxSize7z }},
		{"maxSizeTar", 7, defaultMaxSizeTar, func(g *GeneralConfig) int64 { return g.Limits().MaxSizeTar }},
		{"maxSizeTarGz", 7, defaultMaxSizeTarGz, func(g *GeneralConfig) int64 { return g.Limits().MaxSizeTarGz }},
	} {
		t.Run(tc.key, func(t *testing.T) {
			load := func(line string) (*Config, error) {
				return parseConfig(createTempConfigFile(t, "[general]\n"+line+"\n"))
			}
			for line, want := range map[string]int64{
				fmt.Sprintf("%s = %d", tc.key, tc.value): tc.value,
				"":                                       tc.def,
				tc.key + " = 0":                          tc.def,
			} {
				cfg, err := load(line)
				if assert.NoError(t, err, line) {
					assert.Equal(t, want, tc.get(cfg.General), line)
				}
			}
			for _, bad := range []string{tc.key + " = -1", tc.key + ` = "5"`} {
				_, err := load(bad)
				if assert.Error(t, err, bad) {
					assert.Contains(t, err.Error(), tc.key)
				}
			}
			assert.Equal(t, tc.def, tc.get(&GeneralConfig{}), "zero means the default")
		})
	}
}

// TestLimitsDefaultEveryField: every field of Limits gets its default when
// [general] holds 0 or a negative value, so a limit added later cannot miss
// one and silently fail closed.
func TestLimitsDefaultEveryField(t *testing.T) {
	for _, v := range []int64{0, -1} {
		var g GeneralConfig
		gv := reflect.ValueOf(&g).Elem()
		for i := range gv.NumField() {
			if f := gv.Field(i); f.CanInt() {
				f.SetInt(v)
			}
		}
		lv := reflect.ValueOf(g.Limits())
		for i := range lv.NumField() {
			if got := lv.Field(i).Int(); got <= 0 {
				t.Errorf("[general] set to %d: Limits.%s = %d, want its default", v, lv.Type().Field(i).Name, got)
			}
		}
	}
}
