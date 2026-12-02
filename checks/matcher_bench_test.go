package checks

import (
	"bytes"
	"strings"
	"testing"
)

var benchQuoteSink int

// benchmarkOriginalCase quotes three keywords planted at the end of text, so
// the quote's offset mapping walks the whole text.
func benchmarkOriginalCase(b *testing.B, filler string, size int) {
	fm := newMatcher([]string{"password", "secret", "api_key"})
	text := []byte(strings.Repeat(filler, size/len(filler)+1)[:size] + " PassWord SECRET Api_Key")
	lower := bytes.ToLower(text)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for b.Loop() {
		benchQuoteSink += len(fm.find(text, lower))
	}
}

func BenchmarkOriginalCaseLargeASCII(b *testing.B) {
	benchmarkOriginalCase(b, "sampling campaign text ", 1<<20)
}
