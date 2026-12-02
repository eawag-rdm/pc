package pdf

import (
	"context"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/testkit"
)

// Allocations count the parent only; extraction runs in another process.
func benchmarkReadPDF(b *testing.B, data []byte) {
	// Warm the pool outside the measurement: the first call starts a worker
	// process, which is not what any of these benchmarks is about.
	if _, _, err := Read(context.Background(), nil, data, testPDFLimits); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := Read(context.Background(), nil, data, testPDFLimits); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkPDFPages(pageCount int) []byte {
	texts := make([]string, pageCount)
	for i := range texts {
		texts[i] = strings.Repeat("benchmark page text with several words ", 20)
	}
	return testkit.PDF(texts...)
}

func BenchmarkReadPDF50Pages(b *testing.B) { benchmarkReadPDF(b, benchmarkPDFPages(50)) }
