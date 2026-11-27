package optimization

import (
	"bytes"
	"fmt"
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
		benchQuoteSink += len(fm.Find(text, lower))
	}
}

func BenchmarkOriginalCaseSmall(b *testing.B) {
	benchmarkOriginalCase(b, "sampling campaign text ", 200)
}
func BenchmarkOriginalCaseLargeASCII(b *testing.B) {
	benchmarkOriginalCase(b, "sampling campaign text ", 1<<20)
}
func BenchmarkOriginalCaseLargeNonASCII(b *testing.B) {
	benchmarkOriginalCase(b, "Messstation Zürich, Größe ", 1<<20)
}

// BenchmarkOriginalCaseCapitals quotes matches in 1 MiB of text full of
// capital non-ASCII letters: their lower case differs from them, so text and
// its lowered copy differ every few bytes. Turkish adds İ, whose lower case is
// shorter, so the offsets of the two copies drift apart and every quote is
// mapped by the walk. The matches sit at the start, middle or end; 64 patterns
// of which 8 match.
func BenchmarkOriginalCaseCapitals(b *testing.B) {
	fillers := []struct{ name, row string }{
		{"German", "Überlingen;ÄNDERUNG;Öffnungszeit;12.5;Größe\n"},
		{"Cyrillic", "МОСКВА;ИЗМЕНЕНИЕ;ДАННЫЕ;12.5;ПРОВЕРКА\n"},
		{"Mixed", "Station Überlingen;ÄNDERUNG des Pegels;level 12.5;ΣΤΑΘΜΟΣ\n"},
		{"Turkish", "İSTANBUL;IĞDIR;Değişiklik;12.5;ÖLÇÜM\n"},
	}
	var many []string
	for k := range 64 {
		many = append(many, fmt.Sprintf("token%02d", k))
	}
	var plantMany strings.Builder
	for k := range 8 {
		fmt.Fprintf(&plantMany, " TOKEN%02d", k)
	}
	cases := []struct {
		name     string
		patterns []string
		plant    string
		at       float64
	}{
		{"1/start", []string{"secret"}, " SECRET", 0.01},
		{"1/middle", []string{"secret"}, " SECRET", 0.5},
		{"1/end", []string{"secret"}, " SECRET", 1},
		{"64/end", many, plantMany.String(), 1},
	}
	for _, f := range fillers {
		body := strings.Repeat(f.row, (1<<20)/len(f.row)+1)
		size := 1 << 20
		for body[size]&0xC0 == 0x80 {
			size-- // end on a whole rune
		}
		body = body[:size]
		for _, c := range cases {
			b.Run(f.name+"/"+c.name, func(b *testing.B) {
				cut := int(float64(len(body)) * c.at)
				for cut < len(body) && body[cut]&0xC0 == 0x80 {
					cut++
				}
				text := []byte(body[:cut] + c.plant + body[cut:])
				lower := bytes.ToLower(text)
				fm := newMatcher(c.patterns)
				b.SetBytes(int64(len(text)))
				b.ReportAllocs()
				for b.Loop() {
					benchQuoteSink += len(fm.Find(text, lower))
				}
			})
		}
	}
}
