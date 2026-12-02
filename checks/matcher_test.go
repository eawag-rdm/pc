package checks

import (
	"bytes"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// find runs a fresh matcher for patterns over text.
func find(patterns []string, text string) []string {
	return newMatcher(patterns).find([]byte(text), bytes.ToLower([]byte(text)))
}

func TestFind(t *testing.T) {
	large := strings.Repeat("normal content ", 10000)
	tests := []struct {
		name     string
		patterns []string
		text     string
		want     []string
	}{
		{"quotes as in the text, sorted", []string{"secret", "password"}, "a PASSWORD and a Secret key", []string{"PASSWORD", "Secret"}},
		{"pattern case is ignored", []string{"Password", "SECRET"}, "a password and a secret", []string{"password", "secret"}},
		{"first match is quoted", []string{"end"}, "This text ends with END", []string{"end"}},
		{"match at the very end", []string{"end"}, "the END", []string{"END"}},
		{"substring of a word", []string{"key"}, "api_KEY", []string{"KEY"}},
		{"overlapping patterns", []string{"test", "testing"}, "Testing", []string{"Test", "Testing"}},
		{"equal lowered patterns quoted once", []string{"Password", "password"}, "PassWord", []string{"PassWord"}},
		{"empty pattern skipped", []string{"password", "", "secret"}, "secret", []string{"secret"}},
		{"no match", []string{"password", "secret"}, "a clean file", nil},
		{"empty text", []string{"password"}, "", nil},
		{"no patterns", nil, "password", nil},
		{"non-ASCII before the match", []string{"test"}, "café, then a TEST", []string{"TEST"}},
		// Invalid bytes shift the offsets so that the same offset in text
		// cuts a rune; the bytes there lower to the pattern on their own.
		{"same offset starts inside a rune", []string{"\ufffdk"}, "\xfe\xfe\xffKxé\u212A", []string{"\xffK"}},
		{"same offset ends inside a rune", []string{"k\ufffd"}, "\xfek\xff\u212A\u212A", []string{"k\xff"}},
		{"large text", []string{"secret", "password", "api_key"}, large + " SECRET data " + large + " PASSWORD here " + large, []string{"PASSWORD", "SECRET"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := find(tt.patterns, tt.text); !slices.Equal(got, tt.want) {
				t.Fatalf("Find(%q) = %q, want %q", tt.text, got, tt.want)
			}
		})
	}
}

// Lowering changes the byte length of some runes; the quote must still be the
// matched text, not a window shifted by the length difference.
func TestFind_LengthChangingLowering(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		text    string
		want    string
	}{
		{"dotted capital I shrinks", "secret", "İİİ SECRET is here", "SECRET"},
		{"dotted capital I in the match", "id", "an İD card", "İD"},
		{"capital sharp s shrinks", "secret", "ẞẞ Secret", "Secret"},
		{"capital sharp s in the match", "straße", "STRAẞE 5", "STRAẞE"},
		{"small sharp s unchanged", "straße", "Straße 5", "Straße"},
		{"Turkish dotless i", "secret", "ııı SECRET", "SECRET"},
		{"Turkish dotless i in the match", "ıd", "XID ID ıD", "ıD"},
		{"Greek final sigma is not capital sigma lowered", "λόγος", "ẞ ΛΌΓΟΣ λόγος", "λόγος"},
		{"Greek capital sigma", "ΛΌΓΟΣ", "ẞ λόγος ΛΌΓΟΣ", "ΛΌΓΟΣ"},
		{"combining characters", "secret", "e\u0301e\u0301 S\u0301ECRET SECRET", "SECRET"},
		{"Kelvin sign shrinks", "key", "\u212A\u212A the \u212AEY", "\u212AEY"},
		{"Kelvin sign before the match", "secret", "\u212A\u212A\u212A SECRET", "SECRET"},
		{"capital A with stroke grows", "secret", "ȺȺȺ SeCrEt", "SeCrEt"},
		{"invalid UTF-8 grows", "secret", "\xff\xfe\xc3 SECRET", "SECRET"},
		{"mixed ASCII", "password", "Ünïcödé text, then PassWord=1", "PassWord"},
		{"large text", "secret", strings.Repeat("İ", 700) + " SECRET", "SECRET"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := find([]string{tt.pattern}, tt.text)
			if len(got) != 1 || got[0] != tt.want {
				t.Fatalf("Find(%q) = %q, want [%q]", tt.text, got, tt.want)
			}
		})
	}
}

// referenceOccurrences is a slow reference for the occurrences of one
// pattern: every window [a, b) of whole source units, by start, whose lowered
// form is the pattern. It never maps offsets between the two copies.
func referenceOccurrences(text []byte, lowerPattern string) [][2]int {
	var occ [][2]int
	for a := 0; a < len(text); {
		var lowered []byte
		for b := a; b < len(text) && len(lowered) < len(lowerPattern); {
			_, wid := utf8.DecodeRune(text[b:])
			lowered = append(lowered, bytes.ToLower(text[b:b+wid])...)
			b += wid
			if string(lowered) == lowerPattern {
				occ = append(occ, [2]int{a, b})
			}
		}
		_, wid := utf8.DecodeRune(text[a:])
		a += wid
	}
	return occ
}

// widthChangedBefore reports whether a unit of text before offset end lowers
// to a different number of bytes.
func widthChangedBefore(text []byte, end int) bool {
	for a := 0; a < end; {
		_, wid := utf8.DecodeRune(text[a:])
		if len(bytes.ToLower(text[a:a+wid])) != wid {
			return true
		}
		a += wid
	}
	return false
}

func TestFind_MatchesReference(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	// Units that are their own lower case (ASCII is lowered byte for byte),
	// and rarer ones whose lower case differs: longer, shorter or the same
	// length, U+FFFD and invalid bytes.
	common := []string{
		"a", "S", "e", "c", "R", "t", " ", "K", "y", "ı", "I", "i", "\u0307", "ß",
		"ς", "σ", "é", "\u0301", "\ufffd", "日本", "😀",
	}
	rare := []string{
		"İ", "ẞ", "Σ", "\u212A", "\u2126", "Ⱥ", "É", "\xff", "\xc3", "\xe2\x82", "\xf0\x9f", "\U00010400",
	}
	// Units that change width when lowered, planted before half the matches.
	widthChanging := []string{"İ", "ẞ", "\u212A", "\u2126", "Ⱥ", "\xff", "\xc3"}
	patterns := []string{"secret", "key", "is", "ıs", "straße", "ⱥa", "ωσ", "\ufffd"}
	// Case variants planted verbatim, so every pattern is present in most texts.
	plants := map[string][]string{
		"secret": {"SECRET", "SeCrEt", "secret"},
		"key":    {"KEY", "\u212AEY", "kEy"},
		"is":     {"İS", "Is", "i\u0307s"},
		"ıs":     {"ıS", "ıs"},
		"straße": {"STRAẞE", "Straße"},
		"ⱥa":     {"ȺA", "ⱥa"},
		"ωσ":     {"\u2126Σ", "ΩΣ", "ωσ"},
		"\ufffd": {"\xff", "\ufffd"},
	}
	fm := newMatcher(patterns)
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 5000; iter++ {
		size := 1 + rng.Intn(60) // Find has no size-dependent path: short texts cover it
		var sb strings.Builder
		for range size {
			if rng.Intn(12) == 0 {
				if rng.Intn(2) == 0 {
					sb.WriteString(widthChanging[rng.Intn(len(widthChanging))])
				}
				p := patterns[rng.Intn(len(patterns))]
				variants := plants[p]
				sb.WriteString(variants[rng.Intn(len(variants))])
				continue
			}
			if rng.Intn(4+iter%16) == 0 {
				sb.WriteString(rare[rng.Intn(len(rare))])
				continue
			}
			sb.WriteString(common[rng.Intn(len(common))])
		}
		text := []byte(sb.String())
		lowerText := bytes.ToLower(text)
		got := fm.find(text, lowerText)
		quotes := make(map[string]string, len(got)) // lowered quote -> quote
		for _, q := range got {
			quotes[string(bytes.ToLower([]byte(q)))] = q
		}
		found := 0
		for _, lp := range fm.patterns {
			p := string(lp)
			occ := referenceOccurrences(text, p)
			if len(occ) == 0 {
				continue
			}
			found++
			// The quote is an occurrence; the first unless a unit before the
			// first changed width.
			q, ok := quotes[p]
			if !ok {
				t.Fatalf("text %q: no quote for %q in %q", text, p, got)
			}
			first := string(text[occ[0][0]:occ[0][1]])
			if !widthChangedBefore(text, occ[0][0]) && q != first {
				t.Fatalf("text %q, pattern %q: quote %q, want the first occurrence %q", text, p, q, first)
			}
			if !slices.ContainsFunc(occ, func(o [2]int) bool { return string(text[o[0]:o[1]]) == q }) {
				t.Fatalf("text %q, pattern %q: quote %q is not an occurrence", text, p, q)
			}
		}
		if len(got) != found {
			t.Fatalf("text %q: quotes %q, want one for each of %d patterns found", text, got, found)
		}
	}
}

// Matches that share a start or overlap are each quoted.
func TestFind_OverlappingMatches(t *testing.T) {
	got := find([]string{"word", "pass", "password"}, "İİ PassWord")
	if want := []string{"Pass", "PassWord", "Word"}; !slices.Equal(got, want) {
		t.Fatalf("quotes %q, want %q", got, want)
	}
}
