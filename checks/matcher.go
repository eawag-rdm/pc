package checks

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

// fastMatcher finds a fixed set of keywords in text, ignoring case.
type fastMatcher struct {
	// patterns are lowered by bytes.ToLower, the function that lowers the
	// text, so both sides agree; no duplicates, no empty ones.
	patterns [][]byte
}

func newMatcher(patterns []string) *fastMatcher {
	fm := &fastMatcher{}
	for _, p := range patterns {
		lp := bytes.ToLower([]byte(p))
		if len(lp) > 0 && !slices.ContainsFunc(fm.patterns, func(q []byte) bool { return bytes.Equal(q, lp) }) {
			fm.patterns = append(fm.patterns, lp)
		}
	}
	return fm
}

// find returns, sorted, one quote for each pattern found: a match as it appears
// in text, the first unless a character before it changes width when lowered
// (see quote). lowerText must be bytes.ToLower(text).
func (fm *fastMatcher) find(text, lowerText []byte) []string {
	var quotes []string
	for _, lp := range fm.patterns {
		if i := bytes.Index(lowerText, lp); i >= 0 {
			quotes = append(quotes, string(quote(text, lowerText, lp, i)))
		}
	}
	slices.Sort(quotes)
	return quotes
}

// quote returns the text that lowerText[i:i+len(lp)] was lowered from. It tries
// the same offset in text first and walks the runes only when lowering changed
// a width before it.
func quote(text, lowerText, lp []byte, i int) []byte {
	j := i + len(lp)
	if j <= len(text) && utf8.RuneStart(text[i]) && (j == len(text) || utf8.RuneStart(text[j])) &&
		bytes.Equal(bytes.ToLower(text[i:j]), lp) {
		return text[i:j]
	}
	a := skipUnits(text, 0, lowerText[:i])
	b := skipUnits(text, a, lp)
	if !bytes.Equal(bytes.ToLower(text[a:b]), lp) {
		panic("optimization: lowerText is not bytes.ToLower(text)")
	}
	return text[a:b]
}

// skipUnits returns the offset past the units of text, from offset at, that
// were lowered to the runes of lowered; it decodes as bytes.ToLower does.
// (utf8.RuneCount would copy non-ASCII input.)
func skipUnits(text []byte, at int, lowered []byte) int {
	for k := 0; k < len(lowered); {
		_, w := utf8.DecodeRune(lowered[k:])
		k += w
		_, w = utf8.DecodeRune(text[at:])
		at += w
	}
	return at
}
