package optimization

import (
	"bytes"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// FastMatcher finds a fixed set of keywords in text, ignoring case.
type FastMatcher struct {
	// patterns are lowered by bytes.ToLower, the function that lowers the
	// text, so both sides agree; no duplicates, no empty ones.
	patterns [][]byte
}

func newMatcher(patterns []string) *FastMatcher {
	fm := &FastMatcher{}
	for _, p := range patterns {
		lp := bytes.ToLower([]byte(p))
		if len(lp) > 0 && !slices.ContainsFunc(fm.patterns, func(q []byte) bool { return bytes.Equal(q, lp) }) {
			fm.patterns = append(fm.patterns, lp)
		}
	}
	return fm
}

// Find returns, sorted, one quote for each pattern found: a match as it
// appears in text, the first unless a character before it changes width when
// lowered (see quote). lowerText MUST be bytes.ToLower(text); callers lower the
// text once and share it between matchers.
func (fm *FastMatcher) Find(text, lowerText []byte) []string {
	var quotes []string
	for _, lp := range fm.patterns {
		if i := bytes.Index(lowerText, lp); i >= 0 {
			quotes = append(quotes, string(quote(text, lowerText, lp, i)))
		}
	}
	slices.Sort(quotes)
	return quotes
}

// quote returns the text that lowerText[i:i+len(lp)] was lowered from.
//
// bytes.ToLower lowers each unit of text (a rune or an invalid byte) to
// exactly one rune, so the match is the units of text that follow those
// lowered to lowerText[:i], one per rune of lp. Walking them costs O(i), so the
// same offset is tried first: if text[i:j] starts and ends at a rune start it
// is whole units, and if it also lowers to lp it is an occurrence. It is the
// first one unless a unit before that lowers to a different width (İ, the
// Kelvin sign, invalid bytes): up to there the offsets of text and lowerText
// agree. If the try fails, the units are walked.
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

var (
	cacheMu sync.Mutex
	cache   = make(map[string]*FastMatcher)
)

// GetMatcher returns the matcher for patterns, built once per pattern list, so
// equal lists share one pointer. The cache is unbounded by design: lists come
// from the config. The key is NUL-joined; "|" collided ["a|b"] with ["a", "b"].
func GetMatcher(patterns []string) *FastMatcher {
	key := strings.Join(patterns, "\x00")
	cacheMu.Lock()
	defer cacheMu.Unlock()
	fm, ok := cache[key]
	if !ok {
		fm = newMatcher(patterns)
		cache[key] = fm
	}
	return fm
}
