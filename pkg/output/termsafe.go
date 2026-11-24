package output

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// TermSafe makes s safe to print on one terminal line. It neutralises C0
// controls (U+0000-U+001F, including \n, \r, \t and ESC), DEL (U+007F), C1
// controls (U+0080-U+009F) and bytes that are not valid UTF-8, replacing each
// with a visible escape in strconv.Quote style without the quotes (\n, \x1b,
// \u009b, \xff). Everything else, quotes, backslashes and printable non-ASCII
// included, is kept. Clean input is returned unchanged without allocating.
// Bidirectional-override and zero-width characters pass through.
func TermSafe(s string) string {
	i := 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if isTermUnsafe(r, size) {
			break
		}
		i += size
	}
	if i == len(s) {
		return s
	}

	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteString(s[:i])
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case isTermUnsafe(r, size):
			q := strconv.Quote(s[i : i+size])
			b.WriteString(q[1 : len(q)-1])
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func isTermUnsafe(r rune, size int) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || (r == utf8.RuneError && size == 1)
}
