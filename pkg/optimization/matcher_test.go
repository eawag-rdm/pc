package optimization

import (
	"bytes"
	"slices"
	"strings"
	"sync"
	"testing"
)

// find runs a fresh matcher for patterns over text.
func find(patterns []string, text string) []string {
	return newMatcher(patterns).Find([]byte(text), bytes.ToLower([]byte(text)))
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

func TestGetMatcher_Caching(t *testing.T) {
	first := GetMatcher([]string{"password", "secret"})
	if GetMatcher([]string{"password", "secret"}) != first {
		t.Error("equal pattern lists got different matchers")
	}
	if GetMatcher([]string{"a|b"}) == GetMatcher([]string{"a", "b"}) {
		t.Error(`["a|b"] and ["a", "b"] share a matcher`)
	}
}

func TestFind_Concurrent(t *testing.T) {
	fm := GetMatcher([]string{"password", "secret", "api_key"})
	text := []byte("This contains PASSWORD and secret")
	lower := bytes.ToLower(text)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if got := fm.Find(text, lower); len(got) != 2 {
				t.Errorf("got %q, want 2 matches", got)
			}
		})
	}
	wg.Wait()
}
