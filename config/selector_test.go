package config

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

func mustCompile(t *testing.T, spec SelectorSpec) Selector {
	t.Helper()
	sel, err := CompileSelector(spec)
	if err != nil {
		t.Fatalf("Compile(%+v) failed: %v", spec, err)
	}
	return sel
}

func matches(sel *Selector, subject string) bool {
	var sc Scratch
	sc.Set(subject)
	return sel.MatchScratch(&sc)
}

func TestSelectorCompileErrors(t *testing.T) {
	_, err := CompileSelector(SelectorSpec{
		Rule:    "credentials",
		Subject: "basename",
		// "a\xffb" is the one bad pattern no metacharacter spells.
		Include: []string{"(", `\.log`, "[a-", "a\xffb"},
		Exclude: []string{"ok", "*bad"},
	})
	if err == nil {
		t.Fatal("expected a compile error")
	}

	msg := err.Error()
	for _, want := range []string{`"credentials"`, `"basename"`, `"("`, `"[a-"`, `"a\xffb"`, `"*bad"`, "include", "exclude", "subject"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not mention %s", msg, want)
		}
	}
	if strings.Contains(msg, `"ok"`) || strings.Contains(msg, `\.log`) {
		t.Errorf("error %q blames a valid pattern", msg)
	}
	_, err = CompileSelector(SelectorSpec{Rule: "solo", Exclude: []string{"("}})
	if err == nil || !strings.Contains(err.Error(), `"solo"`) {
		t.Errorf("single-fault error = %v, want it to name the rule", err)
	}

	sel, err := CompileSelector(SelectorSpec{Rule: "bad", Include: []string{"("}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if !sel.Unfiltered() {
		t.Error("failed Compile returned a non-zero Selector")
	}
}

func TestSelectorEmptyPatternRejected(t *testing.T) {
	for _, spec := range []SelectorSpec{
		{Rule: "r", Include: []string{""}},
		{Rule: "r", Exclude: []string{""}},
		{Rule: "r", Include: []string{"(?:)"}},
		{Rule: "r", Include: []string{"()"}},
	} {
		_, err := CompileSelector(spec)
		if err == nil || !strings.Contains(err.Error(), errEmptyPattern.Error()) {
			t.Errorf("Compile(%+v) = %v, want %q", spec, err, errEmptyPattern)
		}
	}

	for _, p := range []string{"a*", "a?", `.*\.log$`} {
		if _, err := CompileSelector(SelectorSpec{Rule: "r", Include: []string{p}}); err != nil {
			t.Errorf("Compile(%q) = %v, want it accepted", p, err)
		}
	}
}

func TestCompilePatternLiteralIgnoresCase(t *testing.T) {
	match, err := CompilePattern("read", true)
	if err != nil {
		t.Fatal(err)
	}
	if !match("README.md") || match("notes.txt") {
		t.Errorf(`"read" with ignoreCase: README.md %v, notes.txt %v; want true, false`, match("README.md"), match("notes.txt"))
	}
}

func TestSelectorSubjects(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Subject
	}{
		{"", SubjectName},
		{"name", SubjectName},
		{"path", SubjectPath},
	} {
		sel := mustCompile(t, SelectorSpec{Rule: "r", Subject: tc.in})
		if got := sel.Subject(); got != tc.want {
			t.Errorf("Subject(%q) = %v, want %v", tc.in, got, tc.want)
		}
		got, err := ParseSubject(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseSubject(%q) = %v, %v", tc.in, got, err)
		}
		if s := tc.want.String(); tc.in != "" && s != tc.in {
			t.Errorf("Subject(%q).String() = %q", tc.in, s)
		}
	}

	if _, err := ParseSubject("relpath"); !errors.Is(err, errUnknownSubject) {
		t.Errorf("ParseSubject(%q) error = %v, want errUnknownSubject", "relpath", err)
	}
}

func TestSelectorExcludeWins(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    SelectorSpec
		subject string
		want    bool
	}{
		{"both match, exclude wins", SelectorSpec{Include: []string{`\.csv$`}, Exclude: []string{"^raw_"}}, "raw_data.csv", false},
		{"include only", SelectorSpec{Include: []string{`\.csv$`}, Exclude: []string{"^raw_"}}, "clean_data.csv", true},
		{"neither", SelectorSpec{Include: []string{`\.csv$`}, Exclude: []string{"^raw_"}}, "notes.txt", false},
		{"empty include admits", SelectorSpec{Exclude: []string{"^raw_"}}, "notes.txt", true},
		{"empty selector admits", SelectorSpec{}, "anything", true},
		{"folded exclude wins", SelectorSpec{IgnoreCase: true, Include: []string{"data"}, Exclude: []string{"RAW"}}, "Raw_Data.csv", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.spec.Rule = "r"
			sel := mustCompile(t, tc.spec)
			var sc Scratch
			sc.Set(tc.subject)
			if got := sel.MatchScratch(&sc); got != tc.want {
				t.Errorf("MatchScratch(%q) = %v, want %v", tc.subject, got, tc.want)
			}
		})
	}

	var zero Selector
	if !matches(&zero, "anything") || !zero.Unfiltered() {
		t.Error("zero Selector should admit everything and report Unfiltered")
	}
}

// equivalenceSpecs covers pure literals, literals with a metachar tail, anchored
// patterns, inline case flags and case variants; `\Qa(b` under ignoreCase must
// compile (the "(?i:...)" group form would swallow the ")").
var equivalenceSpecs = []SelectorSpec{
	{Include: []string{"temp", `\.log`}},
	{Include: []string{"temp", `\.log`}, IgnoreCase: true},
	{Include: []string{`.*\.log$`, "temp.*"}},
	{Include: []string{`.*\.log$`, "temp.*"}, IgnoreCase: true},
	{Include: []string{"^foo$"}},
	{Include: []string{"^foo$"}, IgnoreCase: true},
	{Include: []string{"foo$", "^docs/"}},
	{Include: []string{"TEMP"}},
	{Include: []string{"TEMP"}, IgnoreCase: true},
	{Include: []string{"a|b"}},
	{Include: []string{"日本"}},
	{Include: []string{"日本"}, IgnoreCase: true},
	{Include: []string{"Ä"}, IgnoreCase: true},
	{Include: []string{"test"}, IgnoreCase: true},
	{Include: []string{"k"}, IgnoreCase: true},
	{Include: []string{"AZ"}, IgnoreCase: true}, // both ends of the ASCII fold
	{Include: []string{"(?-i:foo)"}, IgnoreCase: true},
	{Include: []string{"(?i)foo"}},
	{Include: []string{`data/raw\.txt`}, Subject: "path"},
	{Exclude: []string{"temp"}},
	{Include: []string{".*"}, Exclude: []string{"TEMP"}, IgnoreCase: true},
	{Include: []string{"data"}, Exclude: []string{`\.log`}},
	{Include: []string{`\Qa(b`}, IgnoreCase: true},
}

var equivalenceSubjects = []string{
	"", "temp.log", "TEMP.LOG", "Temp.Log", "temp", "log", ".log",
	"docs/readme.md", "x/docs/y.txt", "data/raw.txt", "DATA/RAW.TXT",
	"foo", "FOO", "xfooy", "a", "b", "c",
	"日本語.txt", "にほん.txt", "MÜLLER.TXT", "müller.txt", "Ärger.csv", "ärger.csv",
	"café_temp.log", "CAFÉ_TEMP.LOG",
	"teſt.csv", "teſt.txt", "K.txt", "k.txt", "\u212A.txt", "\u212A_TEMP.log",
	"az.txt", "AZ.TXT", "XA(BY",
}

// refSelector is the pure regex-engine reading of a SelectorSpec: no literal fast path,
// no scratch. It defines the semantics the fast path must reproduce exactly.
type refSelector struct {
	include, exclude []*regexp.Regexp
}

func newRefSelector(t *testing.T, spec SelectorSpec) refSelector {
	t.Helper()
	compile := func(list []string) []*regexp.Regexp {
		out := make([]*regexp.Regexp, 0, len(list))
		for _, p := range list {
			if spec.IgnoreCase {
				p = "(?i)" + p
			}
			re, err := regexp.Compile(p)
			if err != nil {
				t.Fatalf("reference compile %q: %v", p, err)
			}
			out = append(out, re)
		}
		return out
	}
	return refSelector{include: compile(spec.Include), exclude: compile(spec.Exclude)}
}

func (r refSelector) match(subject string) bool {
	for _, re := range r.exclude {
		if re.MatchString(subject) {
			return false
		}
	}
	if len(r.include) == 0 {
		return true
	}
	for _, re := range r.include {
		if re.MatchString(subject) {
			return true
		}
	}
	return false
}

func TestSelectorLiteralFastPathEquivalence(t *testing.T) {
	var sc Scratch // reused across subjects, as a real caller does
	for _, spec := range equivalenceSpecs {
		spec.Rule = "r"
		sel := mustCompile(t, spec)
		ref := newRefSelector(t, spec)
		for _, subject := range equivalenceSubjects {
			want := ref.match(subject)
			sc.Set(subject)
			if got := sel.MatchScratch(&sc); got != want {
				t.Errorf("%+v MatchScratch(%q) = %v, regex engine says %v", spec, subject, got, want)
			}
		}
	}
}

func TestSelectorUnionLiterals(t *testing.T) {
	sel := mustCompile(t, SelectorSpec{Rule: "r", Include: []string{"temp", `\.log`}, Exclude: []string{"raw"}})
	if lits, ok := sel.UnionLiterals(); !ok || !slices.Equal(lits, []string{"temp", ".log"}) {
		t.Fatalf("UnionLiterals() = %q, %v; want [temp .log], true", lits, ok)
	}

	for _, tc := range []struct {
		name string
		spec SelectorSpec
	}{
		{"ignoreCase", SelectorSpec{IgnoreCase: true, Include: []string{"temp"}}},
		{"regex include", SelectorSpec{Include: []string{"temp", `.*\.log$`}}},
		{"anchored include", SelectorSpec{Include: []string{"^temp"}}},
		{"empty include", SelectorSpec{Exclude: []string{"temp"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.spec.Rule = "r"
			sel := mustCompile(t, tc.spec)
			if lits, ok := sel.UnionLiterals(); ok || lits != nil {
				t.Errorf("UnionLiterals() = %q, %v; want nil, false", lits, ok)
			}
		})
	}
}

func TestSelectorStatelessConcurrent(t *testing.T) {
	spec := SelectorSpec{
		Rule:       "shared",
		IgnoreCase: true,
		Include:    []string{"temp", `\.log`, `.*\.csv$`},
		Exclude:    []string{"raw", "^skip/"},
	}
	sel := mustCompile(t, spec)
	ref := newRefSelector(t, spec)

	subjects := equivalenceSubjects
	want := make([]bool, len(subjects))
	for i, s := range subjects {
		want[i] = ref.match(s)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			var sc Scratch // per-goroutine, the Selector owns none
			for range 200 {
				for i, s := range subjects {
					sc.Set(s)
					if got := sel.MatchScratch(&sc); got != want[i] {
						t.Errorf("MatchScratch(%q) = %v, want %v", s, got, want[i])
						return
					}
				}
			}
		})
	}
	wg.Wait()
}
