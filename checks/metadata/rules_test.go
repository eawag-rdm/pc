package metadata

import (
	"regexp"
	"testing"
)

func TestConditions(t *testing.T) {
	title := regexp.MustCompile(`^Data for: \S`).MatchString
	cases := []struct {
		name       string
		test       Condition
		pass, fail []string
		problem    string
	}{
		{"required", Required(), []string{"x"}, nil, "required, but not set"},
		{"equals", Equals("public", false), []string{"public"}, []string{"public", "private"}, `must be "public", got: private`},
		{"equals, ignoreCase", Equals("public", true), []string{"Public", "PUBLIC"}, []string{"private"}, `must be "public", got: private`},
		{"one_of, ignoreCase", OneOf([]string{"a", "b"}, true), []string{"B", "a"}, []string{"c"}, `must be one of "a", "b", got: c`},
		{"one_of", OneOf([]string{"a", "b"}, false), []string{"b", "a"}, []string{"c", "a", "d"}, `must be one of "a", "b", got: c; d`},
		{"matches", Matches(title), []string{"Data for: x"}, []string{"Data for: x", "Report"}, "invalid format: Report"},
		{"first_matches", FirstMatches(title), []string{"Data for: x", "Report"}, []string{"Report", "Data for: x"}, "invalid format of the first value: Report"},
		{"date_passed", DatePassed(), []string{"2000-01-01", "2001-02-03T04:05:06Z"}, []string{"2999-01-01", "soon"}, "not a recognized date: soon; date not yet passed: 2999-01-01"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.test(tc.pass); got != "" {
				t.Errorf("%q fails: %q", tc.pass, got)
			}
			if got := tc.test(tc.fail); got != tc.problem {
				t.Errorf("%q gives %q, want %q", tc.fail, got, tc.problem)
			}
			if got := tc.test(nil); tc.name != "required" && got != "" {
				t.Errorf("a field without a value fails: %q", got)
			}
		})
	}
}
