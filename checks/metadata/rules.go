package metadata

import (
	"slices"
	"strings"
	"time"
)

// checkEach fails with problem and the values pred refuses.
func checkEach(values []string, problem string, pred func(string) bool) string {
	var bad []string
	for _, v := range values {
		if !pred(v) {
			bad = append(bad, v)
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return problem + ": " + strings.Join(bad, "; ")
}

// Required fails when the field has no value. Every other condition passes a
// field without a value.
func Required() Condition {
	return func(values []string) string {
		if len(values) == 0 {
			return "required, but not set"
		}
		return ""
	}
}

func equalOrFolded(a, b string, fold bool) bool {
	return a == b || fold && strings.EqualFold(a, b)
}

// Equals fails for any value other than want.
func Equals(want string, fold bool) Condition {
	return func(values []string) string {
		return checkEach(values, `must be "`+want+`", got`, func(s string) bool { return equalOrFolded(s, want, fold) })
	}
}

// OneOf fails for any value not in allowed.
func OneOf(allowed []string, fold bool) Condition {
	quoted := make([]string, len(allowed))
	for i, a := range allowed {
		quoted[i] = `"` + a + `"`
	}
	problem := "must be one of " + strings.Join(quoted, ", ") + ", got"
	return func(values []string) string {
		return checkEach(values, problem, func(s string) bool {
			return slices.ContainsFunc(allowed, func(a string) bool { return equalOrFolded(s, a, fold) })
		})
	}
}

// Matches fails for any value match refuses.
func Matches(match func(string) bool) Condition {
	return func(values []string) string {
		return checkEach(values, "invalid format", match)
	}
}

// FirstMatches fails when match refuses the first value.
func FirstMatches(match func(string) bool) Condition {
	return func(values []string) string {
		if len(values) == 0 || match(values[0]) {
			return ""
		}
		return "invalid format of the first value: " + values[0]
	}
}

// dateLayouts are the date formats DatePassed reads.
var dateLayouts = []string{
	"2006-01-02",
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02T15:04:05.999999",
	"2006-01-02 15:04:05",
}

func parseDate(s string) (time.Time, bool) {
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// DatePassed fails for any value that is not a date, or a date in the future.
func DatePassed() Condition {
	return func(values []string) string {
		var invalid, future []string
		for _, v := range values {
			t, ok := parseDate(v)
			switch {
			case !ok:
				invalid = append(invalid, v)
			case t.After(time.Now()):
				future = append(future, v)
			}
		}
		var problems []string
		if len(invalid) > 0 {
			problems = append(problems, "not a recognized date: "+strings.Join(invalid, "; "))
		}
		if len(future) > 0 {
			problems = append(problems, "date not yet passed: "+strings.Join(future, "; "))
		}
		return strings.Join(problems, "; ")
	}
}
