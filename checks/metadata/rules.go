package metadata

import (
	"regexp"
	"strings"
	"time"
)

// checkEach is the shared core for simple per-value rules (DRY).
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

// Required fails when a field has no values.
func Required() Rule {
	return Rule{Name: "Required", Fn: func(values []string) string {
		if len(values) == 0 {
			return "required, but not set"
		}
		return ""
	}}
}

// Equals fails for any value that does not equal want. Absent fields pass
// vacuously; pair with Required to also assert presence.
func Equals(want string) Rule {
	return Rule{Name: "Equals", Fn: func(values []string) string {
		return checkEach(values, "must be \""+want+"\", got", func(s string) bool {
			return s == want
		})
	}}
}

// matchRule builds a regex-backed Rule for simple per-value format checks.
func matchRule(name string, re *regexp.Regexp) Rule {
	return Rule{Name: name, Fn: func(values []string) string {
		return checkEach(values, "invalid format", re.MatchString)
	}}
}

// titleRe: a publication data package title must read "Data for: ...".
var titleRe = regexp.MustCompile(`^Data for: \S`)

// titleFormat checks the title follows "Data for: [title of paper]".
func titleFormat() Rule { return matchRule("TitleFormat", titleRe) }

// Author-format patterns, ported from the CKAN-side validator
// eaw_schema_validate_author_format.
var (
	authorInstitution  = regexp.MustCompile(`^[A-Z][a-zA-Z]+: .+$`)
	authorWithEmail    = regexp.MustCompile(`^[^,]+,\s*[^<]+\s*<[^@]+@[^>]+>$`)
	authorWithoutEmail = regexp.MustCompile(`^[^,]+,\s*.+$`)
)

// authorFormat checks the Eawag author rules: the first author is
// "Lastname, Firstname <email>" or "Abbrev: Full Name"; later authors may omit
// the email.
func authorFormat() Rule {
	return Rule{Name: "AuthorFormat", Fn: func(values []string) string {
		for i, author := range values {
			author = strings.TrimSpace(author)
			if author == "" {
				continue
			}
			if msg := checkAuthor(author, i == 0); msg != "" {
				return msg
			}
		}
		return ""
	}}
}

// checkAuthor validates one author entry; "" means valid. The cases go from
// the most specific shape (institution, colon, email) to a bare name.
func checkAuthor(author string, isFirst bool) string {
	switch {
	case authorInstitution.MatchString(author):
		return ""
	case strings.Contains(author, ":"):
		return `institution must read "Abbrev: Full Name" ` +
			`(abbreviation 2+ letters, first uppercase): ` + author
	case strings.ContainsAny(author, "<@") && !strings.Contains(author, ","):
		if isFirst {
			return `first author must be "Lastname, Firstname <email@domain>" ` +
				`or "Abbrev: Full Name": ` + author
		}
		return `author must be "Lastname, Firstname <email@domain>" ` +
			`or "Lastname, Firstname": ` + author
	case strings.ContainsAny(author, "<@"):
		if !authorWithEmail.MatchString(author) {
			return `author email invalid, use "Lastname, Firstname <email@domain>": ` + author
		}
		return ""
	case strings.Contains(author, ","):
		if authorWithoutEmail.MatchString(author) {
			if isFirst {
				return `first author must include an email: ` +
					`"Lastname, Firstname <email@domain>": ` + author
			}
			return ""
		}
		fallthrough
	// A bare name, or a comma entry that fits no pattern.
	default:
		if isFirst {
			return `first author must be "Lastname, Firstname <email@domain>" ` +
				`or "Abbrev: Full Name": ` + author
		}
		return `author must be "Lastname, Firstname" or "Abbrev: Full Name": ` + author
	}
}

// dateLayouts accepted when parsing date fields.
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

// dateExpired checks that a date field, if set, is a valid date in the past
// - e.g. an embargo that must already have ended.
func dateExpired() Rule {
	return Rule{Name: "DateExpired", Fn: func(values []string) string {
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
			problems = append(problems, "embargo not yet expired: "+strings.Join(future, "; "))
		}
		return strings.Join(problems, "; ")
	}}
}
