package checks

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/parsers"
)

var invalidFileNameChars [256]bool

func init() {
	// Control chars (0x00–0x1F)
	for c := byte(0); c < 32; c++ {
		invalidFileNameChars[c] = true
	}
	// Your full set of special chars:
	//  ~ ! @ # $ % ^ & * ( ) ` ; < > ? , [ ] { } ' "
	for _, c := range []byte{
		'~', '!', '@', '#', '$', '%', '^', '&', '*',
		'(', ')', '`', ';', '<', '>', '?', ',',
		'[', ']', '{', '}', '\'', '"',
	} {
		invalidFileNameChars[c] = true
	}
}

// hasSpecialChars returns a non-empty slice if file.Name contains
// any invalid/special characters.
func hasSpecialChars(file model.File) []model.Message {
	for i := 0; i < len(file.Name); i++ {
		if invalidFileNameChars[file.Name[i]] {
			return []model.Message{model.NewFinding(file, fmt.Sprintf("File name contains invalid character: %q", file.Name[i]))}
		}
	}
	return []model.Message{}
}

// nameTooLong measures the last path component of file.Name, cut at the
// last separator of either kind.
func nameTooLong(file model.File, maxLength int) []model.Message {
	name := folderName(file.Name)
	if len(name[strings.LastIndexAny(name, "/\\")+1:]) > maxLength {
		return []model.Message{model.NewFinding(file, "File name is too long.")}
	}
	return []model.Message{}
}

// folderName drops a folder member's one trailing separator, "/" or "\" (a
// zip made on Windows), so that a name check reads the folder's own name
// instead of the empty text after it.
func folderName(name string) string {
	if n := len(name); n > 0 && (name[n-1] == '/' || name[n-1] == '\\') {
		return name[:n-1]
	}
	return name
}

// defaultMaxFileNameLength is the name-length limit, in bytes, of a rule that
// sets no maxLength.
const defaultMaxFileNameLength = 64

// bindFileNameTooLong binds the name-length rule; a rule without a limit takes the default.
func bindFileNameTooLong(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	sets, err := ruleSets(spec, "maxLength")
	if err != nil {
		return nil, err
	}
	if len(sets) > 1 {
		return nil, fmt.Errorf("check %q takes one parameter set", spec.Check)
	}
	maxLength := defaultMaxFileNameLength
	if len(sets) == 1 {
		if v, present := sets[0]["maxLength"]; present {
			n, isInt := v.(int64)
			if !isInt || n <= 0 || n > math.MaxInt {
				return nil, fmt.Errorf("%q has the wrong type or an invalid value (%#v)", "maxLength", v)
			}
			maxLength = int(n)
		}
	}
	return &BoundRule{
		Rules: []string{spec.Name},
		units: []unit{{
			scan: func(_ context.Context, file model.File, _, _ [][]byte) []model.Message {
				return nameTooLong(file, maxLength)
			},
			// Two rules with the same limit are one scan.
			key: unitKeyOf(maxLength),
		}},
	}, nil
}

func hasOnlyASCII(file model.File) []model.Message {
	var nonASCII string
	for _, r := range file.Name {
		if r > unicode.MaxASCII {
			nonASCII += string(r)
		}
	}
	if nonASCII != "" {
		return []model.Message{model.NewFinding(file, "File name contains non-ASCII character: "+nonASCII)}
	}
	return []model.Message{}
}

// Return true if c is a space character; otherwise, return false.
func hasNoWhiteSpace(file model.File) []model.Message {
	for i := 0; i < len(file.Name); i++ {
		if file.Name[i] == ' ' {
			return []model.Message{model.NewFinding(file, "File name contains spaces.")}
		}
	}
	return []model.Message{}
}

// bindValidName binds one name rule: one unit per parameter set of disallowed names.
func bindValidName(spec config.RuleSpec, _ *config.GeneralConfig) (*BoundRule, error) {
	sets, err := ruleSets(spec, "disallowed_names")
	if err != nil {
		return nil, err
	}
	units := make([]unit, 0, len(sets))
	var junkNames []string
	for i, set := range sets {
		disallowed, err := stringList(set, "disallowed_names", i)
		if err != nil {
			return nil, err
		}
		if slices.Contains(disallowed, "") {
			return nil, fmt.Errorf("parameter set %d: %q holds an empty name, which every file and folder name ends with", i+1, "disallowed_names")
		}
		junkNames = append(junkNames, disallowed...)
		units = append(units, unit{
			scan: func(_ context.Context, file model.File, _, _ [][]byte) []model.Message {
				return isValidNameCore(file, disallowed)
			},
			// The list is quoted as the key: a bare separator would spell ["a,b"] and ["a", "b"] alike.
			key: unitKeyOf(fmt.Sprintf("%q", disallowed)),
		})
	}
	rule := &BoundRule{Rules: []string{spec.Name}, units: units}
	if junkNames != nil {
		rule.junk = func(folder string) bool { return disallowedName(ownName(folder), junkNames) }
	}
	return rule, nil
}

// isValidNameCore judges a file or a folder by its own name, the last element
// of its path; the folders above it are the junk test's (junk.go).
func isValidNameCore(file model.File, invalidFileNames []string) []model.Message {
	name := ownName(file.Name)
	if file.IsDir || len(folderName(file.Name)) < len(file.Name) {
		if !disallowedName(name, invalidFileNames) {
			return nil
		}
		return []model.Message{model.NewFinding(file, "Folder has an invalid name: "+file.Name+". Its contents were not checked.")}
	}
	var messages []model.Message
	for _, invalidFileName := range invalidFileNames {
		// Check 'exact' match, then the suffix; both ignore case
		if strings.EqualFold(name, invalidFileName) {
			messages = append(messages, model.NewFinding(file, "File or Folder has an invalid name: "+file.Name))
		} else if parsers.HasSuffixFold(name, invalidFileName) {
			messages = append(messages, model.NewFinding(file, "File has an invalid suffix: "+file.Name))
		}
	}
	return messages
}

// ownName is the last element of a file's or folder's name, the folder's one
// trailing separator aside. Both "/" and "\" separate: an archive written on
// Windows may use "\".
func ownName(name string) string {
	name = folderName(name)
	return name[strings.LastIndexAny(name, `/\`)+1:]
}

// disallowedName reports whether name equals or ends with one of the
// disallowed names, ignoring case.
func disallowedName(name string, disallowed []string) bool {
	for _, d := range disallowed {
		if parsers.HasSuffixFold(name, d) {
			return true // equal is the suffix of the whole name
		}
	}
	return false
}
