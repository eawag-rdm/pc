package plain

import (
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/internal/outputtest"
)

// The plain output as it is today, pinned before it is rebuilt on the output
// model. Rewrite the golden with
// `go test ./pkg/output/plain -run TestPlainGolden -update`.

// plainNotes name today's known flaws where the golden shows them.
var plainNotes = []outputtest.Note{
	{Contains: "❌ Found",
		Text: "\"files\" counts merged display names, plus 1 for the repository and 1 for metadata; the same count is \"Files with issues\" below."},
	{Contains: "📄 data.zip (2 issues)",
		Text: "a/data.zip and b/data.zip are one block."},
	{Contains: "📄 data.zip > readme.txt (2 issues)",
		Text: "the readme.txt members of a/data.zip and b/data.zip are one block."},
	{Contains: "📄 notes.txt (3 issues)",
		Text: "a/notes.txt and b/notes.txt are one block."},
	{Contains: "📄 results.csv (2 issues)",
		Text: "two CKAN resources named results.csv are one block."},
	{After: "Skipped files", Contains: "• repository [IsFreeOfKeywords]",
		Text: "the file named repository and the repository are both listed as \"repository\"."},
}

// TestPlainGolden pins the plain output for the fixture. The file blocks, the
// check groups inside each, and the issue-type lines come out in map order
// today, so they are sorted before the comparison; every other line is
// compared in place.
func TestPlainGolden(t *testing.T) {
	f := outputtest.Build()
	out := NewPlainFormatter().FormatResults("/scan", f.Messages, f.TotalFiles(), f.Diagnostics)
	outputtest.Golden(t, "testdata/report.golden", canonicalPlain(out), plainNotes)
}

// canonicalPlain sorts the map-ordered parts of the plain output: the "📄"
// paragraphs among themselves, the check groups ("  • " plus its "    - "
// lines) inside each, and the bullets under "Issue types:".
func canonicalPlain(out string) string {
	paras := strings.Split(out, "\n\n")
	for i := 0; i < len(paras); {
		if !strings.HasPrefix(paras[i], "📄 ") {
			if strings.HasPrefix(paras[i], "Issue types:\n") {
				lines := strings.Split(paras[i], "\n")
				slices.Sort(lines[1:])
				paras[i] = strings.Join(lines, "\n")
			}
			i++
			continue
		}
		j := i
		for j < len(paras) && strings.HasPrefix(paras[j], "📄 ") {
			paras[j] = sortGroups(paras[j])
			j++
		}
		slices.Sort(paras[i:j])
		i = j
	}
	return strings.Join(paras, "\n\n")
}

func sortGroups(block string) string {
	lines := strings.Split(block, "\n")
	var groups []string
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, "    - ") && len(groups) > 0 {
			groups[len(groups)-1] += "\n" + line
			continue
		}
		groups = append(groups, line)
	}
	slices.Sort(groups)
	return lines[0] + "\n" + strings.Join(groups, "\n")
}
