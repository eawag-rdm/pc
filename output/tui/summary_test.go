package tui

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

func TestSummaryNoFindings(t *testing.T) {
	got := newSummaryGenerator(NewScanningApp().data, "test-package", "Intro.", 5, 3).generate()
	want := "Intro.\n\n=== Package Checker Scan Summary ===\nLocation: test-package\nTimestamp: Scanning...\n\nNo findings.\n"
	if got != want {
		t.Errorf("summary:\ngot  %q\nwant %q", got, want)
	}
}

func TestSummaryNotesWithoutFindings(t *testing.T) {
	zip, tgz, bin, notes := localFile("package.zip"), localFile("package.tar.gz"), localFile("data/raw_sensor.bin"), localFile("notes.txt")
	failed := func(src model.Source) model.Message {
		return model.Message{Kind: model.Error, Content: "stopped early", Source: src, Check: "IsFreeOfKeywords"}
	}
	data := buildReport([]model.Message{
		warned(model.Repository{}, "", "Repository scan stopped"),
		failed(model.Repository{}),
		warned(bin, "IsFreeOfKeywords", "binary"),
		warned(memberOf(zip, "reports/long_report.pdf"), "IsFreeOfKeywords", "too many pages"),
		failed(tgz),
		warned(notes, "IsFreeOfKeywords", "too big"),
		failed(notes),
	}, zip, tgz)

	want := "=== Package Checker Scan Summary ===\nTimestamp: " + testStamp + "\n\n" +
		"No findings in what was checked.\n\n## Warnings (4)\n\n" +
		"  - data/raw_sensor.bin [IsFreeOfKeywords]: binary\n  - notes.txt [IsFreeOfKeywords]: too big\n" +
		"  - package.zip > reports/long_report.pdf [IsFreeOfKeywords]: too many pages\n  - Repository: Repository scan stopped\n\n" +
		"## Errors (3)\n\n  - notes.txt [IsFreeOfKeywords]: stopped early\n  - package.tar.gz [IsFreeOfKeywords]: stopped early\n" +
		"  - Repository [IsFreeOfKeywords]: stopped early\n"
	if got := newSummaryGenerator(data, "", "", 5, 3).generate(); got != want {
		t.Errorf("summary:\ngot  %q\nwant %q", got, want)
	}
}

func members(zip model.File, from, n int, dir, msg string) []model.Message {
	msgs := make([]model.Message, n)
	for i := range msgs {
		msgs[i] = found(memberOf(zip, fmt.Sprintf("%s/f%02d.xml", dir, from+i)), "IsFreeOfKeywords", msg)
	}
	return msgs
}

func TestSummaryTruncation(t *testing.T) {
	zip := localFile("data.zip")
	const spaces, paths = "File name contains spaces", "Hardcoded file paths detected"
	eight := members(zip, 0, 8, "Level0/not used", spaces)
	var topLevel, binaries, failures []model.Message
	for i := range 8 {
		topLevel = append(topLevel, found(localFile(fmt.Sprintf("f%02d.csv", i)), "IsFreeOfKeywords", spaces))
		binaries = append(binaries, warned(memberOf(zip, fmt.Sprintf("Level0/b%02d.bin", i)), "IsFreeOfKeywords", "binary file"))
		failures = append(failures, model.Message{Kind: model.Error, Content: "unreadable", Source: memberOf(zip, fmt.Sprintf("Level0/u%02d.txt", i))})
	}
	tests := []struct {
		name          string
		msgs          []model.Message
		max, minGroup int
		shown         int
		more          []string
	}{
		{"defaults", eight, 5, 3, 5, []string{`  ... and 3 more in "data.zip > Level0/not used" with "File name contains spaces"`}},
		{"lower maxShown", eight, 3, 3, 3, []string{`  ... and 5 more in "data.zip > Level0/not used" with "File name contains spaces"`}},
		{"group within maxShown", eight, 10, 3, 8, nil},
		{"group below minGroupSize", eight, 5, 10, 8, nil},
		{"group at maxShown", eight[:5], 5, 3, 5, nil},
		{"warnings", binaries, 5, 3, 5, []string{`  ... and 3 more in "data.zip > Level0" with "binary file"`}},
		{"errors", failures, 5, 3, 5, []string{`  ... and 3 more in "data.zip > Level0" with "unreadable"`}},
		{"top-level files", topLevel, 5, 3, 5, []string{`  ... and 3 more in "File name contains spaces"`}},
		{"one group per message", append(members(zip, 0, 8, "Level0", paths+" 'Q:'"), members(zip, 8, 8, "Level0", spaces)...), 5, 3, 10, []string{
			`  ... and 3 more in "data.zip > Level0" with "Hardcoded file paths detected"`,
			`  ... and 3 more in "data.zip > Level0" with "File name contains spaces"`,
		}},
		{"quoted values grouped", append(members(zip, 0, 8, "Level0", paths+" 'Q:'"), members(zip, 8, 8, "Level0", paths+` "/Users/"`)...), 5, 3, 5, []string{
			`  ... and 11 more in "data.zip > Level0" with "Hardcoded file paths detected"`,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := newSummaryGenerator(buildReport(tt.msgs, zip), "", "", tt.max, tt.minGroup).generate()
			var shown int
			var more []string
			for _, line := range strings.Split(got, "\n") {
				if strings.HasPrefix(line, "  - ") {
					shown++
				}
				if strings.HasPrefix(line, "  ... and ") {
					more = append(more, line)
				}
			}
			if shown != tt.shown || strings.Join(more, "\n") != strings.Join(tt.more, "\n") {
				t.Errorf("%d lines shown, cut %q; want %d, %q\n%s", shown, more, tt.shown, tt.more, got)
			}
			if heading := map[string]string{"warnings": "## Warnings (8)\n", "errors": "## Errors (8)\n"}[tt.name]; !strings.Contains(got, heading) {
				t.Errorf("no heading %q counting every line:\n%s", heading, got)
			}
		})
	}
}

// summaryFixture builds a summary that writes s into every untrusted field:
// location, metadata kind, name and message, check name, file and archive
// names, messages, a note's check and reason, and a cut group's parent path.
func summaryFixture(s string) string {
	arch := localFile("arch" + s + ".zip")
	data := buildReport([]model.Message{
		{Content: "meta" + s, Source: &model.Entity{Kind: "resource" + s, Name: "res" + s}, Check: "M"},
		found(localFile("dir"+s+"/a.txt"), "Check"+s, "msg"+s),
		found(localFile("dir"+s+"/b.txt"), "Check"+s, "msg"+s),
		found(memberOf(arch, "inner"+s+".txt"), "Other", "found"+s),
		{Kind: model.Error, Content: "why" + s, Source: localFile("dir" + s + "/c.bin"), Check: "Check" + s},
	}, arch)
	return newSummaryGenerator(data, "loc"+s, "Intro.", 1, 2).generate()
}

func TestSummaryUntrustedValues(t *testing.T) {
	const clean = "Intro.\n\n=== Package Checker Scan Summary ===\nLocation: locx\nTimestamp: 2024-01-14T10:30:00Z\n\n" +
		"## Must fix (1 finding)\n\n### resourcex: resx (1 finding)\n  - metax\n\n## Should fix (3 findings)\n\n" +
		"### Checkx (2 findings)\n  - dirx/a.txt: msgx\n  ... and 1 more in \"dirx\" with \"msgx\"\n\n" +
		"### Other (1 finding)\n  - archx.zip > innerx.txt: foundx\n\n## Errors (1)\n\n  - dirx/c.bin [Checkx]: whyx\n\n---\n" +
		"Total: 3 findings in 3 of 4 files, 0 repository findings, 1 metadata finding, 0 files with warnings, 1 file with errors\n"
	if got := summaryFixture("x"); got != clean {
		t.Errorf("summary changed:\ngot  %q\nwant %q", got, clean)
	}
	got := summaryFixture("\x1b[31m\xc2\x9b\nNo findings.")
	if !utf8.ValidString(got) {
		t.Errorf("summary is not valid UTF-8: %q", got)
	}
	for _, r := range got {
		if r == 0x1b || (r >= 0x80 && r <= 0x9f) {
			t.Errorf("summary contains control %U: %q", r, got)
			break
		}
	}
	if n, want := strings.Count(got, "\n"), strings.Count(clean, "\n"); n != want {
		t.Errorf("summary has %d lines, want %d:\n%s", n, want, got)
	}
}

func TestSummaryGolden(t *testing.T) {
	sg := newSummaryGenerator(fixtureReport(), "/scan", "Intro.", 5, 3)
	testkit.Golden(t, "testdata/summary.golden", sg.generate(), nil)
}
