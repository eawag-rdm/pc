package plain

import (
	"fmt"
	"strings"
	"unicode/utf8"

	pcoutput "github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/output/report"
)

// PlainFormatter provides plain text formatting for scan results
type PlainFormatter struct{}

// NewPlainFormatter creates a new plain text formatter
func NewPlainFormatter() *PlainFormatter {
	return &PlainFormatter{}
}

// FormatResults formats the report as a concise plain text summary, in the
// report's order: files, the repository, metadata, skips, diagnostics. Every
// count comes from the report. Diagnostics are rendered as a trailing
// section, one line each: this is the terse surface, so a diagnostic gets its
// level, its file when it has one, and its message - nothing more.
func (f *PlainFormatter) FormatResults(location string, r *report.Report) string {
	var output strings.Builder
	s := r.Summary

	// Header
	output.WriteString("=== PC Scan Results ===\n")
	output.WriteString(fmt.Sprintf("Location: %s\n", pcoutput.TermSafe(location)))
	output.WriteString(fmt.Sprintf("Files scanned: %d\n", s.Files))

	totalIssues := s.FileFindings + s.RepositoryFindings + s.MetadataFindings
	if totalIssues == 0 {
		output.WriteString("\n✅ No issues found!\n")
		if s.FilesSkipped > 0 {
			output.WriteString(fmt.Sprintf("Skipped files: %d\n", s.FilesSkipped))
		}
		writeSkippedSection(&output, r)
		writeDiagnosticsSection(&output, r)
		return output.String()
	}

	output.WriteString(fmt.Sprintf("\n❌ Found %s:\n\n", plural(totalIssues, "issue")))

	// File issues, one block per file or archive member, grouped by check.
	for _, file := range r.Files {
		if len(file.Findings) == 0 {
			continue
		}
		output.WriteString(fmt.Sprintf("📄 %s (%s):\n", pcoutput.TermSafe(report.Label(file.Archive, file.Path)), plural(len(file.Findings), "issue")))
		// The findings are sorted by check: each run of one check is a group.
		for i := 0; i < len(file.Findings); {
			j := i + 1
			for j < len(file.Findings) && file.Findings[j].Check == file.Findings[i].Check {
				j++
			}
			group := file.Findings[i:j]
			i = j
			if len(group) == 1 {
				output.WriteString(fmt.Sprintf("  • %s\n", pcoutput.TermSafe(group[0].Message)))
				continue
			}
			output.WriteString(fmt.Sprintf("  • %s (%d occurrences):\n", pcoutput.TermSafe(group[0].Check), len(group)))
			for _, finding := range group {
				// Truncate long messages for readability
				content := pcoutput.TermSafe(finding.Message)
				if len(content) > 80 {
					cut := 77
					for !utf8.RuneStart(content[cut]) {
						cut--
					}
					content = content[:cut] + "..."
				}
				output.WriteString(fmt.Sprintf("    - %s\n", content))
			}
		}
		output.WriteString("\n")
	}

	if len(r.Repository.Findings) > 0 {
		output.WriteString("📁 Repository Issues:\n")
		for _, finding := range r.Repository.Findings {
			output.WriteString(fmt.Sprintf("  • %s\n", pcoutput.TermSafe(finding.Message)))
		}
		output.WriteString("\n")
	}

	if s.MetadataFindings > 0 {
		output.WriteString("🏷  Metadata Issues:\n")
		for _, entity := range r.Metadata {
			for _, finding := range entity.Findings {
				output.WriteString(fmt.Sprintf("  • %s\n", pcoutput.TermSafe(finding.Message)))
			}
		}
		output.WriteString("\n")
	}

	// The messages of the rules that found something (r.Rules holds only
	// those), in rule order.
	header := false
	for _, rc := range r.Rules {
		if rc.Message == "" {
			continue
		}
		if !header {
			output.WriteString("What the rules mean:\n")
			header = true
		}
		output.WriteString(fmt.Sprintf("  • %s: %s\n", pcoutput.TermSafe(rc.Rule), pcoutput.TermSafe(rc.Message)))
	}
	if header {
		output.WriteString("\n")
	}

	// Summary footer
	output.WriteString("=== Summary ===\n")
	output.WriteString(fmt.Sprintf("Total issues: %d\n", totalIssues))
	output.WriteString(fmt.Sprintf("Files with issues: %d/%d\n", s.FilesWithFindings, s.Files))
	output.WriteString(fmt.Sprintf("File issues: %d\n", s.FileFindings))
	output.WriteString(fmt.Sprintf("Repository issues: %d\n", s.RepositoryFindings))
	output.WriteString(fmt.Sprintf("Metadata issues: %d\n", s.MetadataFindings))
	output.WriteString(fmt.Sprintf("Skipped files: %d\n", s.FilesSkipped))

	// Issue types: file and repository findings per check.
	if len(r.Checks) > 0 {
		output.WriteString("\nIssue types:\n")
		for _, c := range r.Checks {
			output.WriteString(fmt.Sprintf("  • %s: %d\n", pcoutput.TermSafe(c.Check), c.Findings))
		}
	}

	// Rule breakdown: which CONFIGURED rules reported, as opposed to which
	// check. A finding several rules produced counts under each; a finding
	// with no rule of its own is not counted.
	if len(r.Rules) > 0 {
		output.WriteString("\nRules:\n")
		for _, rc := range r.Rules {
			output.WriteString(fmt.Sprintf("  • %s: %d\n", pcoutput.TermSafe(rc.Rule), rc.Findings))
		}
	}

	writeSkippedSection(&output, r)
	writeDiagnosticsSection(&output, r)

	return output.String()
}

// writeSkippedSection renders the skips as a non-issue section: the files'
// in the report's order, then the repository's. Skips are never counted as
// issues; the heading has no count, as the list holds notices, not files.
func writeSkippedSection(output *strings.Builder, r *report.Report) {
	rendered := false
	line := func(name string, sk report.Skip) {
		if !rendered {
			output.WriteString("\n⏭️  Skipped:\n")
			rendered = true
		}
		output.WriteString(fmt.Sprintf("  • %s [%s]: %s\n", pcoutput.TermSafe(name), pcoutput.TermSafe(sk.Check), pcoutput.TermSafe(sk.Reason)))
	}
	for _, file := range r.Files {
		for _, sk := range file.Skipped {
			line(report.Label(file.Archive, file.Path), sk)
		}
	}
	for _, sk := range r.Repository.Skipped {
		line("(repository)", sk)
	}
}

// writeDiagnosticsSection renders the run's operator-facing diagnostics.
// Errors come before warnings so the worst news reads first; the report
// keeps no info notices, so an info-only run renders no section at all.
func writeDiagnosticsSection(output *strings.Builder, r *report.Report) {
	if len(r.Errors)+len(r.Warnings) == 0 {
		return
	}
	output.WriteString("\n=== Diagnostics ===\n")
	for _, level := range []struct {
		prefix  string
		notices []report.Notice
	}{{"  ERROR   ", r.Errors}, {"  WARNING ", r.Warnings}} {
		for _, n := range level.notices {
			name := n.Name
			if n.Path != "" {
				name = report.Label(n.Archive, n.Path)
			}
			if name != "" {
				fmt.Fprintf(output, "%s%s: %s\n", level.prefix, pcoutput.TermSafe(name), pcoutput.TermSafe(n.Message))
				continue
			}
			fmt.Fprintf(output, "%s%s\n", level.prefix, pcoutput.TermSafe(n.Message))
		}
	}
}

// plural is "<n> <noun>", with an s unless n is 1.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
