package plain

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/output/report"
)

// Render formats the report as a concise plain text summary, in the
// report's order: files, the repository, metadata, then warnings and errors.
func Render(location string, r *report.Report) string {
	var output strings.Builder
	s := r.Summary

	output.WriteString("=== PC Scan Results ===\n")
	output.WriteString(fmt.Sprintf("Location: %s\n", report.TermSafe(location)))
	output.WriteString(fmt.Sprintf("Files scanned: %d\n", s.Files))

	totalFindings := s.FileFindings + s.RepositoryFindings + s.MetadataFindings
	if totalFindings == 0 {
		if !hasNotes(r) {
			output.WriteString("\n✅ No findings.\n")
			return output.String()
		}
		output.WriteString("\nNo findings in what was checked. Not everything was checked: see the warnings and errors below.\n")
		writeNoteCounts(&output, s)
		writeNotes(&output, r)
		return output.String()
	}

	output.WriteString(fmt.Sprintf("\n❌ Found %s:\n\n", report.Plural(totalFindings, "finding")))

	// File findings, one block per file or archive member, grouped by check.
	for _, file := range r.Files {
		if len(file.Findings) == 0 {
			continue
		}
		output.WriteString(fmt.Sprintf("📄 %s (%s):\n", report.TermSafe(report.Label(file.Archive, file.Path)), report.Plural(len(file.Findings), "finding")))
		// The findings are sorted by check: each run of one check is a group.
		for i := 0; i < len(file.Findings); {
			j := i + 1
			for j < len(file.Findings) && file.Findings[j].Check == file.Findings[i].Check {
				j++
			}
			group := file.Findings[i:j]
			i = j
			if len(group) == 1 {
				output.WriteString(fmt.Sprintf("  • %s\n", line(group[0])))
				continue
			}
			output.WriteString(fmt.Sprintf("  • %s (%d occurrences):\n", report.TermSafe(group[0].Check), len(group)))
			for _, finding := range group {
				output.WriteString(fmt.Sprintf("    - %s\n", line(finding)))
			}
		}
		output.WriteString("\n")
	}

	if len(r.Repository.Findings) > 0 {
		output.WriteString("📁 Repository findings:\n")
		for _, finding := range r.Repository.Findings {
			output.WriteString(fmt.Sprintf("  • %s\n", line(finding)))
		}
		output.WriteString("\n")
	}

	if s.MetadataFindings > 0 {
		output.WriteString("🏷  Metadata findings:\n")
		for _, entity := range r.Metadata {
			for _, finding := range entity.Findings {
				output.WriteString(fmt.Sprintf("  • %s\n", line(finding)))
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
		output.WriteString(fmt.Sprintf("  • %s: %s\n", report.TermSafe(rc.Rule), report.TermSafe(rc.Message)))
	}
	if header {
		output.WriteString("\n")
	}

	output.WriteString("=== Summary ===\n")
	output.WriteString(fmt.Sprintf("Total findings: %d\n", totalFindings))
	output.WriteString(fmt.Sprintf("By priority: %s\n", priorityCounts(s.ByPriority)))
	output.WriteString(fmt.Sprintf("Files with findings: %d/%d\n", s.FilesWithFindings, s.Files))
	output.WriteString(fmt.Sprintf("File findings: %d\n", s.FileFindings))
	output.WriteString(fmt.Sprintf("Repository findings: %d\n", s.RepositoryFindings))
	output.WriteString(fmt.Sprintf("Metadata findings: %d\n", s.MetadataFindings))
	writeNoteCounts(&output, s)

	// File and repository findings per check.
	if len(r.Checks) > 0 {
		output.WriteString("\nFindings by check:\n")
		for _, c := range r.Checks {
			output.WriteString(fmt.Sprintf("  • %s: %d\n", report.TermSafe(c.Check), c.Findings))
		}
	}

	// Rule breakdown: which CONFIGURED rules reported, as opposed to which
	// check. A finding several rules produced counts under each; a finding
	// with no rule of its own is not counted.
	if len(r.Rules) > 0 {
		output.WriteString("\nRules:\n")
		for _, rc := range r.Rules {
			output.WriteString(fmt.Sprintf("  • %s (%s): %d\n", report.TermSafe(rc.Rule), rc.Priority.Label(), rc.Findings))
		}
	}

	writeNotes(&output, r)
	return output.String()
}

func writeNoteCounts(output *strings.Builder, s report.Summary) {
	output.WriteString(fmt.Sprintf("Files with warnings: %d\n", s.FilesWithWarnings))
	output.WriteString(fmt.Sprintf("Files with errors: %d\n", s.FilesWithErrors))
}

func hasNotes(r *report.Report) bool {
	if len(r.Repository.Warnings)+len(r.Repository.Errors) > 0 {
		return true
	}
	for _, file := range r.Files {
		if len(file.Warnings)+len(file.Errors) > 0 {
			return true
		}
	}
	return false
}

// writeNotes renders the warnings, then the errors: the files' notes in the
// report's order, then the repository's. Each heading only when it has lines.
func writeNotes(output *strings.Builder, r *report.Report) {
	writeSection(output, "\n⚠️  Warnings:\n", r, false)
	writeSection(output, "\n❌ Errors:\n", r, true)
}

func writeSection(output *strings.Builder, heading string, r *report.Report, errors bool) {
	pick := func(warnings, errs []report.Note) []report.Note {
		if errors {
			return errs
		}
		return warnings
	}
	rendered := false
	lines := func(name string, notes []report.Note) {
		for _, n := range notes {
			if !rendered {
				output.WriteString(heading)
				rendered = true
			}
			check := ""
			if n.Check != "" {
				check = " [" + report.TermSafe(n.Check) + "]"
			}
			output.WriteString(fmt.Sprintf("  • %s%s: %s\n", report.TermSafe(name), check, report.TermSafe(n.Reason)))
		}
	}
	for _, file := range r.Files {
		lines(report.Label(file.Archive, file.Path), pick(file.Warnings, file.Errors))
	}
	lines("Repository", pick(r.Repository.Warnings, r.Repository.Errors))
}

// line is a finding as one line: its priority, then its message.
func line(f report.Finding) string {
	return "[" + f.Priority.Label() + "] " + report.TermSafe(f.Message)
}

// priorityCounts is the findings per level on one line, e.g. "Must fix 0,
// Should fix 2, Recommended to fix 0".
func priorityCounts(counts []report.PriorityCount) string {
	parts := make([]string, len(counts))
	for i, pc := range counts {
		parts[i] = fmt.Sprintf("%s %d", pc.Priority.Label(), pc.Findings)
	}
	return strings.Join(parts, ", ")
}
