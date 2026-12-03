package tui

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
)

// summaryGenerator creates plain-text summaries grouped by check type
type summaryGenerator struct {
	data         *report.Report
	location     string
	introText    string
	maxShown     int // the lines of a group shown before it is cut
	minGroupSize int // the smallest group that is cut
}

// summaryLine is one line of the summary: a finding, a warning or an error.
type summaryLine struct {
	Subject string // the file's label (report.Label) or "Repository"
	Check   string // a note's check, shown after the subject; "" for a finding
	Message string
}

// groupedLine wraps a line with computed grouping keys for pattern detection
type groupedLine struct {
	line       summaryLine
	parentPath string // parent directory for path-based grouping
	messageKey string // normalized message for message-based grouping
}

// lineGroup represents a group of similar lines that can be cut together
type lineGroup struct {
	parentPath  string        // the common parent path
	messageKey  string        // the common message pattern
	lines       []groupedLine // lines in this group
	displayName string        // human-readable description for the cut message
}

// newSummaryGenerator creates a generator from scan results
func newSummaryGenerator(data *report.Report, location, introText string, maxShown, minGroupSize int) *summaryGenerator {
	return &summaryGenerator{
		data:         data,
		location:     location,
		introText:    introText,
		maxShown:     maxShown,
		minGroupSize: minGroupSize,
	}
}

// generate creates the plain-text summary grouped by check type
func (sg *summaryGenerator) generate() string {
	var sb strings.Builder

	// Introductory text (only if configured)
	if sg.introText != "" {
		sb.WriteString(sg.introText)
		sb.WriteString("\n\n")
	}

	sb.WriteString("=== Package Checker Scan Summary ===\n")
	if sg.location != "" {
		sb.WriteString(fmt.Sprintf("Location: %s\n", report.TermSafe(sg.location)))
	}
	// A scan still running has no timestamp: the line says so, so a copy
	// made mid-scan does not read as a finished clean run.
	sb.WriteString(fmt.Sprintf("Timestamp: %s\n", stamp(sg.data.Timestamp)))
	sb.WriteString("\n")

	counts := sg.data.Summary
	warnings, errors := sg.notes(false), sg.notes(true)

	if counts.FileFindings+counts.RepositoryFindings+counts.MetadataFindings == 0 {
		if len(warnings)+len(errors) == 0 {
			sb.WriteString("No findings.\n")
			return sb.String()
		}
		sb.WriteString("No findings in what was checked.\n\n")
		sg.writeNotes(&sb, "Warnings", warnings)
		sg.writeNotes(&sb, "Errors", errors)
		return strings.TrimSuffix(sb.String(), "\n")
	}

	// One section per priority, most urgent first; a level without findings has
	// none.
	for _, level := range counts.ByPriority {
		if level.Findings == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("## %s (%s)\n\n", level.Priority.Label(), report.Plural(level.Findings, "finding")))

		for _, ent := range sg.data.Metadata {
			var messages []string
			for _, finding := range ent.Findings {
				if finding.Priority == level.Priority {
					messages = append(messages, finding.Message)
				}
			}
			if len(messages) == 0 {
				continue
			}
			sb.WriteString(fmt.Sprintf("### %s: %s (%s)\n", report.TermSafe(ent.Kind), report.TermSafe(ent.Name), report.Plural(len(messages), "finding")))
			for _, msg := range messages {
				sb.WriteString("  - " + report.TermSafe(msg) + "\n")
			}
			sb.WriteString("\n")
		}

		byCheck := sg.findingsByCheck(level.Priority)
		for _, check := range sg.data.Checks {
			lines := byCheck[check.Check]
			if len(lines) == 0 {
				continue
			}
			sb.WriteString(fmt.Sprintf("### %s (%s)\n", report.TermSafe(check.Check), report.Plural(len(lines), "finding")))
			sb.WriteString(formatLines(lines, sg.maxShown, sg.minGroupSize))
			sb.WriteString("\n")
		}
	}

	sg.writeNotes(&sb, "Warnings", warnings)
	sg.writeNotes(&sb, "Errors", errors)

	// Summary footer: the report's counts, one per category.
	sb.WriteString("---\n")
	sb.WriteString(fmt.Sprintf("Total: %s in %d of %d file%s, %s, %s, %s, %s\n",
		report.Plural(counts.FileFindings, "finding"), counts.FilesWithFindings, counts.Files, pluralS(counts.Files),
		report.Plural(counts.RepositoryFindings, "repository finding"), report.Plural(counts.MetadataFindings, "metadata finding"),
		report.Plural(counts.FilesWithWarnings, "file")+" with warnings"+forPackage(len(sg.data.Repository.Warnings), "warning"),
		report.Plural(counts.FilesWithErrors, "file")+" with errors"+forPackage(len(sg.data.Repository.Errors), "error")))

	return sb.String()
}

// findingsByCheck lists each check's findings of priority p over the files,
// the members and the repository, in the report's order.
func (sg *summaryGenerator) findingsByCheck(p model.Priority) map[string][]summaryLine {
	byCheck := make(map[string][]summaryLine, len(sg.data.Checks))
	for i := range sg.data.Files {
		f := &sg.data.Files[i]
		for _, finding := range f.Findings {
			if finding.Priority == p {
				byCheck[finding.Check] = append(byCheck[finding.Check], summaryLine{Subject: report.Label(f.Archive, f.Path), Message: finding.Message})
			}
		}
	}
	for _, finding := range sg.data.Repository.Findings {
		if finding.Priority == p {
			byCheck[finding.Check] = append(byCheck[finding.Check], summaryLine{Subject: repositoryLabel, Message: finding.Message})
		}
	}
	return byCheck
}

// notes lists every error, or without errors every warning, as lines.
func (sg *summaryGenerator) notes(errors bool) []summaryLine {
	var lines []summaryLine
	eachNote(sg.data, errors, func(label string, n report.Note) {
		lines = append(lines, summaryLine{Subject: label, Check: n.Check, Message: n.Reason})
	})
	return lines
}

// writeNotes writes the section title of lines, nothing without lines.
func (sg *summaryGenerator) writeNotes(sb *strings.Builder, title string, lines []summaryLine) {
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(sb, "## %s (%d)\n\n", title, len(lines))
	sb.WriteString(formatLines(lines, sg.maxShown, sg.minGroupSize))
	sb.WriteString("\n")
}

// forPackage is ", 1 warning for the package" for n warnings, "" for none.
func forPackage(n int, word string) string {
	if n == 0 {
		return ""
	}
	return ", " + report.Plural(n, word) + " for the package"
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// formatLines formats lines; a long list is cut by groups of similar lines.
func formatLines(lines []summaryLine, maxShown, minGroupSize int) string {
	if len(lines) <= maxShown {
		var sb strings.Builder
		for _, line := range lines {
			sb.WriteString(formatLine(line))
		}
		return sb.String()
	}

	grouped := make([]groupedLine, len(lines))
	for i, line := range lines {
		grouped[i] = computeGroupingKeys(line)
	}

	groups := groupLines(grouped)

	return formatGroupedOutput(groups, maxShown, minGroupSize)
}

func computeGroupingKeys(line summaryLine) groupedLine {
	gl := groupedLine{line: line}

	gl.parentPath = extractParentPath(line.Subject)

	gl.messageKey = normalizeMessageKey(line.Message)

	return gl
}

// extractParentPath returns the parent directory portion of a path
// "archive.zip > folder/subfolder/file.txt" -> "archive.zip > folder/subfolder"
// "folder/file.txt" -> "folder"
func extractParentPath(path string) string {
	lastSlash := strings.LastIndex(path, "/")
	if lastSlash == -1 {
		return ""
	}
	return path[:lastSlash]
}

// normalizeMessageKey extracts the message without specific matched values
// "Security credentials detected 'password'" -> "Security credentials detected"
// "Hardcoded file paths detected 'Q:'" -> "Hardcoded file paths detected"
func normalizeMessageKey(msg string) string {
	if idx := strings.Index(msg, " '"); idx != -1 {
		return strings.TrimSpace(msg[:idx])
	}
	if idx := strings.Index(msg, " \""); idx != -1 {
		return strings.TrimSpace(msg[:idx])
	}
	return msg
}

// groupLines groups lines by compound key (parent path + message)
func groupLines(lines []groupedLine) []lineGroup {
	groupMap := make(map[string]*lineGroup)
	groupOrder := []string{} // Maintain insertion order

	for _, gl := range lines {
		compoundKey := gl.parentPath + "|" + gl.messageKey

		if group, exists := groupMap[compoundKey]; exists {
			group.lines = append(group.lines, gl)
		} else {
			groupMap[compoundKey] = &lineGroup{
				parentPath: gl.parentPath,
				messageKey: gl.messageKey,
				lines:      []groupedLine{gl},
			}
			groupOrder = append(groupOrder, compoundKey)
		}
	}

	result := make([]lineGroup, 0, len(groupOrder))
	for _, key := range groupOrder {
		group := groupMap[key]
		group.displayName = buildGroupDisplayName(group)
		result = append(result, *group)
	}

	return result
}

// buildGroupDisplayName creates a human-readable description for the cut message
func buildGroupDisplayName(group *lineGroup) string {
	var parts []string

	if group.parentPath != "" {
		parts = append(parts, fmt.Sprintf("\"%s\"", group.parentPath))
	}

	if group.messageKey != "" && group.parentPath != "" {
		parts = append(parts, fmt.Sprintf("with \"%s\"", group.messageKey))
	} else if group.messageKey != "" {
		parts = append(parts, fmt.Sprintf("\"%s\"", group.messageKey))
	}

	return strings.Join(parts, " ")
}

// formatGroupedOutput formats groups, cutting the large ones
func formatGroupedOutput(groups []lineGroup, maxShown, minGroupSize int) string {
	var sb strings.Builder

	for _, group := range groups {
		if len(group.lines) <= maxShown ||
			len(group.lines) < minGroupSize {
			for _, gl := range group.lines {
				sb.WriteString(formatLine(gl.line))
			}
		} else {
			// Large group - show the first maxShown and cut the rest
			for i := 0; i < maxShown; i++ {
				sb.WriteString(formatLine(group.lines[i].line))
			}

			more := fmt.Sprintf("  ... and %d more", len(group.lines)-maxShown)
			if group.displayName != "" {
				more += " in " + report.TermSafe(group.displayName)
			}
			sb.WriteString(more + "\n")
		}
	}

	return sb.String()
}

// formatLine formats a single line for display
func formatLine(line summaryLine) string {
	var sb strings.Builder
	sb.WriteString("  - ")
	sb.WriteString(report.TermSafe(line.Subject))
	if line.Check != "" {
		sb.WriteString(" [" + report.TermSafe(line.Check) + "]")
	}

	if line.Message != "" && line.Message != line.Subject {
		sb.WriteString(": ")
		sb.WriteString(report.TermSafe(line.Message))
	}

	sb.WriteString("\n")
	return sb.String()
}
