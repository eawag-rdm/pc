package tui

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output"
	"github.com/eawag-rdm/pc/output/report"
)

// summaryGenerator creates plain-text summaries grouped by check type
type summaryGenerator struct {
	data                      *report.Report
	location                  string
	introText                 string
	maxIssuesBeforeTruncation int
	minGroupSizeForTruncation int
}

// issueItem represents a single issue for the summary
type issueItem struct {
	Subject string // the file's label (report.Label) or "Repository"
	Message string // the issue content
}

// groupedIssue wraps an issue with computed grouping keys for pattern detection
type groupedIssue struct {
	issue      issueItem
	parentPath string // parent directory for path-based grouping
	messageKey string // normalized message for message-based grouping
	index      int    // original index for stable ordering
}

// issueGroup represents a group of similar issues that can be truncated together
type issueGroup struct {
	key         string         // compound key: "parentPath|messageKey"
	parentPath  string         // the common parent path
	messageKey  string         // the common message pattern
	issues      []groupedIssue // issues in this group
	displayName string         // human-readable description for truncation message
}

// newSummaryGenerator creates a generator from scan results
func newSummaryGenerator(data *report.Report, location, introText string, maxIssues, minGroupSize int) *summaryGenerator {
	return &summaryGenerator{
		data:                      data,
		location:                  location,
		introText:                 introText,
		maxIssuesBeforeTruncation: maxIssues,
		minGroupSizeForTruncation: minGroupSize,
	}
}

// generate creates the plain-text summary grouped by check type
func (sg *summaryGenerator) generate() string {
	if sg.data == nil {
		return "No scan data available."
	}

	var sb strings.Builder

	// Introductory text (only if configured)
	if sg.introText != "" {
		sb.WriteString(sg.introText)
		sb.WriteString("\n\n")
	}

	// Header
	sb.WriteString("=== Package Checker Scan Summary ===\n")
	if sg.location != "" {
		sb.WriteString(fmt.Sprintf("Location: %s\n", output.TermSafe(sg.location)))
	}
	// A scan still running has no timestamp: the line says so, so a copy
	// made mid-scan does not read as a finished clean run.
	sb.WriteString(fmt.Sprintf("Timestamp: %s\n", stamp(sg.data.Timestamp)))
	sb.WriteString("\n")

	counts := sg.data.Summary

	// Nothing found at all
	if counts.FileFindings+counts.RepositoryFindings+counts.MetadataFindings == 0 {
		sb.WriteString("No issues found.\n")
		return sb.String()
	}

	// One section per priority, most urgent first; a level without findings
	// has none. In each: the metadata issues (metadata checks run before
	// file checks), then the file and repository issues by check, in the
	// report's order (checks by name).
	for _, level := range counts.ByPriority {
		if level.Findings == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("## %s (%s)\n\n", level.Priority.Label(), plural(level.Findings, "issue")))

		for _, ent := range sg.data.Metadata {
			var messages []string
			for _, issue := range ent.Findings {
				if issue.Priority == level.Priority {
					messages = append(messages, issue.Message)
				}
			}
			if len(messages) == 0 {
				continue
			}
			sb.WriteString(fmt.Sprintf("### %s: %s (%s)\n", output.TermSafe(ent.Kind), output.TermSafe(ent.Name), plural(len(messages), "issue")))
			for _, msg := range messages {
				sb.WriteString("  - " + output.TermSafe(msg) + "\n")
			}
			sb.WriteString("\n")
		}

		byCheck := sg.issuesByCheck(level.Priority)
		for _, check := range sg.data.Checks {
			issues := byCheck[check.Check]
			if len(issues) == 0 {
				continue
			}
			sb.WriteString(fmt.Sprintf("### %s (%s)\n", output.TermSafe(check.Check), plural(len(issues), "issue")))
			// Format issues with smart truncation
			sb.WriteString(formatIssuesWithTruncation(issues, sg.maxIssuesBeforeTruncation, sg.minGroupSizeForTruncation))
			sb.WriteString("\n")
		}
	}

	// Summary footer: the report's counts, one per category.
	sb.WriteString("---\n")
	sb.WriteString(fmt.Sprintf("Total: %s in %d of %d file%s, %s, %s\n",
		plural(counts.FileFindings, "issue"), counts.FilesWithFindings, counts.Files, pluralS(counts.Files),
		plural(counts.RepositoryFindings, "repository issue"), plural(counts.MetadataFindings, "metadata issue")))

	return sb.String()
}

// issuesByCheck lists each check's findings of priority p over the files,
// the members and the repository, in the report's order.
func (sg *summaryGenerator) issuesByCheck(p model.Priority) map[string][]issueItem {
	byCheck := make(map[string][]issueItem, len(sg.data.Checks))
	for i := range sg.data.Files {
		f := &sg.data.Files[i]
		for _, finding := range f.Findings {
			if finding.Priority == p {
				byCheck[finding.Check] = append(byCheck[finding.Check], issueItem{Subject: report.Label(f.Archive, f.Path), Message: finding.Message})
			}
		}
	}
	for _, finding := range sg.data.Repository.Findings {
		if finding.Priority == p {
			byCheck[finding.Check] = append(byCheck[finding.Check], issueItem{Subject: repositoryLabel, Message: finding.Message})
		}
	}
	return byCheck
}

// plural is "<n> <noun>", with an s unless n is 1.
func plural(n int, noun string) string {
	return fmt.Sprintf("%d %s%s", n, noun, pluralS(n))
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// formatIssuesWithTruncation formats issues with automatic pattern-based truncation
func formatIssuesWithTruncation(issues []issueItem, maxIssues, minGroupSize int) string {
	if len(issues) <= maxIssues {
		// No truncation needed, output all
		var sb strings.Builder
		for _, issue := range issues {
			sb.WriteString(formatIssueItem(issue))
		}
		return sb.String()
	}

	// Convert to grouped issues with computed keys
	grouped := make([]groupedIssue, len(issues))
	for i, issue := range issues {
		grouped[i] = computeGroupingKeys(issue, i)
	}

	// Detect patterns and create groups
	groups := detectAndGroupIssues(grouped)

	// Format output with truncation
	return formatGroupedOutput(groups, maxIssues, minGroupSize)
}

// computeGroupingKeys extracts grouping keys from an issue
func computeGroupingKeys(issue issueItem, index int) groupedIssue {
	gi := groupedIssue{
		issue: issue,
		index: index,
	}

	// Extract parent path
	gi.parentPath = extractParentPath(issue.Subject)

	// Normalize message for grouping
	gi.messageKey = normalizeMessageKey(issue.Message)

	return gi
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

// normalizeMessageKey extracts the error type without specific matched values
// "Security credentials detected 'password'" -> "Security credentials detected"
// "Hardcoded file paths detected 'Q:'" -> "Hardcoded file paths detected"
func normalizeMessageKey(msg string) string {
	// Strip quoted values at the end (single quotes)
	if idx := strings.Index(msg, " '"); idx != -1 {
		return strings.TrimSpace(msg[:idx])
	}
	// Strip quoted values (double quotes)
	if idx := strings.Index(msg, " \""); idx != -1 {
		return strings.TrimSpace(msg[:idx])
	}
	return msg
}

// detectAndGroupIssues analyzes issues and groups them by compound key (parent path + message)
func detectAndGroupIssues(issues []groupedIssue) []issueGroup {
	// Group by compound key: parentPath + messageKey
	groupMap := make(map[string]*issueGroup)
	groupOrder := []string{} // Maintain insertion order

	for _, gi := range issues {
		// Create compound key
		compoundKey := gi.parentPath + "|" + gi.messageKey

		if group, exists := groupMap[compoundKey]; exists {
			group.issues = append(group.issues, gi)
		} else {
			groupMap[compoundKey] = &issueGroup{
				key:        compoundKey,
				parentPath: gi.parentPath,
				messageKey: gi.messageKey,
				issues:     []groupedIssue{gi},
			}
			groupOrder = append(groupOrder, compoundKey)
		}
	}

	// Convert to slice maintaining order
	result := make([]issueGroup, 0, len(groupOrder))
	for _, key := range groupOrder {
		group := groupMap[key]
		group.displayName = buildGroupDisplayName(group)
		result = append(result, *group)
	}

	return result
}

// buildGroupDisplayName creates a human-readable description for truncation message
func buildGroupDisplayName(group *issueGroup) string {
	var parts []string

	if group.parentPath != "" {
		parts = append(parts, fmt.Sprintf("\"%s\"", group.parentPath))
	}

	if group.messageKey != "" && group.parentPath != "" {
		parts = append(parts, fmt.Sprintf("with \"%s\"", group.messageKey))
	} else if group.messageKey != "" {
		parts = append(parts, fmt.Sprintf("\"%s\"", group.messageKey))
	}

	if len(parts) == 0 {
		return "similar issues"
	}

	return strings.Join(parts, " ")
}

// formatGroupedOutput formats groups with truncation where applicable
func formatGroupedOutput(groups []issueGroup, maxIssues, minGroupSize int) string {
	var sb strings.Builder

	for _, group := range groups {
		if len(group.issues) <= maxIssues ||
			len(group.issues) < minGroupSize {
			// Small group - show all issues
			for _, gi := range group.issues {
				sb.WriteString(formatIssueItem(gi.issue))
			}
		} else {
			// Large group - show first N and truncate
			for i := 0; i < maxIssues; i++ {
				sb.WriteString(formatIssueItem(group.issues[i].issue))
			}

			remaining := len(group.issues) - maxIssues
			sb.WriteString(fmt.Sprintf("  ... and %d more in %s\n", remaining, output.TermSafe(group.displayName)))
		}
	}

	return sb.String()
}

// formatIssueItem formats a single issue for display
func formatIssueItem(item issueItem) string {
	var sb strings.Builder
	sb.WriteString("  - ")
	sb.WriteString(output.TermSafe(item.Subject))

	// Add message if present and different from subject
	if item.Message != "" && item.Message != item.Subject {
		sb.WriteString(": ")
		sb.WriteString(output.TermSafe(item.Message))
	}

	sb.WriteString("\n")
	return sb.String()
}
