package tui

import (
	"fmt"
	"strings"

	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/eawag-rdm/pc/pkg/output/report"
)

// SummaryGenerator creates plain-text summaries grouped by check type
type SummaryGenerator struct {
	data                      *report.Report
	location                  string
	introText                 string
	maxIssuesBeforeTruncation int
	minGroupSizeForTruncation int
}

// IssueItem represents a single issue for the summary
type IssueItem struct {
	Subject     string // the file's path, the archive's path for a member, or "Repository"
	ArchivePath string // the member's path inside the archive (empty if not from archive)
	Message     string // the issue content (without archive suffix)
}

// groupedIssue wraps an issue with computed grouping keys for pattern detection
type groupedIssue struct {
	issue      IssueItem
	fullPath   string // "archive -> path/file" or just "path/file"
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

// NewSummaryGenerator creates a generator from scan results
func NewSummaryGenerator(data *report.Report, location, introText string, maxIssues, minGroupSize int) *SummaryGenerator {
	return &SummaryGenerator{
		data:                      data,
		location:                  location,
		introText:                 introText,
		maxIssuesBeforeTruncation: maxIssues,
		minGroupSizeForTruncation: minGroupSize,
	}
}

// Generate creates the plain-text summary grouped by check type
func (sg *SummaryGenerator) Generate() string {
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
	if !sg.data.Timestamp.IsZero() {
		sb.WriteString(fmt.Sprintf("Timestamp: %s\n", stamp(sg.data.Timestamp)))
	}
	sb.WriteString("\n")

	counts := sg.data.Summary

	// Nothing found at all
	if counts.FileFindings+counts.RepositoryFindings+counts.MetadataFindings == 0 {
		sb.WriteString("No issues found.\n")
		return sb.String()
	}

	// Metadata issues first (metadata checks run before file checks)
	if len(sg.data.Metadata) > 0 {
		sb.WriteString("## Metadata Issues\n\n")
		for _, ent := range sg.data.Metadata {
			sb.WriteString(fmt.Sprintf("### %s: %s (%d issue", output.TermSafe(ent.Kind), output.TermSafe(ent.Name), len(ent.Findings)))
			if len(ent.Findings) != 1 {
				sb.WriteString("s")
			}
			sb.WriteString(")\n")
			for _, issue := range ent.Findings {
				sb.WriteString("  - " + output.TermSafe(issue.Message) + "\n")
			}
			sb.WriteString("\n")
		}
	}

	// Group file/repository issues by check type, in the report's order
	// (checks by name).
	if len(sg.data.Checks) > 0 {
		sb.WriteString("## Issues by Type\n\n")
	}
	byCheck := sg.issuesByCheck()

	for _, check := range sg.data.Checks {
		issues := byCheck[check.Check]
		if len(issues) == 0 {
			continue
		}

		sb.WriteString(fmt.Sprintf("### %s (%d issue", output.TermSafe(check.Check), len(issues)))
		if len(issues) != 1 {
			sb.WriteString("s")
		}
		sb.WriteString(")\n")

		// Format issues with smart truncation
		sb.WriteString(formatIssuesWithTruncation(issues, sg.maxIssuesBeforeTruncation, sg.minGroupSizeForTruncation))
		sb.WriteString("\n")
	}

	// Summary footer: the report's counts, one per category.
	sb.WriteString("---\n")
	sb.WriteString(fmt.Sprintf("Total: %s in %d of %d file%s, %s, %s\n",
		plural(counts.FileFindings, "issue"), counts.FilesWithFindings, counts.Files, pluralS(counts.Files),
		plural(counts.RepositoryFindings, "repository issue"), plural(counts.MetadataFindings, "metadata issue")))

	return sb.String()
}

// issuesByCheck lists each check's findings over the files, the members and
// the repository, in the report's order.
func (sg *SummaryGenerator) issuesByCheck() map[string][]IssueItem {
	byCheck := make(map[string][]IssueItem, len(sg.data.Checks))
	for i := range sg.data.Files {
		f := &sg.data.Files[i]
		for _, finding := range f.Findings {
			item := IssueItem{Subject: f.Path, Message: finding.Message}
			if f.Archive != "" {
				item.Subject, item.ArchivePath = f.Archive, f.Path
			}
			byCheck[finding.Check] = append(byCheck[finding.Check], item)
		}
	}
	for _, finding := range sg.data.Repository.Findings {
		byCheck[finding.Check] = append(byCheck[finding.Check], IssueItem{Subject: repositoryLabel, Message: finding.Message})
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
func formatIssuesWithTruncation(issues []IssueItem, maxIssues, minGroupSize int) string {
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
func computeGroupingKeys(issue IssueItem, index int) groupedIssue {
	gi := groupedIssue{
		issue: issue,
		index: index,
	}

	// Build full path
	if issue.ArchivePath != "" {
		gi.fullPath = issue.Subject + " -> " + issue.ArchivePath
	} else {
		gi.fullPath = issue.Subject
	}

	// Extract parent path
	gi.parentPath = extractParentPath(gi.fullPath)

	// Normalize message for grouping
	gi.messageKey = normalizeMessageKey(issue.Message)

	return gi
}

// extractParentPath returns the parent directory portion of a path
// "archive.zip -> folder/subfolder/file.txt" -> "archive.zip -> folder/subfolder"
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
func formatIssueItem(item IssueItem) string {
	var sb strings.Builder
	sb.WriteString("  - ")

	if item.ArchivePath != "" {
		// Archive issue: "archive.zip -> inner/file.txt: message"
		sb.WriteString(output.TermSafe(item.Subject))
		sb.WriteString(" -> ")
		sb.WriteString(output.TermSafe(item.ArchivePath))
	} else {
		// File or repository issue
		sb.WriteString(output.TermSafe(item.Subject))
	}

	// Add message if present and different from subject
	if item.Message != "" && item.Message != item.Subject {
		sb.WriteString(": ")
		sb.WriteString(output.TermSafe(item.Message))
	}

	sb.WriteString("\n")
	return sb.String()
}
