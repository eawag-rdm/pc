package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/eawag-rdm/pc/model"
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

	sb.WriteString("=== Package Checker Scan Summary ===\n")
	if sg.location != "" {
		sb.WriteString(fmt.Sprintf("Location: %s\n", report.TermSafe(sg.location)))
	}
	// A scan still running has no timestamp: the line says so, so a copy
	// made mid-scan does not read as a finished clean run.
	sb.WriteString(fmt.Sprintf("Timestamp: %s\n", stamp(sg.data.Timestamp)))
	sb.WriteString("\n")

	counts := sg.data.Summary
	notes, notedFiles, notedFolders := sg.notFullyChecked()

	if counts.FileFindings+counts.RepositoryFindings+counts.MetadataFindings == 0 {
		if len(notes) == 0 {
			sb.WriteString("No issues found.\n")
			return sb.String()
		}
		sb.WriteString("No issues found in what was checked.\n\n")
		sg.writeNotFullyChecked(&sb, notes, notedFiles, notedFolders)
		return sb.String()
	}

	// One section per priority, most urgent first; a level without findings has
	// none.
	for _, level := range counts.ByPriority {
		if level.Findings == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("## %s (%s)\n\n", level.Priority.Label(), report.Plural(level.Findings, "issue")))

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
			sb.WriteString(fmt.Sprintf("### %s: %s (%s)\n", report.TermSafe(ent.Kind), report.TermSafe(ent.Name), report.Plural(len(messages), "issue")))
			for _, msg := range messages {
				sb.WriteString("  - " + report.TermSafe(msg) + "\n")
			}
			sb.WriteString("\n")
		}

		byCheck := sg.issuesByCheck(level.Priority)
		for _, check := range sg.data.Checks {
			issues := byCheck[check.Check]
			if len(issues) == 0 {
				continue
			}
			sb.WriteString(fmt.Sprintf("### %s (%s)\n", report.TermSafe(check.Check), report.Plural(len(issues), "issue")))
			sb.WriteString(formatIssuesWithTruncation(issues, sg.maxIssuesBeforeTruncation, sg.minGroupSizeForTruncation))
			sb.WriteString("\n")
		}
	}

	if len(notes) > 0 {
		sg.writeNotFullyChecked(&sb, notes, notedFiles, notedFolders)
		sb.WriteString("\n")
	}

	// Summary footer: the report's counts, one per category.
	sb.WriteString("---\n")
	sb.WriteString(fmt.Sprintf("Total: %s in %d of %d file%s, %s, %s\n",
		report.Plural(counts.FileFindings, "issue"), counts.FilesWithFindings, counts.Files, pluralS(counts.Files),
		report.Plural(counts.RepositoryFindings, "repository issue"), report.Plural(counts.MetadataFindings, "metadata issue")))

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

// notFullyChecked lists the repository's notes, one per note, then each file,
// member and folder with a note and whether it was skipped, scanned in part or
// both; files and folders count what it listed.
func (sg *summaryGenerator) notFullyChecked() (items []issueItem, files, folders int) {
	repo := &sg.data.Repository
	for _, n := range slices.Concat(repo.Skipped, repo.Incomplete) {
		items = append(items, issueItem{Subject: repositoryLabel, Message: n.Reason})
	}
	for i := range sg.data.Files {
		f := &sg.data.Files[i]
		var status string
		switch skipped, partial := len(f.Skipped) > 0, len(f.Incomplete) > 0; {
		case skipped && partial:
			status = "skipped and scanned in part"
		case skipped:
			status = "skipped"
		case partial:
			status = "scanned in part"
		default:
			continue
		}
		items = append(items, issueItem{Subject: report.Label(f.Archive, f.Path), Message: status})
		if isFolder(f) {
			folders++
		} else {
			files++
		}
	}
	return items, files, folders
}

// folderNote is the type of the note on a folder pc did not enter.
var folderNote = model.Message{Kind: model.Skip, Subtype: model.FolderContents}.Type()

// isFolder reports whether every note on f is that of a folder not entered.
func isFolder(f *report.Subject) bool {
	return len(f.Incomplete) == 0 && !slices.ContainsFunc(f.Skipped, func(n report.Note) bool { return n.Type != folderNote })
}

func (sg *summaryGenerator) writeNotFullyChecked(sb *strings.Builder, items []issueItem, files, folders int) {
	sb.WriteString("## Not fully checked")
	var counts []string
	if files > 0 {
		counts = append(counts, report.Plural(files, "file"))
	}
	if folders > 0 {
		counts = append(counts, report.Plural(folders, "folder"))
	}
	if len(counts) > 0 {
		sb.WriteString(" (" + strings.Join(counts, ", ") + ")")
	}
	sb.WriteString("\n\n")
	sb.WriteString(formatIssuesWithTruncation(items, sg.maxIssuesBeforeTruncation, sg.minGroupSizeForTruncation))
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
		var sb strings.Builder
		for _, issue := range issues {
			sb.WriteString(formatIssueItem(issue))
		}
		return sb.String()
	}

	grouped := make([]groupedIssue, len(issues))
	for i, issue := range issues {
		grouped[i] = computeGroupingKeys(issue, i)
	}

	groups := detectAndGroupIssues(grouped)

	return formatGroupedOutput(groups, maxIssues, minGroupSize)
}

func computeGroupingKeys(issue issueItem, index int) groupedIssue {
	gi := groupedIssue{
		issue: issue,
		index: index,
	}

	gi.parentPath = extractParentPath(issue.Subject)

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
	if idx := strings.Index(msg, " '"); idx != -1 {
		return strings.TrimSpace(msg[:idx])
	}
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
			for _, gi := range group.issues {
				sb.WriteString(formatIssueItem(gi.issue))
			}
		} else {
			// Large group - show first N and truncate
			for i := 0; i < maxIssues; i++ {
				sb.WriteString(formatIssueItem(group.issues[i].issue))
			}

			remaining := len(group.issues) - maxIssues
			sb.WriteString(fmt.Sprintf("  ... and %d more in %s\n", remaining, report.TermSafe(group.displayName)))
		}
	}

	return sb.String()
}

// formatIssueItem formats a single issue for display
func formatIssueItem(item issueItem) string {
	var sb strings.Builder
	sb.WriteString("  - ")
	sb.WriteString(report.TermSafe(item.Subject))

	if item.Message != "" && item.Message != item.Subject {
		sb.WriteString(": ")
		sb.WriteString(report.TermSafe(item.Message))
	}

	sb.WriteString("\n")
	return sb.String()
}
