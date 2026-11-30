package tui

import (
	"encoding/base64"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/atotto/clipboard"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// copyToClipboardOSC52 uses OSC 52 escape sequence to copy to clipboard.
// This works over SSH/tmux when the terminal supports it.
// Writes directly to /dev/tty to bypass tview's terminal capture.
func copyToClipboardOSC52(text string) error {
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer tty.Close()

	encoded := base64.StdEncoding.EncodeToString([]byte(text))
	// OSC 52 sequence: \033]52;c;<base64>\a
	_, err = fmt.Fprintf(tty, "\033]52;c;%s\a", encoded)
	return err
}

// leftPanelSections are the navigation sections in index order. The bound in
// navigateLeftPanelRight and the switch in switchToSelectedLeftPanel are
// keyed by these indices, so a section is added here and there, never in one
// place alone.
var leftPanelSections = []string{"Subjects", "Checks", "PDFs", "Skipped", "Warnings", "Errors", "Metadata", "Rules"}

type App struct {
	app                              *tview.Application
	data                             *report.Report
	subjects                         []int // the subjects list's entries: an index into data.Files, or repoEntry
	subjectsList                     *tview.List
	checksList                       *tview.List
	leftSections                     *tview.TextView // Header bar for Subjects/Checks switching
	leftContent                      *tview.Flex     // Content area for subjects or checks list
	detailsContent                   *tview.TextView // Content for selected section
	info                             *tview.TextView
	controls                         *tview.TextView
	progressBar                      *tview.TextView // Progress bar for scanning
	flex                             *tview.Flex
	leftPanel                        *tview.Flex     // Store reference to left panel for dynamic content
	rightPanel                       *tview.Flex     // Store reference to right panel for dynamic height
	currentView                      string          // "subjects", "checks", or "details"
	current                          int             // Selected entry of the active list (subjects or checks), -1 for none
	selectedSection                  int             // Currently selected details section (0-3)
	selectedLeftPanel                int             // Currently selected left panel (0=subjects, 1=checks)
	startupCallback                  func()          // Called when TUI starts running
	location                         string          // Location/path being scanned (for summary)
	summaryModal                     *tview.Flex     // Modal overlay for summary
	summaryTextView                  *tview.TextView // Scrollable summary content
	summaryVisible                   bool            // Track modal visibility
	summaryIntroText                 string          // Configurable intro text for summary
	summaryMaxIssuesBeforeTruncation int             // Number of issues to show before truncating
	summaryMinGroupSizeForTruncation int             // Minimum group size to trigger truncation
}

// repoEntry is the repository's entry in App.subjects.
const repoEntry = -1

// NewScanningApp creates a new TUI app for live scanning with progress bar
func NewScanningApp() *App {
	// No result yet: an empty report, whose zero timestamp reads "Scanning...".
	app := &App{
		app:               tview.NewApplication(),
		data:              &report.Report{},
		current:           -1,
		currentView:       "subjects",
		selectedSection:   0,
		selectedLeftPanel: 0, // Start with subjects selected
	}
	app.setupUI()

	// Set initial scanning message
	app.updateInfo()
	app.progressBar.SetText("Preparing to scan...")

	return app
}

func (a *App) setupUI() {
	// Create components
	a.subjectsList = tview.NewList().ShowSecondaryText(false)
	a.checksList = tview.NewList().ShowSecondaryText(false)
	a.leftSections = tview.NewTextView().SetDynamicColors(true).SetWrap(true)
	a.leftContent = tview.NewFlex().SetDirection(tview.FlexRow)
	a.detailsContent = tview.NewTextView().SetDynamicColors(true).SetScrollable(true).SetWrap(true)

	// Set up faster scrolling for details content
	a.detailsContent.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		switch event.Key() {
		case tcell.KeyUp:
			// Scroll up by 2 lines
			row, _ := a.detailsContent.GetScrollOffset()
			a.detailsContent.ScrollTo(row-2, 0)
			return nil
		case tcell.KeyDown:
			// Scroll down by 2 lines
			row, _ := a.detailsContent.GetScrollOffset()
			a.detailsContent.ScrollTo(row+2, 0)
			return nil
		}
		return event
	})
	a.info = tview.NewTextView().SetDynamicColors(true)
	a.controls = tview.NewTextView().SetDynamicColors(true).SetWordWrap(true)
	a.progressBar = tview.NewTextView().SetDynamicColors(true)

	// Set up borders and titles
	a.subjectsList.SetBorder(true).SetTitle(" Issues ")
	a.checksList.SetBorder(true).SetTitle(" Issues ")
	a.leftSections.SetBorder(true).SetTitle(" Focused on ")
	a.detailsContent.SetBorder(true).SetTitle(" Details ")
	a.info.SetBorder(true).SetTitle(" Summary ")
	a.controls.SetBorder(true).SetTitle(" Controls ")
	a.progressBar.SetBorder(true).SetTitle(" Scan Progress ")

	// Create left panel with all categories (subjects, checks, skipped, warnings, errors)
	a.leftPanel = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(a.leftSections, 6, 0, false). // Increased height to accommodate all categories
		AddItem(a.leftContent, 0, 1, true)

	a.rightPanel = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(a.info, 8, 0, false).
		AddItem(a.detailsContent, 0, 1, false)

	mainContent := tview.NewFlex().
		AddItem(a.leftPanel, 0, 1, true).
		AddItem(a.rightPanel, 0, 1, false) // Changed ratio to give more space to left panel

	// Main layout - the progress bar always at the bottom
	a.flex = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(a.controls, 3, 0, false).
		AddItem(mainContent, 0, 1, false).
		AddItem(a.progressBar, 3, 0, false)

	// Populate data
	a.populateSubjectsList()
	a.populateChecksList()
	a.populateLeftSections()
	a.showSubjectsPanel() // Start with subjects visible
	a.updateInfo()
	a.updateControls()

	// Set up key bindings
	a.setupKeyBindings()

	// Set up resize handler for responsive sections
	a.setupResizeHandler()

	// Set up summary modal
	a.setupSummaryModal()

	// Set root
	a.app.SetRoot(a.flex, true)
}

func (a *App) populateSubjectsList() {
	a.subjectsList.Clear()

	// The entries are set before the first item is added: adding it calls the
	// changed handler, which reads them.
	a.subjects = nil
	for i := range a.data.Files {
		if len(a.data.Files[i].Findings) > 0 {
			a.subjects = append(a.subjects, i)
		}
	}
	if len(a.data.Repository.Findings) > 0 {
		a.subjects = append(a.subjects, repoEntry)
	}
	for _, e := range a.subjects {
		if e == repoEntry {
			a.subjectsList.AddItem(fmt.Sprintf("Repository (%d)", len(a.data.Repository.Findings)), "", 0, nil)
			continue
		}
		f := &a.data.Files[e]
		a.subjectsList.AddItem(fmt.Sprintf("%s (%d)", safeText(report.Label(f.Archive, f.Path)), len(f.Findings)), "", 0, nil)
	}

	// Set up selection change handler for automatic details update
	a.subjectsList.SetChangedFunc(func(index int, mainText, secondaryText string, shortcut rune) {
		if index >= 0 && index < len(a.subjects) {
			a.current = index
			if a.currentView == "subjects" {
				a.showSubjectDetails()
			}
		}
	})
}

func (a *App) populateChecksList() {
	a.checksList.Clear()

	for _, check := range a.data.Checks {
		a.checksList.AddItem(fmt.Sprintf("%s (%d)", safeText(check.Check), check.Findings), "", 0, nil)
	}

	// Set up selection change handler for automatic details update
	a.checksList.SetChangedFunc(func(index int, mainText, secondaryText string, shortcut rune) {
		if index >= 0 && index < len(a.data.Checks) {
			a.current = index
			if a.currentView == "checks" {
				a.showCheckDetails()
			}
		}
	})
}

// repositoryLabel names the repository wherever a subject's label stands.
const repositoryLabel = "Repository"

// stamp is the report's timestamp as shown; a report without one is the
// placeholder of a scan still running.
func stamp(t time.Time) string {
	if t.IsZero() {
		return "Scanning..."
	}
	return t.UTC().Format(time.RFC3339)
}

func (a *App) updateInfo() {
	s := a.data.Summary
	info := fmt.Sprintf(
		"[yellow]PC Scanner Results[white]\n"+
			"Timestamp: %s\n"+
			"Files: %d  |  With findings: %d  |  Skipped: %d\n"+
			"Findings: %d in files  |  %d repository  |  %d metadata\n"+
			"%s\n"+
			"Errors: %d  |  Warnings: %d",
		stamp(a.data.Timestamp),
		s.Files, s.FilesWithFindings, s.FilesSkipped,
		s.FileFindings, s.RepositoryFindings, s.MetadataFindings,
		output.PriorityCounts(s.ByPriority, priorityText),
		len(a.data.Errors),
		len(a.data.Warnings),
	)

	a.info.SetText(info)
}

func (a *App) updateControls() {
	var controls string

	// Determine if TAB is available (only for Subjects/Checks that can switch to details)
	tabAvailable := a.currentView == "details" || a.currentView == "subjects" || a.currentView == "checks"

	if a.currentView == "details" {
		// When focused on details (right side), no left/right arrow navigation
		if tabAvailable {
			controls = "[yellow]TAB[white]=Issues  [yellow]↑↓[white]=Scroll  [yellow]S[white]=Subjects  [yellow]C[white]=Checks  [yellow]X[white]=Summary  [yellow]Q[white]=Quit"
		} else {
			controls = "[yellow]↑↓[white]=Scroll  [yellow]S[white]=Subjects  [yellow]C[white]=Checks  [yellow]X[white]=Summary  [yellow]Q[white]=Quit"
		}
	} else {
		// When focused on left side, show category navigation
		if tabAvailable {
			controls = "[yellow]TAB[white]=Details  [yellow]←→[white]=Categories  [yellow]↑↓[white]=Navigate  [yellow]S[white]=Subjects  [yellow]C[white]=Checks  [yellow]X[white]=Summary  [yellow]Q[white]=Quit"
		} else {
			controls = "[yellow]←→[white]=Categories  [yellow]↑↓[white]=Navigate  [yellow]S[white]=Subjects  [yellow]C[white]=Checks  [yellow]X[white]=Summary  [yellow]Q[white]=Quit"
		}
	}

	a.controls.SetText(controls)
}

func (a *App) setupResizeHandler() {
	// Set up a periodic refresh to check for size changes
	// This will handle terminal resize events
	// Width monitoring is no longer needed since detailsSections is removed
}

func (a *App) setupKeyBindings() {
	a.app.SetInputCapture(func(event *tcell.EventKey) *tcell.EventKey {
		// Handle summary modal input separately
		if a.summaryVisible {
			switch event.Key() {
			case tcell.KeyEsc:
				a.hideSummaryModal()
				return nil
			}
			switch event.Rune() {
			case 'x', 'X', 'q', 'Q':
				a.hideSummaryModal()
				return nil
			}
			// Allow scrolling in the modal
			return event
		}

		switch event.Key() {
		case tcell.KeyTab:
			a.switchFocus()
			return nil
		case tcell.KeyEsc, tcell.KeyCtrlC:
			a.app.Stop()
			return nil
		}

		switch event.Rune() {
		case 'q', 'Q':
			a.app.Stop()
			return nil
		case 's', 'S':
			a.focusSubjects()
			return nil
		case 'c', 'C':
			a.focusChecks()
			return nil
		case 'd', 'D':
			if a.current >= 0 {
				a.focusDetails()
			}
			return nil
		case 'x', 'X':
			a.showSummaryModal()
			return nil
		}

		// Handle arrow keys for navigation
		switch event.Key() {
		case tcell.KeyLeft:
			// Only navigate categories when focused on left side
			if a.currentView != "details" {
				a.navigateLeftPanelLeft()
			}
			return nil
		case tcell.KeyRight:
			// Only navigate categories when focused on left side
			if a.currentView != "details" {
				a.navigateLeftPanelRight()
			}
			return nil
		}

		return event
	})
}

func (a *App) switchFocus() {
	switch a.currentView {
	case "subjects", "checks":
		// Switch from left panel (navigation) to right panel (content)
		if a.current >= 0 {
			a.focusDetails()
		} else {
			// If no subject selected, stay in left panel but ensure proper focus
			if a.selectedLeftPanel == 0 {
				a.focusSubjects()
			} else {
				a.focusChecks()
			}
		}
	case "details":
		// Switch from right panel (content) back to left panel (navigation)
		if a.selectedLeftPanel == 0 {
			a.focusSubjects()
		} else {
			a.focusChecks()
		}
	}
}

func (a *App) focusSubjects() {
	a.currentView = "subjects"
	a.selectedLeftPanel = 0
	a.populateLeftSections()
	a.showSubjectsPanel()
	a.app.SetFocus(a.subjectsList)
	// Set colors: left navigation header = yellow, subjects list = green, others = white
	a.leftSections.SetBorderColor(tcell.ColorYellow)
	a.subjectsList.SetBorderColor(tcell.ColorGreen)
	a.checksList.SetBorderColor(tcell.ColorWhite)
	a.detailsContent.SetBorderColor(tcell.ColorWhite)
	a.updateControls()
}

func (a *App) focusChecks() {
	a.currentView = "checks"
	a.selectedLeftPanel = 1
	a.populateLeftSections()
	a.showChecksPanel()
	a.app.SetFocus(a.checksList)
	// Set colors: left navigation header = yellow, checks list = green, others = white
	a.leftSections.SetBorderColor(tcell.ColorYellow)
	a.subjectsList.SetBorderColor(tcell.ColorWhite)
	a.checksList.SetBorderColor(tcell.ColorGreen)
	a.detailsContent.SetBorderColor(tcell.ColorWhite)
	a.updateControls()
}

func (a *App) focusDetails() {
	a.currentView = "details"
	a.app.SetFocus(a.detailsContent)
	// Set colors: details sections header = yellow, details content = green, others = white
	a.leftSections.SetBorderColor(tcell.ColorWhite)
	a.subjectsList.SetBorderColor(tcell.ColorWhite)
	a.checksList.SetBorderColor(tcell.ColorWhite)
	a.detailsContent.SetBorderColor(tcell.ColorGreen)
	a.updateControls()
}

func (a *App) formatSectionsResponsive(sectionTexts []string) (string, int) {
	// Get the terminal width for the sections area
	// Use a reasonable default width since detailsSections is removed
	width := 80

	availableWidth := width - 4 // Account for borders and padding

	// Ensure minimum width
	if availableWidth < 20 {
		availableWidth = 60 // Fallback for initialization phase
	}

	// Remove color codes to calculate actual text length
	stripColors := func(text string) string {
		// Simple color stripping - remove [color] and [-:-] patterns
		result := text
		for {
			start := strings.Index(result, "[")
			if start == -1 {
				break
			}
			end := strings.Index(result[start:], "]")
			if end == -1 {
				break
			}
			result = result[:start] + result[start+end+1:]
		}
		return result
	}

	// Try to fit all sections on one line first
	singleLine := strings.Join(sectionTexts, "  ")
	if len(stripColors(singleLine)) <= availableWidth {
		return singleLine, 1
	}

	// If too wide, wrap to multiple lines
	lines := []string{}
	currentLine := ""

	for _, section := range sectionTexts {
		testLine := currentLine
		if testLine != "" {
			testLine += "  "
		}
		testLine += section

		if len(stripColors(testLine)) <= availableWidth {
			currentLine = testLine
		} else {
			// Start new line
			if currentLine != "" {
				lines = append(lines, currentLine)
			}
			currentLine = section
		}
	}

	// Add the last line
	if currentLine != "" {
		lines = append(lines, currentLine)
	}

	return strings.Join(lines, "\n"), len(lines)
}

func (a *App) populateLeftSections() {
	var sectionTexts []string

	for i, section := range leftPanelSections {
		var count int
		switch i {
		case 0: // Subjects
			count = len(a.subjects)
		case 1: // Checks
			count = len(a.data.Checks)
		case 2: // PDFs
			count = len(a.data.PDFFiles)
		case 3: // Skipped
			count = a.data.Summary.FilesSkipped
		case 4: // Warnings
			count = len(a.data.Warnings)
		case 5: // Errors
			count = len(a.data.Errors)
		case 6: // Metadata
			count = len(a.data.Metadata)
		case 7: // Rules
			count = len(a.data.Rules)
		}

		var sectionText string
		if i == a.selectedLeftPanel {
			sectionText = fmt.Sprintf("[black:white]%s (%d)[-:-]", section, count)
		} else {
			sectionText = fmt.Sprintf("[white]%s (%d)", section, count)
		}
		sectionTexts = append(sectionTexts, sectionText)
	}

	// Check if sections fit on one line, otherwise wrap them (same logic as right sections)
	sectionsDisplay, _ := a.formatSectionsResponsive(sectionTexts)
	a.leftSections.SetText(sectionsDisplay)
}

func (a *App) showSubjectsPanel() {
	a.leftContent.Clear()
	a.leftContent.SetDirection(tview.FlexRow).
		AddItem(a.subjectsList, 0, 1, true)
}

func (a *App) showChecksPanel() {
	a.leftContent.Clear()
	a.leftContent.SetDirection(tview.FlexRow).
		AddItem(a.checksList, 0, 1, true)
}

func (a *App) showEmptyLeftPanel(title string) {
	a.leftContent.Clear()
	emptyView := tview.NewTextView().SetDynamicColors(true)
	emptyView.SetText(fmt.Sprintf("[dim]%s[white]\n\n[dim]Details shown in right panel[white]", title))
	emptyView.SetBorder(true).SetTitle(fmt.Sprintf(" %s ", title))
	a.leftContent.SetDirection(tview.FlexRow).
		AddItem(emptyView, 0, 1, true)
}

func (a *App) showSubjectDetails() {
	if a.current < 0 || a.current >= len(a.subjects) {
		a.detailsContent.SetText("[dim]No subject selected[white]")
		return
	}

	var findings []report.Finding
	var sb strings.Builder
	if e := a.subjects[a.current]; e == repoEntry {
		findings = a.data.Repository.Findings
		sb.Grow(256 + len(findings)*100) // Pre-allocate estimated size
		sb.WriteString("[yellow]Subject: " + repositoryLabel + "[white]\n")
	} else {
		subject := &a.data.Files[e]
		findings = subject.Findings
		sb.Grow(256 + len(findings)*100) // Pre-allocate estimated size
		sb.WriteString("[yellow]Subject: ")
		sb.WriteString(safeText(subject.Name))
		sb.WriteString("[white]\n")
		if subject.Archive != "" {
			sb.WriteString("Archive: ")
			sb.WriteString(safeText(subject.Archive))
			sb.WriteString("\n")
		}
		sb.WriteString("Path: ")
		sb.WriteString(safeText(subject.Path))
		sb.WriteString("\n")
	}

	sb.WriteString(fmt.Sprintf("\n[green]Issues (%d):[white]\n", len(findings)))

	// A rule's message is shown under the first finding that names the rule.
	var shown map[string]bool
	for i, issue := range findings {
		sb.WriteString(fmt.Sprintf("\n[cyan]%d.[white] %s [cyan]%s[white]\n", i+1, priorityTag(issue.Priority), safeText(issue.Check)))
		sb.WriteString("   ")
		sb.WriteString(safeText(issue.Message))
		sb.WriteString("\n")
		for _, rule := range issue.Rules {
			msg := a.ruleMessage(rule)
			if msg == "" || shown[rule] {
				continue
			}
			if shown == nil {
				shown = make(map[string]bool)
			}
			shown[rule] = true
			sb.WriteString("   [dim]")
			sb.WriteString(safeText(rule + ": " + msg))
			sb.WriteString("[white]\n")
		}
	}

	a.detailsContent.SetText(sb.String())
}

// priorityColors colours the levels by position, most urgent first; the
// levels past the list stay plain, so renaming a level changes nothing.
var priorityColors = [...]string{"red", "yellow"}

// priorityText is text in p's colour.
func priorityText(p model.Priority, text string) string {
	color := "white"
	if i := slices.Index(model.Priorities(), p); i >= 0 && i < len(priorityColors) {
		color = priorityColors[i]
	}
	return "[" + color + "]" + safeText(text) + "[white]"
}

// priorityTag is p's label in brackets and in p's colour, e.g. [Must fix].
func priorityTag(p model.Priority) string {
	return priorityText(p, "["+p.Label()+"]")
}

// ruleMessage is the message of the rule named name, "" when it has none.
func (a *App) ruleMessage(name string) string {
	i, ok := slices.BinarySearchFunc(a.data.Rules, name, func(rc report.RuleCount, name string) int {
		return strings.Compare(rc.Rule, name)
	})
	if !ok {
		return ""
	}
	return a.data.Rules[i].Message
}

func (a *App) showCheckDetails() {
	if a.current < 0 || a.current >= len(a.data.Checks) {
		a.detailsContent.SetText("[dim]No check selected[white]")
		return
	}
	check := a.data.Checks[a.current]

	// Use strings.Builder with pre-allocation
	var sb strings.Builder
	sb.Grow(128 + check.Findings*150)

	sb.WriteString("[yellow]Check: ")
	sb.WriteString(safeText(check.Check))
	sb.WriteString("[white]\n")
	sb.WriteString(fmt.Sprintf("\n[green]Issues (%d):[white]\n", check.Findings))

	// The check's findings over the files, the members and the repository,
	// in the report's order.
	n := 0
	write := func(label string, fs []report.Finding) {
		for _, f := range fs {
			if f.Check != check.Check {
				continue
			}
			n++
			sb.WriteString(fmt.Sprintf("\n[cyan]%d.[white] %s [cyan]%s[white]\n", n, priorityTag(f.Priority), label))
			sb.WriteString("   ")
			sb.WriteString(safeText(f.Message))
			sb.WriteString("\n")
		}
	}
	for i := range a.data.Files {
		if f := &a.data.Files[i]; len(f.Findings) > 0 {
			write(safeText(report.Label(f.Archive, f.Path)), f.Findings)
		}
	}
	write(repositoryLabel, a.data.Repository.Findings)

	a.detailsContent.SetText(sb.String())
}

func (a *App) showSkippedDetails() {
	content := a.getSkippedContent()
	a.detailsContent.SetText(content)
}

func (a *App) showWarningsDetails() {
	content := a.getWarningsContent()
	a.detailsContent.SetText(content)
}

func (a *App) showErrorsDetails() {
	content := a.getErrorsContent()
	a.detailsContent.SetText(content)
}

func (a *App) showPDFsDetails() {
	content := a.getPDFsContent()
	a.detailsContent.SetText(content)
}

func (a *App) getPDFsContent() string {
	if len(a.data.PDFFiles) == 0 {
		return "[dim]No PDF files found[white]"
	}

	var sb strings.Builder
	sb.Grow(64 + len(a.data.PDFFiles)*80)

	sb.WriteString(fmt.Sprintf("[yellow]PDF Files (%d):[white]\n\n", len(a.data.PDFFiles)))
	for i, file := range a.data.PDFFiles {
		sb.WriteString(fmt.Sprintf("[cyan]%d.[white] %s\n", i+1, safeText(report.Label(file.Archive, file.Path))))
	}
	return sb.String()
}

func (a *App) navigateLeftPanelLeft() {
	if a.selectedLeftPanel > 0 {
		a.selectedLeftPanel--
		a.populateLeftSections()
		a.switchToSelectedLeftPanel()
		a.updateControls()
	}
}

func (a *App) navigateLeftPanelRight() {
	if a.selectedLeftPanel < len(leftPanelSections)-1 {
		a.selectedLeftPanel++
		a.populateLeftSections()
		a.switchToSelectedLeftPanel()
		a.updateControls()
	}
}

func (a *App) switchToSelectedLeftPanel() {
	// Reset all colors to white
	a.subjectsList.SetBorderColor(tcell.ColorWhite)
	a.checksList.SetBorderColor(tcell.ColorWhite)
	a.detailsContent.SetBorderColor(tcell.ColorWhite)

	// Set navigation header to yellow
	a.leftSections.SetBorderColor(tcell.ColorYellow)

	switch a.selectedLeftPanel {
	case 0: // Subjects
		a.currentView = "subjects"
		a.showSubjectsPanel()
		a.app.SetFocus(a.subjectsList)
		a.subjectsList.SetBorderColor(tcell.ColorGreen)
		a.updateDetailsForCurrentSelection()

	case 1: // Checks
		a.currentView = "checks"
		a.showChecksPanel()
		a.app.SetFocus(a.checksList)
		a.checksList.SetBorderColor(tcell.ColorGreen)
		a.updateDetailsForCurrentSelection()

	case 2: // PDFs
		a.currentView = "pdfs"
		a.showEmptyLeftPanel("PDF Files")
		a.showPDFsDetails()
		a.app.SetFocus(a.detailsContent)
		a.detailsContent.SetBorderColor(tcell.ColorGreen)

	case 3: // Skipped
		a.currentView = "skipped"
		a.showEmptyLeftPanel("Skipped Files")
		a.showSkippedDetails()
		a.app.SetFocus(a.detailsContent)
		a.detailsContent.SetBorderColor(tcell.ColorGreen)

	case 4: // Warnings
		a.currentView = "warnings"
		a.showEmptyLeftPanel("Warnings")
		a.showWarningsDetails()
		a.app.SetFocus(a.detailsContent)
		a.detailsContent.SetBorderColor(tcell.ColorGreen)

	case 5: // Errors
		a.currentView = "errors"
		a.showEmptyLeftPanel("Errors")
		a.showErrorsDetails()
		a.app.SetFocus(a.detailsContent)
		a.detailsContent.SetBorderColor(tcell.ColorGreen)

	case 6: // Metadata
		a.currentView = "metadata"
		a.showEmptyLeftPanel("Metadata")
		a.showMetadataDetails()
		a.app.SetFocus(a.detailsContent)
		a.detailsContent.SetBorderColor(tcell.ColorGreen)

	case 7: // Rules
		a.currentView = "rules"
		a.showEmptyLeftPanel("Rules")
		a.showRulesDetails()
		a.app.SetFocus(a.detailsContent)
		a.detailsContent.SetBorderColor(tcell.ColorGreen)
	}
}

func (a *App) updateDetailsForCurrentSelection() {
	// Get the currently selected item from the active list
	if a.currentView == "subjects" {
		currentIndex := a.subjectsList.GetCurrentItem()
		if currentIndex >= 0 && currentIndex < len(a.subjects) {
			a.current = currentIndex
			// Update details panel with selected subject
			a.showSubjectDetails()
		}
	} else if a.currentView == "checks" {
		currentIndex := a.checksList.GetCurrentItem()
		if currentIndex >= 0 && currentIndex < len(a.data.Checks) {
			a.current = currentIndex
			// Update details panel with selected check
			a.showCheckDetails()
		}
	}
}

// skipCount is the number of skip notices, over the files, the members and
// the repository; the counts shown are files (Summary.FilesSkipped).
func (a *App) skipCount() int {
	n := len(a.data.Repository.Skipped)
	for i := range a.data.Files {
		n += len(a.data.Files[i].Skipped)
	}
	return n
}

func (a *App) getSkippedContent() string {
	total := a.skipCount()
	if total == 0 {
		return "[dim]No skipped files[white]"
	}

	var sb strings.Builder
	sb.Grow(64 + total*100)

	sb.WriteString(fmt.Sprintf("[yellow]Skipped Files (%d):[white]\n\n", a.data.Summary.FilesSkipped))
	n := 0
	write := func(label string, ss []report.Skip) {
		for _, skip := range ss {
			n++
			sb.WriteString(fmt.Sprintf("[cyan]%d.[white] %s\n", n, label))
			if skip.Check != "" {
				sb.WriteString("   [dim]Check: ")
				sb.WriteString(safeText(skip.Check))
				sb.WriteString("[white]\n")
			}
			sb.WriteString("   [dim]Reason: ")
			sb.WriteString(safeText(skip.Reason))
			sb.WriteString("[white]\n\n")
		}
	}
	for i := range a.data.Files {
		if f := &a.data.Files[i]; len(f.Skipped) > 0 {
			write(safeText(report.Label(f.Archive, f.Path)), f.Skipped)
		}
	}
	write(repositoryLabel, a.data.Repository.Skipped)
	return sb.String()
}

func (a *App) getWarningsContent() string {
	if len(a.data.Warnings) == 0 {
		return "[dim]No warnings[white]"
	}

	var sb strings.Builder
	sb.Grow(64 + len(a.data.Warnings)*100)

	sb.WriteString(fmt.Sprintf("[yellow]Warnings (%d):[white]\n\n", len(a.data.Warnings)))
	for i, warning := range a.data.Warnings {
		sb.WriteString(fmt.Sprintf("[yellow]%d.[white] %s %s\n", i+1, safeText("["+warning.Timestamp+"]"), noticeText(warning)))
	}
	return sb.String()
}

func (a *App) getErrorsContent() string {
	if len(a.data.Errors) == 0 {
		return "[dim]No errors[white]"
	}

	var sb strings.Builder
	sb.Grow(64 + len(a.data.Errors)*100)

	sb.WriteString(fmt.Sprintf("[red]Errors (%d):[white]\n\n", len(a.data.Errors)))
	for i, err := range a.data.Errors {
		sb.WriteString(fmt.Sprintf("[red]%d.[white] %s %s\n", i+1, safeText("["+err.Timestamp+"]"), noticeText(err)))
	}
	return sb.String()
}

// noticeText is a notice's message, after the file it concerns when it names
// one, as plain and HTML show it.
func noticeText(n report.Notice) string {
	name := n.Name
	if n.Path != "" {
		name = report.Label(n.Archive, n.Path)
	}
	if name == "" {
		return safeText(n.Message)
	}
	return safeText(name + ": " + n.Message)
}

func (a *App) showMetadataDetails() {
	a.detailsContent.SetText(a.getMetadataContent())
}

func (a *App) getMetadataContent() string {
	if len(a.data.Metadata) == 0 {
		return "[dim]No metadata issues[white]"
	}

	total := a.data.Summary.MetadataFindings

	var sb strings.Builder
	sb.Grow(64 + total*120)
	sb.WriteString(fmt.Sprintf("[yellow]Metadata Issues (%d):[white]\n", total))

	for _, ent := range a.data.Metadata {
		sb.WriteString(fmt.Sprintf("\n[green]%s: %s[white]\n", safeText(ent.Kind), safeText(ent.Name)))
		for i, issue := range ent.Findings {
			sb.WriteString(fmt.Sprintf("[cyan]%d.[white] %s [cyan]%s[white]\n", i+1, priorityTag(issue.Priority), safeText(issue.Check)))
			sb.WriteString("   ")
			sb.WriteString(safeText(issue.Message))
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

func (a *App) showRulesDetails() {
	a.detailsContent.SetText(a.getRulesContent())
}

// ruleHit is one subject a rule flagged and the number of its findings that
// name the rule.
type ruleHit struct {
	label string // safe for display
	n     int
}

func (a *App) getRulesContent() string {
	if len(a.data.Rules) == 0 {
		return "[dim]No rule attribution[white]"
	}

	// The subjects of each rule, in the report's order, and the number of
	// findings that name a rule (one finding of two rules counts once): one
	// pass over the findings.
	hits := make(map[string][]ruleHit, len(a.data.Rules))
	counts := make(map[string]int)
	total := 0
	add := func(label string, fs []report.Finding) {
		clear(counts)
		for _, f := range fs {
			if len(f.Rules) > 0 {
				total++
			}
			for _, rule := range f.Rules {
				counts[rule]++
			}
		}
		for rule, n := range counts {
			hits[rule] = append(hits[rule], ruleHit{label: label, n: n})
		}
	}
	for i := range a.data.Files {
		if f := &a.data.Files[i]; len(f.Findings) > 0 {
			add(safeText(report.Label(f.Archive, f.Path)), f.Findings)
		}
	}
	add(repositoryLabel, a.data.Repository.Findings)

	subjects := 0
	for _, rule := range a.data.Rules {
		subjects += len(hits[rule.Rule])
	}

	var sb strings.Builder
	sb.Grow(64 + len(a.data.Rules)*80 + subjects*100)
	sb.WriteString(fmt.Sprintf("[yellow]Rule Issues (%d):[white]\n", total))

	for _, rule := range a.data.Rules {
		sb.WriteString(fmt.Sprintf("\n[green]%s (%d)[white]\n", safeText(rule.Rule), rule.Findings))
		if rule.Message != "" {
			sb.WriteString(safeText(rule.Message))
			sb.WriteString("\n")
		}
		sb.WriteString("[dim]Check: ")
		sb.WriteString(safeText(rule.Check))
		sb.WriteString("[white]\n")
		sb.WriteString("[dim]Priority:[white] ")
		sb.WriteString(priorityText(rule.Priority, rule.Priority.Label()))
		sb.WriteString("\n")
		for i, hit := range hits[rule.Rule] {
			sb.WriteString(fmt.Sprintf("[cyan]%d.[white] %s [dim](%d)[white]\n", i+1, hit.label, hit.n))
		}
	}
	return sb.String()
}

func (a *App) UpdateProgress(current, total int, message string) {
	if total == 0 {
		a.app.QueueUpdateDraw(func() { a.progressBar.SetText("Initializing scan...") })
		return
	}

	// Ensure current doesn't exceed total
	if current > total {
		current = total
	}

	percentage := float64(current) / float64(total) * 100
	barWidth := 40 // Width of the progress bar (shorter to fit more text)
	filledWidth := int(float64(barWidth) * float64(current) / float64(total))

	// Create progress bar visual
	bar := ""
	for i := 0; i < barWidth; i++ {
		if i < filledWidth {
			bar += "█"
		} else {
			bar += "░"
		}
	}

	// Use different colors for completed vs in-progress
	var progressText string
	if current == total && current > 0 {
		// Scan completed - show green
		progressText = fmt.Sprintf("[yellow]Progress:[white] %d/%d (%.1f%%) [green]%s[white] [green]%s[white]",
			current, total, percentage, bar, safeText(message))
	} else {
		// Scan in progress - normal colors
		progressText = fmt.Sprintf("[yellow]Progress:[white] %d/%d (%.1f%%) [green]%s[white] %s",
			current, total, percentage, bar, safeText(message))
	}

	// Called from the scan goroutine: widgets are touched only on the event loop.
	a.app.QueueUpdateDraw(func() { a.progressBar.SetText(progressText) })
}

// UpdateScanProgress draws one progress report from the scan engine. The engine
// reports which phase it is in and how far along the run is; the wording is the
// frontend's, and this is where it lives.
func (a *App) UpdateScanProgress(p model.Progress) {
	a.UpdateProgress(p.Current, p.Total, progressLabel(p))
}

// progressLabel words one progress report for the progress bar.
func progressLabel(p model.Progress) string {
	switch p.Phase {
	case model.PhaseFileChecks:
		// The phase announces itself before anything of it has run, then
		// reports the files it has behind it.
		if p.Start {
			return "Running file checks..."
		}
		return fmt.Sprintf("Running file tests... (%d/%d)", p.Current, p.Total)
	case model.PhaseArchiveFileList:
		return "Running archive file list tests..."
	case model.PhaseArchiveContent:
		return "Running archive content tests..."
	case model.PhaseRepository:
		return "Running repository tests..."
	case model.PhaseFinalizing:
		return "Finalizing results..."
	default:
		// A phase this build does not know still has to leave the bar labelled.
		return "Scanning..."
	}
}

func (a *App) UpdateData(newData *report.Report) {
	// Called from the scan goroutine: state and widgets are touched only on the event loop.
	a.app.QueueUpdateDraw(func() { a.showReport(newData) })
}

// showReport puts a finished report on screen; it runs on the event loop.
func (a *App) showReport(newData *report.Report) {
	a.data = newData
	a.current = -1

	// The last progress report said "Finalizing results..."; the report
	// replaces it, or the bar would read as still working.
	a.progressBar.SetText("[green]Scan complete:[white] " + plural(newData.Summary.Files, "file"))

	a.populateSubjectsList()
	a.populateChecksList()
	a.populateLeftSections() // Update navigation counts
	a.updateInfo()

	// Auto-select first subject if available
	a.autoSelectFirstSubject()

	// Focus the navigation panel so user can immediately start navigating
	a.focusSubjects()
}

func (a *App) autoSelectFirstSubject() {
	// Auto-select first subject if any subjects are available
	if len(a.subjects) > 0 {
		a.current = 0
		a.subjectsList.SetCurrentItem(0)
		// Explicitly update details for the selected subject
		a.showSubjectDetails()
	}
}

func (a *App) SetStartupCallback(callback func()) {
	a.startupCallback = callback
}

// Stop closes the viewer, from any goroutine; Run then returns.
func (a *App) Stop() {
	a.app.Stop()
}

func (a *App) Run() error {
	// Start the startup callback after a brief delay to ensure TUI is ready
	if a.startupCallback != nil {
		go func() {
			// Small delay to ensure TUI event loop is started
			time.Sleep(50 * time.Millisecond)
			a.startupCallback()
		}()
	}
	return a.app.Run()
}

// SetLocation sets the location/path being scanned (used in summary)
func (a *App) SetLocation(location string) {
	a.location = location
}

// SetSummaryIntroText sets the introductory text shown at the top of the summary
func (a *App) SetSummaryIntroText(text string) {
	a.summaryIntroText = text
}

// SetSummaryMaxIssuesBeforeTruncation sets the number of issues to show before truncating
func (a *App) SetSummaryMaxIssuesBeforeTruncation(n int) {
	a.summaryMaxIssuesBeforeTruncation = n
}

// SetSummaryMinGroupSizeForTruncation sets the minimum group size to trigger truncation
func (a *App) SetSummaryMinGroupSizeForTruncation(n int) {
	a.summaryMinGroupSizeForTruncation = n
}

// setupSummaryModal creates the modal overlay for the copy-paste summary
func (a *App) setupSummaryModal() {
	// Create the text view for summary content
	a.summaryTextView = tview.NewTextView().
		SetDynamicColors(true).
		SetScrollable(true).
		SetWrap(true)
	a.summaryTextView.SetBorder(true).SetTitle(" Summary (copied to clipboard) ")

	// Create instructions text
	instructions := tview.NewTextView().
		SetDynamicColors(true).
		SetText("[yellow]Press ESC or X to close[white]  |  [yellow]↑↓[white] to scroll")
	instructions.SetTextAlign(tview.AlignCenter)

	// Create the modal container
	innerFlex := tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(a.summaryTextView, 0, 1, true).
		AddItem(instructions, 1, 0, false)
	innerFlex.SetBorder(true).SetTitle(" Copy-Paste Summary ")
	innerFlex.SetBorderColor(tcell.ColorYellow)

	// Create centered modal with padding
	a.summaryModal = tview.NewFlex().SetDirection(tview.FlexRow).
		AddItem(nil, 2, 0, false). // Top padding
		AddItem(tview.NewFlex().
			AddItem(nil, 4, 0, false). // Left padding
			AddItem(innerFlex, 0, 1, true).
			AddItem(nil, 4, 0, false), // Right padding
						0, 1, true).
		AddItem(nil, 2, 0, false) // Bottom padding
}

// showSummaryModal generates the summary, copies to clipboard, and shows the modal
func (a *App) showSummaryModal() {
	if a.summaryVisible {
		return
	}

	// Generate the summary
	generator := newSummaryGenerator(a.data, a.location, a.summaryIntroText, a.summaryMaxIssuesBeforeTruncation, a.summaryMinGroupSizeForTruncation)
	summary := generator.generate()

	// Try to copy to clipboard
	clipboardStatus := ""
	if err := clipboard.WriteAll(summary); err != nil {
		// Fallback to OSC 52 for remote/tmux environments
		if osc52Err := copyToClipboardOSC52(summary); osc52Err != nil {
			clipboardStatus = "\n\n[red]Note: Could not copy to clipboard: " + safeText(err.Error()) + "[white]"
			a.summaryTextView.SetTitle(" Summary (clipboard unavailable) ")
		} else {
			clipboardStatus = "\n\n[yellow]Note: Used OSC 52 for clipboard (works if terminal supports it)[white]"
			a.summaryTextView.SetTitle(" Summary (OSC 52 clipboard) ")
		}
	} else {
		a.summaryTextView.SetTitle(" Summary (copied to clipboard) ")
	}

	// Set the summary text
	a.summaryTextView.SetText(summaryDisplayText(summary) + clipboardStatus)
	a.summaryTextView.ScrollToBeginning()

	// Show the modal by replacing the root
	a.summaryVisible = true
	a.app.SetRoot(a.summaryModal, true)
	a.app.SetFocus(a.summaryTextView)
}

// hideSummaryModal hides the modal and returns to the main view
func (a *App) hideSummaryModal() {
	if !a.summaryVisible {
		return
	}

	a.summaryVisible = false
	a.app.SetRoot(a.flex, true)

	// Restore focus to previous view
	switch a.currentView {
	case "subjects":
		a.app.SetFocus(a.subjectsList)
	case "checks":
		a.app.SetFocus(a.checksList)
	case "details":
		a.app.SetFocus(a.detailsContent)
	default:
		a.app.SetFocus(a.subjectsList)
	}
}

// tagBreak follows every '[' of untrusted text: tview opens a tag only when
// the byte after '[' is a letter, digit, '"', '#', ':' or '-', and U+034F
// (combining grapheme joiner) is invisible, zero-width and no line break.
const tagBreak = "\u034f"

// safeText prepares untrusted text for a tview widget. tview.Escape is not
// enough: it skips tags whose URL field holds other characters, and those
// reach the terminal as OSC 8 hyperlinks. Text ending in a non-ASCII rune also
// gets a final tagBreak, so a Prepend rune cannot join a tag written after it.
func safeText(s string) string {
	s = output.TermSafe(s)
	nonASCIIEnd := s != "" && s[len(s)-1] >= utf8.RuneSelf
	if !nonASCIIEnd && !strings.Contains(s, "[") {
		return s
	}
	s = strings.ReplaceAll(s, "[", "["+tagBreak)
	if nonASCIIEnd {
		s += tagBreak
	}
	return s
}

// summaryDisplayText makes the summary safe for display line by line, so it
// keeps its layout on screen.
func summaryDisplayText(summary string) string {
	lines := strings.Split(summary, "\n")
	for i, line := range lines {
		lines[i] = safeText(line)
	}
	return strings.Join(lines, "\n")
}
