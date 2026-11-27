package tui

import (
	"path"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/metadata"
	"github.com/eawag-rdm/pc/pkg/output/report"
	"github.com/eawag-rdm/pc/pkg/structs"
	"github.com/rivo/tview"
)

// newTestApp is the app main.go shows when a scan ends: NewScanningApp, then
// the report UpdateData hands the event loop.
func newTestApp(data *report.Report) *App {
	app := NewScanningApp()
	app.showReport(data)
	return app
}

// TestRulesPanelRendersRuleAttribution asserts the RENDERED details text after
// switching to the Rules section, not the section index.
//
// An index-only assertion is worthless here: bumping the navigation bound in
// navigateLeftPanelRight without wiring case 7 in switchToSelectedLeftPanel
// leaves the section selectable, counted in the header bar, and still showing
// the PREVIOUS panel's content. An index assertion passes against exactly that
// broken state. Only reading detailsContent proves the rule data reaches the
// screen.
func TestRulesPanelRendersRuleAttribution(t *testing.T) {
	archive := localFile("archive.zip")
	data := buildReport([]structs.Message{
		found(memberOf(archive, "inner.txt"), "IsFreeOfKeywords", "Found 'PASSWORD'", "sensitive-content"),
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'SECRET'", "sensitive-content"),
	}, archive)

	app := newTestApp(data)

	app.selectedLeftPanel = 7
	app.switchToSelectedLeftPanel()

	if app.currentView != "rules" {
		t.Fatalf("Expected currentView 'rules' after switch, got %q", app.currentView)
	}

	rendered := app.detailsContent.GetText(true)

	for _, want := range []string{
		"Rule Issues (2)", // the findings that name a rule
		"sensitive-content",
		"IsFreeOfKeywords",
		"archive.zip > inner.txt",
		"config.yaml",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("Details content missing %q, got:\n%s", want, rendered)
		}
	}

	// The navigation chip counts the section it switches to.
	app.populateLeftSections()
	if sections := app.leftSections.GetText(true); !strings.Contains(sections, "Rules (1)") {
		t.Errorf("Left sections missing rule count, got:\n%s", sections)
	}
}

// TestRulesPanelEmptyState pins the guard for a run without rule attribution:
// the panel renders its own placeholder instead of an empty document.
func TestRulesPanelEmptyState(t *testing.T) {
	app := newTestApp(buildReport(nil))

	app.selectedLeftPanel = 7
	app.switchToSelectedLeftPanel()

	rendered := app.detailsContent.GetText(true)
	if !strings.Contains(rendered, "No rule attribution") {
		t.Errorf("Empty rule section missing placeholder, got:\n%s", rendered)
	}

	app.populateLeftSections()
	if sections := app.leftSections.GetText(true); !strings.Contains(sections, "Rules (0)") {
		t.Errorf("Left sections missing empty rule count, got:\n%s", sections)
	}
}

// TestRulesSectionIsReachable pins the navigation bound: Metadata (6) was the
// last section before Rules, so one step right must land on Rules (7) and a
// further step must not move past it.
func TestRulesSectionIsReachable(t *testing.T) {
	app := newTestApp(buildReport([]structs.Message{
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'PASSWORD'", "sensitive-content"),
	}))

	app.selectedLeftPanel = 6 // Metadata, the last section before Rules
	app.navigateLeftPanelRight()

	if app.selectedLeftPanel != 7 {
		t.Fatalf("Expected Rules section (7) after navigating right, got %d", app.selectedLeftPanel)
	}

	app.navigateLeftPanelRight()

	if app.selectedLeftPanel != 7 {
		t.Errorf("Navigation moved past the last section: got %d, want 7", app.selectedLeftPanel)
	}
}

// TestSummaryOmitsRuleNames guards ONE artefact: the TUI's clipboard summary.
//
// That text is copied by a curator and sent to the DEPOSITOR — it is prefixed
// by the configured summaryIntroText ("We have analyzed your data
// package..."). Rule names are the operator's own configuration vocabulary
// (internal grouping labels), so they are kept out of THAT text, no matter how
// the rule section grows. This says nothing about the other outputs: the
// server's analyze response deliberately carries the rules, by an explicit
// operator decision that the section behaves like its two sibling
// sections everywhere.
func TestSummaryOmitsRuleNames(t *testing.T) {
	const ruleName = "internal-only-rule-name"

	data := buildReport([]structs.Message{
		found(localFile("config.yaml"), "IsFreeOfKeywords", "Found 'PASSWORD'", ruleName),
	})

	sg := NewSummaryGenerator(data, "my-package", "We have analyzed your data package.", 5, 3)
	result := sg.Generate()

	if strings.Contains(result, ruleName) {
		t.Errorf("Depositor summary leaked rule name %q, got:\n%s", ruleName, result)
	}

	// Sanity: the summary really did render findings, so the check above is not
	// passing on an empty document.
	if !strings.Contains(result, "config.yaml") {
		t.Fatalf("Summary rendered no findings, got:\n%s", result)
	}
}

// TestProgressLabelWordsEveryPhase pins the progress bar's text BYTE FOR BYTE.
// The engine reports a phase and counters and nothing else; this mapping is the
// only place they become words, so it alone decides what a user reads while a
// scan runs, and these are the strings the bar has always shown.
//
// The last two cases cover what the switch does with a phase it has no arm for:
// a zero-valued report from a wiring slip and a phase added later must both
// leave the bar labelled rather than blank.
func TestProgressLabelWordsEveryPhase(t *testing.T) {
	tests := []struct {
		name     string
		progress structs.Progress
		want     string
	}{
		{"file phase opens", structs.Progress{Phase: structs.PhaseFileChecks, Current: 0, Total: 12, Start: true}, "Running file checks..."},
		{"file phase counts", structs.Progress{Phase: structs.PhaseFileChecks, Current: 3, Total: 12}, "Running file tests... (3/12)"},
		{"archive file list", structs.Progress{Phase: structs.PhaseArchiveFileList, Current: 12, Total: 12, Start: true}, "Running archive file list tests..."},
		{"archive content", structs.Progress{Phase: structs.PhaseArchiveContent, Current: 12, Total: 12, Start: true}, "Running archive content tests..."},
		{"repository", structs.Progress{Phase: structs.PhaseRepository, Current: 12, Total: 12, Start: true}, "Running repository tests..."},
		{"finalizing", structs.Progress{Phase: structs.PhaseFinalizing, Current: 14, Total: 14, Start: true}, "Finalizing results..."},
		{"unset report", structs.Progress{}, "Scanning..."},
		{"unknown phase", structs.Progress{Phase: structs.PhaseFinalizing + 1, Start: true}, "Scanning..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := progressLabel(tt.progress); got != tt.want {
				t.Errorf("progressLabel(%+v) = %q, want %q", tt.progress, got, tt.want)
			}
		})
	}

	// Coverage of the phase set itself. ProgressPhase.String() names exactly the
	// declared phases and falls back to "phase(N)" past them, so this walks the
	// set without hard-coding its size: a phase added to the engine's boundary
	// type and forgotten here would fall through to the neutral label. The walk
	// is bounded because ProgressPhase is a uint8 and the fallback's wording is
	// another package's to change: unbounded, a reworded fallback would wrap the
	// counter and hang CI instead of failing here.
	for p := structs.ProgressPhase(1); p < 64; p++ {
		if strings.HasPrefix(p.String(), "phase(") {
			break
		}
		if label := progressLabel(structs.Progress{Phase: p, Start: true}); label == "Scanning..." {
			t.Errorf("phase %s has no wording of its own, got the fallback %q", p, label)
		}
	}
}

// TestShowReportEndsTheProgressBar pins that the finished report replaces the
// last progress text: without it the bar stays on "Finalizing results...".
func TestShowReportEndsTheProgressBar(t *testing.T) {
	a := NewScanningApp()
	a.progressBar.SetText("Finalizing results...")
	a.showReport(buildReport(nil, localFile("only.txt")))
	if got, want := a.progressBar.GetText(false), "[green]Scan complete:[white] 1 file"; got != want {
		t.Errorf("progress bar = %q, want %q", got, want)
	}
}

func TestNewApp(t *testing.T) {
	data := report.Build([]structs.Message{
		found(localFile("test.go"), "TestCheck", "Test issue"),
		skipped(localFile("binary.bin"), "IsFreeOfKeywords", "Binary file detected"),
	}, []structs.Diagnostic{
		{Level: structs.DiagError, Message: "Test error", Timestamp: testStamp},
		{Level: structs.DiagWarning, Message: "Test warning", Timestamp: testStamp},
	}, []structs.File{localFile("test.go"), localFile("binary.bin")}, nil, nil, testTime)

	// Create app
	app := NewScanningApp()
	if app == nil {
		t.Fatal("NewScanningApp returned nil")
	}
	app.data = data

	if app.app == nil {
		t.Error("TView application not initialized")
	}

	if app.data == nil {
		t.Error("Data not set")
	}

	if app.currentView != "subjects" {
		t.Errorf("Expected currentView to be 'subjects', got %s", app.currentView)
	}

	// Test UI components are initialized
	if app.subjectsList == nil {
		t.Error("Subjects list not initialized")
	}

	if app.checksList == nil {
		t.Error("Checks list not initialized")
	}

	// detailsSections removed in new layout

	if app.detailsContent == nil {
		t.Error("Details content view not initialized")
	}

	if app.info == nil {
		t.Error("Info view not initialized")
	}

	if app.controls == nil {
		t.Error("Controls view not initialized")
	}
}

func TestAppWithEmptyData(t *testing.T) {
	data := buildReport(nil)

	// Create app
	app := NewScanningApp()
	if app == nil {
		t.Fatal("NewScanningApp returned nil with empty data")
	}
	app.data = data

	if app.data != data {
		t.Error("Data reference not preserved")
	}
}

// TestScanningAppStartsEmpty pins the screen before a report arrives.
func TestScanningAppStartsEmpty(t *testing.T) {
	app := NewScanningApp()
	if n := app.subjectsList.GetItemCount(); n != 0 {
		t.Errorf("subjects list has %d items, want 0", n)
	}
	app.showSubjectDetails()
	if got := app.detailsContent.GetText(true); !strings.Contains(got, "No subject selected") {
		t.Errorf("details without data: %q", got)
	}
}

// TestSubjectDetailsRuleMessage pins that a subject's details show a rule's
// message once, under the first finding that names the rule, and nothing for
// a rule without one.
func TestSubjectDetailsRuleMessage(t *testing.T) {
	file := localFile("notes.txt")
	app := newTestApp(report.Build([]structs.Message{
		found(file, "IsFreeOfKeywords", "hit 1", "words"),
		found(file, "IsFreeOfKeywords", "hit 2", "words", "plain"),
	}, nil, []structs.File{file}, nil, map[string]report.RuleInfo{"words": {Message: "Mean [it]"}}, testTime))
	app.current = 0
	app.showSubjectDetails()
	got := app.detailsContent.GetText(false)
	want := "   hit 1\n   [dim]words: " + safeText("Mean [it]") + "[white]\n"
	if !strings.Contains(got, want) || strings.Count(got, "words: ") != 1 || strings.Contains(got, "plain: ") {
		t.Errorf("details = %q, want the words message once after hit 1", got)
	}
}

func TestGetSkippedContent_NamesCheck(t *testing.T) {
	app := NewScanningApp()
	app.data = buildReport([]structs.Message{
		skipped(localFile("data.pdf"), "IsFreeOfKeywords", "too big"),
		skipped(localFile("data.pdf"), "IsFreeOfSecrets", "too big"),
		skipped(structs.Repository{}, "IsFreeOfSecrets", "unnamed"),
	})

	content := app.getSkippedContent()
	for _, want := range []string{
		"1.[white] data.pdf\n   [dim]Check: IsFreeOfKeywords[white]\n",
		"2.[white] data.pdf\n   [dim]Check: IsFreeOfSecrets[white]\n",
		"3.[white] Repository\n   [dim]Check: IsFreeOfSecrets[white]\n   [dim]Reason: unnamed",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("Expected %q in skipped content, got: %s", want, content)
		}
	}
}

// TestAppDataCounting pins that the header shows the report's own counts.
func TestAppDataCounting(t *testing.T) {
	file1, file2 := localFile("file1.go"), localFile("file2.py")
	data := report.Build([]structs.Message{
		found(file1, "Check1", "Issue 1"),
		found(file1, "Check1", "Issue 2"),
		found(file2, "Check2", "Issue 3"),
		found(structs.Repository{}, "HasReadme", "No README"),
		skipped(localFile("binary1.bin"), "IsFreeOfKeywords", "Binary file detected"),
		skipped(localFile("binary2.exe"), "IsFreeOfKeywords", "Binary file detected"),
	}, []structs.Diagnostic{
		{Level: structs.DiagError, Message: "Error 1", Timestamp: testStamp},
		{Level: structs.DiagError, Message: "Error 2", Timestamp: testStamp},
		{Level: structs.DiagWarning, Message: "Warning 1", Timestamp: testStamp},
	}, []structs.File{file1, file2, localFile("binary1.bin"), localFile("binary2.exe"), localFile("clean.txt")}, nil, nil, testTime)

	app := newTestApp(data)

	info := app.info.GetText(true)
	for _, want := range []string{
		"Timestamp: " + testStamp,
		"Files: 5  |  With findings: 2  |  Skipped: 2",
		"Findings: 3 in files  |  1 repository  |  0 metadata",
		"Errors: 2  |  Warnings: 1",
	} {
		if !strings.Contains(info, want) {
			t.Errorf("header missing %q, got:\n%s", want, info)
		}
	}
	if sections := app.leftSections.GetText(true); !strings.Contains(sections, "Subjects (3)") || !strings.Contains(sections, "Skipped (2)") {
		t.Errorf("section counts wrong, got:\n%s", sections)
	}
}

// TestSameNamedMembersStaySeparate pins the identity by path: two archives of
// one name, each with a member of one name, give two entries, and each opens
// its own findings.
func TestSameNamedMembersStaySeparate(t *testing.T) {
	zipA, zipB := localFile("a/data.zip"), localFile("b/data.zip")
	app := newTestApp(buildReport([]structs.Message{
		found(memberOf(zipA, "readme.txt"), "IsFreeOfKeywords", "Found keyword 'password' in line 1"),
		found(memberOf(zipB, "readme.txt"), "IsFreeOfKeywords", "Found keyword 'token' in line 2"),
	}, zipA, zipB))

	want := []struct{ label, archive, has, hasNot string }{
		{"a/data.zip > readme.txt (1)", "a/data.zip", "'password'", "'token'"},
		{"b/data.zip > readme.txt (1)", "b/data.zip", "'token'", "'password'"},
	}
	if n := app.subjectsList.GetItemCount(); n != len(want) {
		t.Fatalf("subjects list has %d items, want %d", n, len(want))
	}
	app.focusSubjects()
	for i, w := range want {
		if main, _ := app.subjectsList.GetItemText(i); main != w.label {
			t.Errorf("entry %d is %q, want %q", i, main, w.label)
		}
		app.subjectsList.SetCurrentItem(i)
		app.updateDetailsForCurrentSelection()
		got := app.detailsContent.GetText(true)
		if !strings.Contains(got, "Archive: "+w.archive+"\n") || !strings.Contains(got, w.has) || strings.Contains(got, w.hasNot) {
			t.Errorf("entry %d shows the wrong findings:\n%s", i, got)
		}
	}
}

// TestRepositoryApartFromFileNamedRepository pins that a file named
// repository and the repository are two entries with their own findings.
func TestRepositoryApartFromFileNamedRepository(t *testing.T) {
	app := newTestApp(buildReport([]structs.Message{
		found(localFile("repository"), "IsValidName", "File name 'repository' has no extension"),
		found(structs.Repository{}, "HasReadme", "No ReadMe file found in the package."),
	}))
	app.focusSubjects()
	for i, w := range []struct{ label, has, hasNot string }{
		{"repository (1)", "IsValidName", "HasReadme"},
		{"Repository (1)", "HasReadme", "IsValidName"},
	} {
		if main, _ := app.subjectsList.GetItemText(i); main != w.label {
			t.Errorf("entry %d is %q, want %q", i, main, w.label)
		}
		app.subjectsList.SetCurrentItem(i)
		app.updateDetailsForCurrentSelection()
		if got := app.detailsContent.GetText(true); !strings.Contains(got, w.has) || strings.Contains(got, w.hasNot) {
			t.Errorf("entry %d shows the wrong findings:\n%s", i, got)
		}
	}
}

// taggedName is a file name that tview would read as a hyperlink and a colour
// tag.
const taggedName = "a[:::https://evil.example/]tag[red]x.txt"

// shown returns s as a dynamic-colour TextView displays it, without tagBreak.
func shown(s string) string {
	return unbreak(tview.NewTextView().SetDynamicColors(true).SetText(s).GetText(true))
}

func unbreak(s string) string { return strings.ReplaceAll(s, tagBreak, "") }

// TestUntrustedTextShownLiterally feeds a tag-shaped value into every details
// renderer and asserts the screen shows it verbatim, not as styling. The value
// is an archive's path and its member's path, so a label "<archive> > <path>"
// shows it twice; the member's name is the path's last element.
func TestUntrustedTextShownLiterally(t *testing.T) {
	archive := localFile(taggedName)
	member := memberOf(archive, taggedName)
	msgs := []structs.Message{
		found(member, "IsValidName", taggedName, taggedName),
		skipped(member, "IsValidName", taggedName),
		{Content: taggedName, Source: &metadata.Entity{Kind: taggedName, Name: taggedName}, TestName: "IsValidName"},
	}
	diags := []structs.Diagnostic{
		{Level: structs.DiagError, Message: taggedName, Timestamp: testStamp},
		{Level: structs.DiagWarning, Message: taggedName, Timestamp: testStamp},
	}
	app := newTestApp(report.Build(msgs, diags, []structs.File{archive}, []structs.File{member}, nil, testTime))

	tests := []struct {
		name   string
		render func() string
		want   int // occurrences of taggedName expected on screen
	}{
		{"subject", func() string {
			app.current = 0
			app.showSubjectDetails()
			got := unbreak(app.detailsContent.GetText(true))
			if name := "Subject: " + path.Base(taggedName) + "\n"; !strings.Contains(got, name) {
				t.Errorf("subject name not shown literally, want %q in:\n%s", name, got)
			}
			return got
		}, 3},
		{"check", func() string {
			app.current = 0
			app.showCheckDetails()
			return unbreak(app.detailsContent.GetText(true))
		}, 3},
		{"rules", func() string { return shown(app.getRulesContent()) }, 3},
		{"metadata", func() string { return shown(app.getMetadataContent()) }, 3},
		{"skipped", func() string { return shown(app.getSkippedContent()) }, 3},
		{"pdfs", func() string { return shown(app.getPDFsContent()) }, 2},
		{"errors", func() string { return shown(app.getErrorsContent()) }, 1},
		{"warnings", func() string { return shown(app.getWarningsContent()) }, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.render()
			if n := strings.Count(got, taggedName); n != tt.want {
				t.Errorf("%q shown %d times, want %d; got:\n%s", taggedName, n, tt.want, got)
			}
		})
	}
}

// TestTaggedSubjectNameResolves pins that only the displayed list text is
// escaped: selecting the entry must still open the subject's details.
func TestTaggedSubjectNameResolves(t *testing.T) {
	app := newTestApp(buildReport([]structs.Message{
		found(localFile("0first.txt"), "IsValidName", "first"),
		found(localFile(taggedName), "IsValidName", "bad name"),
	}))

	if main, _ := app.subjectsList.GetItemText(1); shown(main) != taggedName+" (1)" {
		t.Errorf("list entry shown as %q, want %q", shown(main), taggedName+" (1)")
	}

	app.subjectsList.SetCurrentItem(1)
	got := unbreak(app.detailsContent.GetText(true))
	if !strings.Contains(got, "Path: "+taggedName) || !strings.Contains(got, "bad name") {
		t.Errorf("selecting %q did not show its details, got:\n%s", taggedName, got)
	}
}

// TestTaggedCheckNameListed pins that the checks list shows a tag-like check
// name literally.
func TestTaggedCheckNameListed(t *testing.T) {
	app := newTestApp(buildReport([]structs.Message{found(localFile("x.txt"), taggedName, "m")}))
	if main, _ := app.checksList.GetItemText(0); shown(main) != taggedName+" (1)" {
		t.Errorf("checks list entry shown as %q, want %q", shown(main), taggedName+" (1)")
	}
}
