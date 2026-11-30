package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/outputtest"
	"github.com/gdamore/tcell/v2"
)

// screenLines is the screen's text, one string per row, trailing blanks cut.
func screenLines(scr tcell.SimulationScreen) []string {
	scr.Show()
	cells, w, h := scr.GetContents()
	lines := make([]string, h)
	for y := range lines {
		var sb strings.Builder
		for x := range w {
			sb.WriteString(string(cells[y*w+x].Runes))
		}
		lines[y] = strings.TrimRight(sb.String(), " ")
	}
	return lines
}

// draw lays the app out for a w by h screen and returns what it draws.
func draw(t testing.TB, a *App, w, h int) []string {
	t.Helper()
	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(w, h)
	a.resize(w, h)
	a.root.SetRect(0, 0, w, h)
	a.root.Draw(scr)
	return screenLines(scr)
}

// column is the cell at which line shows text, -1 when it does not.
func column(line, text string) int {
	i := strings.Index(line, text)
	if i < 0 {
		return -1
	}
	return len([]rune(line[:i]))
}

// lineWith is the first line that contains text, "" when none does.
func lineWith(lines []string, text string) string {
	for _, line := range lines {
		if strings.Contains(line, text) {
			return line
		}
	}
	return ""
}

func TestFlow(t *testing.T) {
	parts := []string{"[red]one[-]", "two", "[::b]three[::-]", "a-part-wider-than-the-line", "four"}
	tests := []struct {
		width int
		want  string
	}{
		{80, "[red]one[-] two [::b]three[::-] a-part-wider-than-the-line four"},
		{13, "[red]one[-] two [::b]three[::-]\na-part-wider-than-the-line\nfour"},
		{12, "[red]one[-] two\n[::b]three[::-]\na-part-wider-than-the-line\nfour"},
		{0, "[red]one[-]\ntwo\n[::b]three[::-]\na-part-wider-than-the-line\nfour"},
	}
	for _, tt := range tests {
		got, n := flow(parts, " ", tt.width)
		if got != tt.want || n != strings.Count(tt.want, "\n")+1 {
			t.Errorf("flow at width %d = %q in %d lines, want %q", tt.width, got, n, tt.want)
		}
	}
	if got, n := flow(nil, " ", 10); got != "" || n != 1 {
		t.Errorf("flow of nothing = %q in %d lines", got, n)
	}
}

// TestLayoutSizes pins what the view keeps, drops and moves at each size.
func TestLayoutSizes(t *testing.T) {
	a := newTestApp(fixtureReport())
	a.SetLocation("/scan")

	t.Run("160x48: every part, the list at its widest", func(t *testing.T) {
		lines := draw(t, a, 160, 48)
		if !strings.HasPrefix(lines[0], "┌ pc: /scan ") {
			t.Errorf("first row is not the counts box: %q", lines[0])
		}
		panes := lineWith(lines, "╔ Files ")
		if column(panes, "┌ Details ") != maxListWidth {
			t.Errorf("list and details are not side by side at column %d: %q", maxListWidth, panes)
		}
		if !strings.HasPrefix(lines[46], "Scan complete: 12 files") || !strings.Contains(lines[47], "Q quit") {
			t.Errorf("last rows are not the progress line and the key hints:\n%s\n%s", lines[46], lines[47])
		}
	})

	t.Run("80x24: every part, the list two fifths wide", func(t *testing.T) {
		lines := draw(t, a, 80, 24)
		if !strings.HasPrefix(lines[0], "┌ pc: /scan ") {
			t.Errorf("first row is not the counts box: %q", lines[0])
		}
		if panes := lineWith(lines, "╔ Files "); column(panes, "┌ Details ") != 32 {
			t.Errorf("details do not start at column 32: %q", panes)
		}
		if !strings.Contains(lines[23], "Q quit") {
			t.Errorf("last row is not the key hints: %q", lines[23])
		}
		for y, line := range lines {
			if n := len([]rune(line)); n > 80 {
				t.Errorf("row %d is %d cells wide", y, n)
			}
		}
	})

	t.Run("a tab without a list gives the details the full width", func(t *testing.T) {
		a.open(tabNamed(t, "PDFs"))
		defer a.open(tabFiles)
		lines := draw(t, a, 80, 24)
		if lineWith(lines, " Files ═") != "" || !strings.HasPrefix(lineWith(lines, " Details "), "╔ Details ") {
			t.Errorf("the details are not alone:\n%s", strings.Join(lines, "\n"))
		}
		if hints := lines[23]; strings.Contains(hints, "Tab") {
			t.Errorf("Tab is offered without a list: %q", hints)
		}
	})

	t.Run("59 columns: one pane, the focused one", func(t *testing.T) {
		lines := draw(t, a, 59, 24)
		if panes := lineWith(lines, "╔ Files "); panes == "" || strings.Contains(panes, " Details ") || lineWith(lines, "1 a/data.zip") == "" {
			t.Errorf("want the list alone, with its selected row:\n%s", strings.Join(lines, "\n"))
		}
		a.focus(true)
		defer a.focus(false)
		lines = draw(t, a, 59, 24)
		if lineWith(lines, " Files ─") != "" || !strings.HasPrefix(lineWith(lines, " Details "), "╔ Details ") {
			t.Errorf("want the details alone:\n%s", strings.Join(lines, "\n"))
		}
		if !strings.Contains(lineWith(lines, "↑↓"), "↑↓ scroll") || lineWith(lines, "A all") == "" {
			t.Errorf("the hints do not say the arrows scroll and A shows all:\n%s", strings.Join(lines, "\n"))
		}
	})

	t.Run("19 rows: counts without a border, no key hints", func(t *testing.T) {
		lines := draw(t, a, 80, 19)
		if !strings.HasPrefix(lines[0], " Must fix 5 ") || !strings.HasPrefix(lines[1], "Files 12  Files with findings 8") {
			t.Errorf("first rows are not the plain counts:\n%s\n%s", lines[0], lines[1])
		}
		if !strings.HasPrefix(lines[2], "Files 14  Checks 4") {
			t.Errorf("the counts take more than two rows: %q", lines[2])
		}
		if !strings.HasPrefix(lines[18], "Scan complete") || lineWith(lines, "Q quit") != "" {
			t.Errorf("last row is not the progress line: %q", lines[18])
		}
	})

	t.Run("11 rows: tab bar, panes and progress line", func(t *testing.T) {
		lines := draw(t, a, 80, 11)
		if !strings.HasPrefix(lines[0], "Files 14  Checks 4") || !strings.HasPrefix(lines[1], "╔ Files ") ||
			!strings.HasPrefix(lines[10], "Scan complete") {
			t.Errorf("want tab bar, panes, progress line:\n%s", strings.Join(lines, "\n"))
		}
	})

	t.Run("30x10: the tab bar line with the open tab", func(t *testing.T) {
		a.open(tabNamed(t, "Errors"))
		defer a.open(tabFiles)
		if lines := draw(t, a, 30, 10); !strings.Contains(lines[0], "Errors 2") {
			t.Errorf("the open tab is not named:\n%s", strings.Join(lines, "\n"))
		}
	})

	t.Run("30 columns: the tab bar wraps", func(t *testing.T) {
		lines := draw(t, a, 30, 24)
		if lineWith(lines, "Errors 2") == "" || !strings.HasPrefix(lineWith(lines, " Files "), "╔ Files ") {
			t.Errorf("a tab or the list is missing:\n%s", strings.Join(lines, "\n"))
		}
	})
}

// TestLayoutWhileScanning pins the view before the report: the wait
// animation in the progress line and what the details say.
func TestLayoutWhileScanning(t *testing.T) {
	a := NewScanningApp()
	a.UpdateScanProgress(model.Progress{Phase: model.PhaseFileChecks, Current: 3, Total: 12})
	draw(t, a, 80, 24) // the frame reads the line's width
	a.frame()
	lines := draw(t, a, 80, 24)
	if want := "⠹ " + strings.Repeat("█", 7) + strings.Repeat("░", 23) + " 3/12  25%  Running file tests...  0:00"; lines[22] != want {
		t.Errorf("progress line %q, want %q", lines[22], want)
	}
	if lineWith(lines, "No results yet.") == "" || lineWith(lines, "Scanning...") == "" {
		t.Errorf("the view does not say that the scan runs:\n%s", strings.Join(lines, "\n"))
	}
}

// TestScreenGolden pins the drawn screen for the fixture at two sizes.
func TestScreenGolden(t *testing.T) {
	for _, size := range []struct{ w, h int }{{80, 24}, {160, 48}} {
		a := newTestApp(fixtureReport())
		a.SetLocation("/scan")
		text := strings.Join(draw(t, a, size.w, size.h), "\n") + "\n"
		outputtest.Golden(t, fmt.Sprintf("testdata/screen-%dx%d.golden", size.w, size.h), text, nil)
	}
}
