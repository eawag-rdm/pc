package tui

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/eawag-rdm/pc/pkg/output"
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// hyperlinkName survives tview.Escape and would draw as "areport.pdf" with an
// OSC 8 link to the URL.
const hyperlinkName = "a[:::https://evil.example/]report.pdf"

var safeTextSeeds = []string{
	"tag[red]x.txt",
	hyperlinkName,
	"[red:::https:evil]report.pdf",
	"a[::R:mailto:x]b",
	"a[::R:mailto:x[]b",
	"a[:::x\x1b\\\x1b[2J\x1b[5;31m]b.txt",
	"[:::]x",
	"[:::ee[]",
	`["region"]x`,
	"[[",
	"[]",
	"x[",
	"[draft] report.pdf",
	"data[1][].csv",
	"two\nlines[red]",
	"bad\xff[utf8]",
	"plain.txt",
}

// FuzzSafeTextShownLiterally requires a tag-parsing TextView to display
// safeText(s) as exactly output.TermSafe(s) plus the tagBreaks safeText adds:
// one after every '[' and one at the end after a non-ASCII rune.
func FuzzSafeTextShownLiterally(f *testing.F) {
	for _, s := range safeTextSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		want := output.TermSafe(s)
		nonASCIIEnd := want != "" && want[len(want)-1] >= utf8.RuneSelf
		want = strings.ReplaceAll(want, "[", "["+tagBreak)
		if nonASCIIEnd {
			want += tagBreak
		}
		tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
		tv.SetText(safeText(s))
		if got := tv.GetText(true); got != want {
			t.Errorf("safeText(%q) shown as %q, want %q", s, got, want)
		}
	})
}

func TestSafeTextCleanInputUnchanged(t *testing.T) {
	if got := safeText("plain.txt"); got != "plain.txt" {
		t.Errorf("safeText changed clean input to %q", got)
	}
	if n := testing.AllocsPerRun(100, func() { safeText("plain.txt") }); n != 0 {
		t.Errorf("safeText allocated %v times on clean input", n)
	}
}

// TestSafeTextRendersPlainCells draws the hyperlink name in a TextView and a
// List: each character must land in its own cell, styled exactly like a
// constant character drawn before it (no URL, colour or attribute change).
func TestSafeTextRendersPlainCells(t *testing.T) {
	const prefix = "Z"
	text := prefix + safeText(hyperlinkName)

	tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
	tv.SetText(text)
	list := tview.NewList().ShowSecondaryText(false)
	list.AddItem(text, "", 0, nil)

	for _, w := range []struct {
		name string
		p    tview.Primitive
	}{{"TextView", tv}, {"List", list}} {
		t.Run(w.name, func(t *testing.T) {
			scr := tcell.NewSimulationScreen("UTF-8")
			if err := scr.Init(); err != nil {
				t.Fatal(err)
			}
			defer scr.Fini()
			scr.SetSize(80, 1)
			w.p.SetRect(0, 0, 80, 1)
			w.p.Draw(scr)

			want := prefix + hyperlinkName
			_, _, ref, _ := scr.GetContent(0, 0)
			var got strings.Builder
			for x := range len(want) {
				mainc, _, style, width := scr.GetContent(x, 0)
				got.WriteRune(mainc)
				if width != 1 || style != ref {
					t.Errorf("cell %d (%q): width %d, style differs from plain text: %v", x, mainc, width, style != ref)
				}
			}
			if got.String() != want {
				t.Errorf("cells spell %q, want %q", got.String(), want)
			}
		})
	}
}

// TestSafeTextTrailingBracketKeepsCodeTag pins that a value ending in '[' does
// not swallow the colour tag the format string writes after it.
func TestSafeTextTrailingBracketKeepsCodeTag(t *testing.T) {
	tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
	tv.SetText("[red]" + safeText("x[") + "[white]y")
	if got := unbreak(tv.GetText(true)); got != "x[y" {
		t.Errorf("shown as %q, want %q", got, "x[y")
	}

	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(10, 1)
	tv.SetRect(0, 0, 10, 1)
	tv.Draw(scr)
	_, _, bracket, _ := scr.GetContent(1, 0)
	_, _, after, _ := scr.GetContent(2, 0)
	if fg, _, _ := bracket.Decompose(); fg != tcell.ColorRed {
		t.Errorf("'[' drawn in %v, want red", fg)
	}
	if fg, _, _ := after.Decompose(); fg != tcell.ColorWhite {
		t.Errorf("text after the code's [white] drawn in %v, want white", fg)
	}
}

// TestSafeTextPrependEndKeepsCodeTag pins that a value ending in a Unicode
// Prepend rune (U+0600) does not join the colour tag written after it into
// one grapheme, which would leave the tag unparsed.
func TestSafeTextPrependEndKeepsCodeTag(t *testing.T) {
	tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
	tv.SetText("[red]" + safeText("x\u0600") + "[white]y")
	if got := tv.GetText(true); strings.Contains(got, "[white]") {
		t.Errorf("code tag shown as text: %q", got)
	}

	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		t.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(10, 1)
	tv.SetRect(0, 0, 10, 1)
	tv.Draw(scr)
	for x := range 10 {
		if mainc, _, style, _ := scr.GetContent(x, 0); mainc == 'y' {
			if fg, _, _ := style.Decompose(); fg != tcell.ColorWhite {
				t.Errorf("text after the code's [white] drawn in %v, want white", fg)
			}
			return
		}
	}
	t.Error("'y' not drawn")
}

// TestSummaryDisplayTextKeepsLines pins that the summary modal shows each
// line literally and keeps the line structure.
func TestSummaryDisplayTextKeepsLines(t *testing.T) {
	const summary = "- " + hyperlinkName + "\nsecond line"
	tv := tview.NewTextView().SetDynamicColors(true).SetRegions(true)
	tv.SetText(summaryDisplayText(summary))
	if got := unbreak(tv.GetText(true)); got != summary {
		t.Errorf("summary shown as %q, want %q", got, summary)
	}
}
