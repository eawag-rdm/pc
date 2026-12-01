package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/gdamore/tcell/v2"
)

// TestDetailsListTheFirstEntries pins the cap of every view at maxEntries
// entries, the line that says how many are left out, and A, which lifts the
// cap until the selection or the tab changes.
func TestDetailsListTheFirstEntries(t *testing.T) {
	const n = maxEntries + 50
	one := localFile("one.txt")
	entity := &checks.MetaEntity{Kind: "package", Name: "pkg"}
	var (
		msgs  []model.Message
		files []model.File
		diags []model.Diagnostic
	)
	for i := range n {
		file := localFile(fmt.Sprintf("f%03d.pdf", i))
		files = append(files, file)
		msgs = append(msgs,
			found(one, "IsFreeOfKeywords", fmt.Sprintf("hit %d", i)),
			found(file, "IsValidName", "bad name", "names"),
			skipped(file, "IsFreeOfSecrets", "no text"),
			model.Message{Content: "not set", Source: entity, TestName: "Required"},
		)
		diags = append(diags,
			model.Diagnostic{Level: model.DiagError, Message: "an error", Timestamp: testStamp},
			model.Diagnostic{Level: model.DiagWarning, Message: "a warning", Timestamp: testStamp},
		)
	}
	app := newTestApp(report.Build(msgs, diags, append(files, one), files, nil, testTime))

	left := fmt.Sprintf("50 more. Press A to show all %d.", n)
	check := func(view string, capped bool) {
		t.Helper()
		got := app.details.GetText(true)
		if strings.Contains(got, left) != capped || strings.Contains(got, fmt.Sprintf("\n%d. ", n)) == capped ||
			!strings.Contains(got, fmt.Sprintf("\n%d. ", maxEntries)) {
			t.Errorf("%s: want capped %v; the details end:\n%s", view, capped, got[max(0, len(got)-200):])
		}
	}
	for tab := range tabs {
		name := tabs[tab].name
		app.open(tab)
		switch tab {
		case tabFiles:
			app.list.Select(n, 0) // one.txt, after the f files
		case tabChecks:
			app.list.Select(1, 0) // IsValidName
		}
		check(name, true)
		press(app, tcell.KeyRune, 'a')
		check(name+" after A", false)
		if app.listed() {
			press(app, tcell.KeyUp, 0)
			press(app, tcell.KeyDown, 0)
			check(name+" selected again", true)
		}
	}
	press(app, tcell.KeyRune, 'A')
	press(app, tcell.KeyLeft, 0)
	press(app, tcell.KeyRight, 0)
	check("a tab opened again", true)
}

// BenchmarkLargeReport shows a report of 100 000 findings, draws it, and
// walks the list and the tabs: what the view costs in time and memory once
// the scan is done. "files" has the findings in 50 000 files; "archives" has
// a fifth of them in archive members, half of those in one archive that the
// walk unfolds, leaves and comes back to; "one archive" has them all in the
// members of one archive, whose row is drawn with every frame of the walk.
func BenchmarkLargeReport(b *testing.B) {
	const files = 50_000
	plainFiles := func(n int) ([]model.Message, []model.File) {
		msgs := make([]model.Message, 0, 2*n)
		collected := make([]model.File, 0, n)
		for i := range n {
			file := localFile(fmt.Sprintf("dir%03d/file%05d.csv", i%500, i))
			collected = append(collected, file)
			msgs = append(msgs,
				found(file, "IsValidName", "File name does not follow the naming convention", "names"),
				found(file, "IsFreeOfKeywords", "Found keyword 'password' in line 12", "keywords"),
			)
		}
		return msgs, collected
	}
	b.Run("files", func(b *testing.B) {
		msgs, collected := plainFiles(files)
		benchmarkReport(b, report.Build(msgs, nil, collected, nil, nil, testTime))
	})
	b.Run("archives", func(b *testing.B) {
		msgs, collected := plainFiles(files * 4 / 5)
		members := func(archive model.File, n int) {
			collected = append(collected, archive)
			for i := range n {
				member := memberOf(archive, fmt.Sprintf("data/member%05d.csv", i))
				msgs = append(msgs, found(member, "IsFreeOfKeywords", "Found keyword 'password' in line 12", "keywords"))
			}
		}
		members(localFile("dir000/big.zip"), files/5) // the first row
		for i := range 1000 {
			members(localFile(fmt.Sprintf("dir%03d/small%04d.zip", i%500, i)), files/5000)
		}
		benchmarkReport(b, report.Build(msgs, nil, collected, nil, nil, testTime))
	})
	b.Run("one archive", func(b *testing.B) {
		archive := localFile("big.zip")
		msgs := make([]model.Message, 2*files)
		for i := range msgs {
			member := memberOf(archive, fmt.Sprintf("data/member%06d.csv", i))
			msgs[i] = found(member, "IsFreeOfKeywords", "Found keyword 'password' in line 12", "keywords")
		}
		benchmarkReport(b, report.Build(msgs, nil, []model.File{archive}, nil, nil, testTime))
	})
}

func benchmarkReport(b *testing.B, r *report.Report) {
	// One screen for the whole run: the draw helper builds a new one per call,
	// which would measure the simulation screen instead of the view.
	scr := tcell.NewSimulationScreen("UTF-8")
	if err := scr.Init(); err != nil {
		b.Fatal(err)
	}
	defer scr.Fini()
	scr.SetSize(160, 48)

	b.ReportAllocs()
	for b.Loop() {
		a := NewScanningApp()
		a.showReport(r)
		a.resize(160, 48)
		a.root.SetRect(0, 0, 160, 48)
		a.root.Draw(scr)
		keys := slices.Repeat([]tcell.Key{tcell.KeyDown}, 20)
		keys = append(keys, tcell.KeyEnd, tcell.KeyHome)
		keys = append(keys, slices.Repeat([]tcell.Key{tcell.KeyRight}, len(tabs))...)
		for _, key := range keys {
			press(a, key, 0)
			a.root.Draw(scr)
		}
	}
}
