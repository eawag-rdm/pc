package tui

import (
	"fmt"
	"slices"
	"testing"

	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/gdamore/tcell/v2"
)

// BenchmarkLargeReport draws a report of 100 000 findings and walks the list and the tabs, to
// measure the view's time and memory. "files", "archives" and "one archive" differ in where the
// findings sit: in files, in members of many archives, or in the members of one archive.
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
			if i%7 == 0 {
				msgs = append(msgs, warned(file, "IsFreeOfSecrets", "Secrets scan skipped: larger than maxFileSize (1 MiB)."))
			}
		}
		return msgs, collected
	}
	b.Run("files", func(b *testing.B) {
		msgs, collected := plainFiles(files)
		benchmarkReport(b, report.Build(msgs, collected, nil, nil, testTime))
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
		benchmarkReport(b, report.Build(msgs, collected, nil, nil, testTime))
	})
	b.Run("one archive", func(b *testing.B) {
		archive := localFile("big.zip")
		msgs := make([]model.Message, 2*files)
		for i := range msgs {
			member := memberOf(archive, fmt.Sprintf("data/member%06d.csv", i))
			msgs[i] = found(member, "IsFreeOfKeywords", "Found keyword 'password' in line 12", "keywords")
		}
		benchmarkReport(b, report.Build(msgs, []model.File{archive}, nil, nil, testTime))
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
		press(a, tcell.KeyRune, ' ') // unfolds the first row's archive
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
