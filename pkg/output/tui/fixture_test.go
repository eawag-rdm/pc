package tui

import (
	"path"
	"time"

	"github.com/eawag-rdm/pc/pkg/output/report"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// The tests build the TUI's input the way main.go does: report.Build over
// the engine's messages.

// testTime is the timestamp of every test report; it shows as testStamp.
var testTime = time.Date(2024, 1, 14, 10, 30, 0, 0, time.UTC)

const testStamp = "2024-01-14T10:30:00Z"

// localFile is a collected local file at rel under /scan.
func localFile(rel string) structs.File {
	name := path.Base(rel)
	return structs.File{Path: "/scan/" + rel, Name: name, RelPath: rel, DisplayName: name}
}

func memberOf(archive structs.File, inner string) structs.File {
	return structs.NewMember(archive, inner, 1)
}

func found(src structs.Source, check, msg string, rules ...string) structs.Message {
	return structs.Message{Content: msg, Source: src, TestName: check, Rules: rules}
}

func skipped(src structs.Source, check, reason string) structs.Message {
	m := structs.Skip(src, reason)
	m.TestName = check
	return m
}

// buildReport is the report of msgs. The collected files are the top-level
// files the messages name, in first-seen order, then extra (an archive whose
// members alone have messages goes there).
func buildReport(msgs []structs.Message, extra ...structs.File) *report.Report {
	var files []structs.File
	seen := make(map[string]bool)
	for _, f := range extra {
		seen[f.Path] = true
	}
	for _, m := range msgs {
		if f, ok := m.Source.(structs.File); ok && f.ArchiveName == "" && !seen[f.Path] {
			seen[f.Path] = true
			files = append(files, f)
		}
	}
	files = append(files, extra...)
	return report.Build(msgs, nil, files, nil, nil, testTime)
}
