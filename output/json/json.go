package json

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/eawag-rdm/pc/output/report"
)

// The JSON document: a 1:1 copy of report.Report. Every list is written as
// [], never null; only archive, a finding's rules, a rule's message and a
// notice's name, path and archive are left out when empty. docs/content/docs/output.md documents the shape.

type document struct {
	Timestamp  string   `json:"timestamp"`
	Summary    summary  `json:"summary"`
	Files      []file   `json:"files"`
	Repository block    `json:"repository"`
	Metadata   []entity `json:"metadata"`
	Checks     []count  `json:"checks"`
	Rules      []rule   `json:"rules"`
	PDFFiles   []ref    `json:"pdf_files"`
	Errors     []notice `json:"errors"`
	Warnings   []notice `json:"warnings"`
}

type summary struct {
	Files              int `json:"files"`
	FilesWithFindings  int `json:"files_with_findings"`
	FileFindings       int `json:"file_findings"`
	RepositoryFindings int `json:"repository_findings"`
	MetadataFindings   int `json:"metadata_findings"`
	FilesSkipped       int `json:"files_skipped"`

	ByPriority []priorityCount `json:"by_priority"`
}

type priorityCount struct {
	Priority string `json:"priority"`
	Findings int    `json:"findings"`
}

type file struct {
	Name     string    `json:"name"`
	Path     string    `json:"path"`
	Archive  string    `json:"archive,omitempty"`
	Findings []finding `json:"findings"`
	Skipped  []skip    `json:"skipped"`
}

type finding struct {
	Check    string   `json:"check"`
	Rules    []string `json:"rules,omitempty"`
	Priority string   `json:"priority"`
	Message  string   `json:"message"`
}

type skip struct {
	Check  string `json:"check"`
	Reason string `json:"reason"`
}

type block struct {
	Findings []finding `json:"findings"`
	Skipped  []skip    `json:"skipped"`
}

type entity struct {
	Kind     string    `json:"kind"`
	Name     string    `json:"name"`
	Findings []finding `json:"findings"`
}

type count struct {
	Check    string `json:"check"`
	Findings int    `json:"findings"`
}

type rule struct {
	Rule     string `json:"rule"`
	Check    string `json:"check"`
	Priority string `json:"priority"`
	Findings int    `json:"findings"`
	Message  string `json:"message,omitempty"`
}

type ref struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Archive string `json:"archive,omitempty"`
}

type notice struct {
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
	Name      string `json:"name,omitempty"`
	Path      string `json:"path,omitempty"`
	Archive   string `json:"archive,omitempty"`
}

// Render writes r as the indented JSON document (the CLI's -json).
func Render(r *report.Report) ([]byte, error) {
	out, err := json.MarshalIndent(newDocument(r), "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON: %w", err)
	}
	return out, nil
}

// RenderCompact writes r as the same document without indentation (the
// server's response body).
func RenderCompact(r *report.Report) ([]byte, error) {
	out, err := json.Marshal(newDocument(r))
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JSON: %w", err)
	}
	return out, nil
}

func newDocument(r *report.Report) document {
	s := r.Summary
	d := document{
		Timestamp: r.Timestamp.UTC().Format(time.RFC3339),
		Summary: summary{
			Files: s.Files, FilesWithFindings: s.FilesWithFindings, FileFindings: s.FileFindings,
			RepositoryFindings: s.RepositoryFindings, MetadataFindings: s.MetadataFindings, FilesSkipped: s.FilesSkipped,
			ByPriority: make([]priorityCount, len(s.ByPriority)),
		},
		Files:      make([]file, len(r.Files)),
		Repository: block{Findings: findings(r.Repository.Findings), Skipped: skips(r.Repository.Skipped)},
		Metadata:   make([]entity, len(r.Metadata)),
		Checks:     make([]count, len(r.Checks)),
		Rules:      make([]rule, len(r.Rules)),
		PDFFiles:   make([]ref, len(r.PDFFiles)),
		Errors:     notices(r.Errors),
		Warnings:   notices(r.Warnings),
	}
	for i, pc := range s.ByPriority {
		d.Summary.ByPriority[i] = priorityCount{Priority: pc.Priority.String(), Findings: pc.Findings}
	}
	for i, f := range r.Files {
		d.Files[i] = file{Name: f.Name, Path: f.Path, Archive: f.Archive, Findings: findings(f.Findings), Skipped: skips(f.Skipped)}
	}
	for i, e := range r.Metadata {
		d.Metadata[i] = entity{Kind: e.Kind, Name: e.Name, Findings: findings(e.Findings)}
	}
	for i, c := range r.Checks {
		d.Checks[i] = count{Check: c.Check, Findings: c.Findings}
	}
	for i, rc := range r.Rules {
		d.Rules[i] = rule{Rule: rc.Rule, Check: rc.Check, Priority: rc.Priority.String(), Findings: rc.Findings, Message: rc.Message}
	}
	for i, p := range r.PDFFiles {
		d.PDFFiles[i] = ref{Name: p.Name, Path: p.Path, Archive: p.Archive}
	}
	return d
}

func findings(fs []report.Finding) []finding {
	out := make([]finding, len(fs))
	for i, f := range fs {
		out[i] = finding{Check: f.Check, Rules: f.Rules, Priority: f.Priority.String(), Message: f.Message}
	}
	return out
}

func skips(ss []report.Skip) []skip {
	out := make([]skip, len(ss))
	for i, s := range ss {
		out[i] = skip{Check: s.Check, Reason: s.Reason}
	}
	return out
}

func notices(ns []report.Notice) []notice {
	out := make([]notice, len(ns))
	for i, n := range ns {
		out[i] = notice{Message: n.Message, Timestamp: n.Timestamp, Name: n.Name, Path: n.Path, Archive: n.Archive}
	}
	return out
}
