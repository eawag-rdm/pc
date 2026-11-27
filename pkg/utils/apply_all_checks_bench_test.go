package utils

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// Sink: the engines' result must not be elided.
var benchPipelineMessages []structs.Message

// benchPipelineDiagnostics keeps the second return live, so the benchmark
// exercises the diagnostics path the way a caller does.
var benchPipelineDiagnostics []structs.Diagnostic

// benchContentScanCap is the workload's content-scan gate. It sits far above
// every fixture body and below the one .tar.gz the tree writes over it, so the
// measurement covers the archive dispatch refuses beside the ones it admits;
// the default gate (1 GiB) would need a fixture no benchmark can write.
const benchContentScanCap = 64 * 1024

// benchPipelineConfig is the end-to-end workload: the parameterised checks are
// declared here, the registry's remaining ones enter as synthesized default
// rules (6 file checks in the compiled plan). No path filters, so every file
// meets every check. Anchored rules are filled in, as a complete config
// carries them.
func benchPipelineConfig() config.Config {
	cfg := withRequiredAnchors(planConfig([]config.RuleSpec{
		{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true},
		{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "Possible credentials in file"},
		}},
		{Name: "IsValidName", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{
			{"disallowed_names": []string{".Rhistory", "__pycache__"}},
		}},
	}))
	cfg.General.MaxContentScanFileSize = benchContentScanCap
	return cfg
}

// benchPipelineNoListConfig is benchPipelineConfig with the checks that read an
// archive's member names switched off, which is what leaves the
// archive-file-list scope empty. Everything else - tree, gates, keyword scan -
// is unchanged.
func benchPipelineNoListConfig() config.Config {
	cfg := benchPipelineConfig()
	rules := append([]config.RuleSpec(nil), cfg.Rules...)
	for _, name := range []string{"IsValidName", "HasOnlyASCII", "HasNoWhiteSpace", "HasFileNameSpecialChars", "IsFileNameTooLong"} {
		declared := false
		for i := range rules {
			if rules[i].Check == name {
				rules[i].Enabled = false
				declared = true
			}
		}
		if !declared {
			rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: false})
		}
	}
	cfg.Rules = rules
	return cfg
}

// benchPipelinePlan compiles cfg against the real registry, as startup does once.
func benchPipelinePlan(b *testing.B, cfg config.Config) *checks.Plan {
	b.Helper()
	plan, err := checks.Compile(&cfg, checks.NewRegistry())
	if err != nil {
		b.Fatalf("compile rules: %v", err)
	}
	return plan
}

// benchPipelineTree writes n real files: the content checks read from disk, so
// the fixture cannot be synthetic. Bodies stay a few hundred bytes so the
// measurement is dispatch and checking, not I/O. The first files carry the
// finding paths (keyword content + whitespace name, non-ASCII name, disallowed
// name), the zip pulls in the archive phases, and the two .tar.gz files cover
// both sides of the stream-list refusal.
func benchPipelineTree(b *testing.B, n int) []structs.File {
	b.Helper()
	dir := b.TempDir()

	files := make([]structs.File, 0, n)
	write := func(name, content string) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			b.Fatalf("write fixture %q: %v", name, err)
		}
		files = append(files, structs.ToFile(path, "", -1, ""))
	}
	writeTarGz := func(name string, body []byte) {
		path := filepath.Join(dir, name)
		writeTarGzFixture(b, path, "member one.txt", body)
		files = append(files, structs.ToFile(path, "", -1, ""))
	}

	body := strings.Repeat("lorem ipsum dolor sit amet ", 12) // ~324 B
	write("secrets b.txt", "password = hunter2\n"+body)
	write("naïve_data.csv", "a,b\n1,2\n"+body)
	write(".Rhistory", body)

	files = append(files, structs.ToFile(writeZipFixture(b, dir), "", -1, "")) // member-name walk + content scan
	writeTarGz("notes.tar.gz", []byte(body))                                   // under the cap: one fused walk serves both archive scopes
	// Over the cap, so dispatch hands it to neither pass. Incompressible bytes:
	// the gate reads the archive's size ON DISK, which gzip must not shrink.
	incompressible := make([]byte, 2*benchContentScanCap)
	rand.New(rand.NewSource(1)).Read(incompressible)
	writeTarGz("bulk.tar.gz", incompressible)

	exts := [...]string{"txt", "csv", "md", "log"}
	for i := len(files); i < n; i++ {
		write(fmt.Sprintf("file_%04d.%s", i, exts[i%len(exts)]), body)
	}
	return files
}

// BenchmarkApplyAllChecks gates the check-pipeline rework: all four phases (file,
// archive file list, archive member, repository) over a 1000-file tree without
// and with a progress callback, so a benchstat A/B compares them and pins the
// allocation budget. The tree is written once outside the timed loop - fixture
// I/O is setup, not workload.
//
//   - plain: ApplyAllChecks with a nil progress (no progress display).
//   - plain-nolist: plain over the same tree with an empty archive-file-list
//     scope, where dispatch skips the cheap-list archive's listing outright.
//   - progress: ApplyAllChecks with a no-op callback, same pool plus the
//     rate-limited progress path - the sub-benchmark exists for the A/B against
//     plain.
//   - secrets: plain with the secrets check on, through a stand-in scanner,
//     over the tree plus the containers both content checks extract (top-level
//     docx and pdf files, a zip of docx members). Both checks are unfiltered,
//     so the secrets scan takes every container from the keyword check's
//     extraction and walks (checks.TestSharedBenchWorkload pins the counts on
//     this shape: 20 extractions and 1 walk, half what the two checks made
//     apart).
func BenchmarkApplyAllChecks(b *testing.B) {
	const fileCount = 1000
	files := benchPipelineTree(b, fileCount)
	cfg := benchPipelineConfig()
	plan := benchPipelinePlan(b, cfg)

	run := func(b *testing.B, engine func() []structs.Message) {
		b.ReportAllocs()
		for b.Loop() {
			// Untimed: the sinks must not grow across iterations, but the clear
			// and the tracker's mutex round-trips are setup, not workload.
			b.StopTimer()
			resetGlobalScanState()
			b.StartTimer()
			benchPipelineMessages = engine()
		}
		if len(benchPipelineMessages) == 0 {
			b.Fatal("no messages - the benchmark measures the empty path")
		}
	}

	b.Run("plain", func(b *testing.B) {
		run(b, func() []structs.Message {
			messages, diags, _ := ApplyAllChecks(context.Background(), cfg, plan, files, nil)
			benchPipelineDiagnostics = diags
			return messages
		})
	})

	b.Run("plain-nolist", func(b *testing.B) {
		noList := benchPipelineNoListConfig()
		noListPlan := benchPipelinePlan(b, noList)
		run(b, func() []structs.Message {
			messages, diags, _ := ApplyAllChecks(context.Background(), noList, noListPlan, files, nil)
			benchPipelineDiagnostics = diags
			return messages
		})
	})

	b.Run("progress", func(b *testing.B) {
		run(b, func() []structs.Message {
			messages, diags, _ := ApplyAllChecks(context.Background(), cfg, plan, files, func(structs.Progress) {})
			benchPipelineDiagnostics = diags
			return messages
		})
	})

	b.Run("secrets", func(b *testing.B) {
		withSecrets := benchPipelineSecretsConfig(b)
		secretsPlan := benchPipelinePlan(b, withSecrets)
		secretsFiles := append(slices.Clone(files), benchContainerTree(b)...)
		run(b, func() []structs.Message {
			messages, diags, _ := ApplyAllChecks(context.Background(), withSecrets, secretsPlan, secretsFiles, nil)
			benchPipelineDiagnostics = diags
			return messages
		})
		// A scan that did not run measures staging without the scanner.
		for _, m := range benchPipelineMessages {
			if strings.Contains(m.Content, "did not run") || strings.Contains(m.Content, "did not finish") {
				b.Fatalf("the secrets scan did not run: %s", m.Content)
			}
		}
	})
}

// benchPipelineSecretsConfig is benchPipelineConfig with the secrets check on.
// Its scanner is a stand-in script that reports no finding: CI has no
// betterleaks binary, and what the sub-benchmark measures is pc's side - the
// extraction and staging for the scan - plus one child process per run, as
// with the real scanner.
func benchPipelineSecretsConfig(b *testing.B) config.Config {
	b.Helper()
	scanner := filepath.Join(b.TempDir(), "fake-betterleaks")
	if err := os.WriteFile(scanner, []byte("#!/bin/sh\necho '[]'\n"), 0o755); err != nil {
		b.Fatalf("write fake scanner: %v", err)
	}
	cfg := benchPipelineConfig()
	cfg.Rules = append(append([]config.RuleSpec(nil), cfg.Rules...), config.RuleSpec{
		Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true,
		Params: []map[string]interface{}{{"binary": scanner}},
	})
	return cfg
}

// benchContainerTree writes the containers both content checks extract: ten
// copies of testdata/test.docx, ten two-page PDFs and a zip of three small
// docx members, all under benchContentScanCap.
func benchContainerTree(b *testing.B) []structs.File {
	b.Helper()
	dir := b.TempDir()
	docx, err := os.ReadFile(filepath.Join("..", "..", "testdata", "test.docx"))
	if err != nil {
		b.Fatalf("read docx fixture: %v", err)
	}
	var files []structs.File
	write := func(name string, data []byte) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			b.Fatalf("write fixture %q: %v", name, err)
		}
		files = append(files, structs.ToFile(path, "", -1, ""))
	}
	for i := range 10 {
		write(fmt.Sprintf("report_%02d.docx", i), docx)
		write(fmt.Sprintf("scan_%02d.pdf", i), benchPDF(fmt.Sprintf("page one of scan %d", i), "the password is on page two"))
	}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for i := range 3 {
		w, err := zw.Create(fmt.Sprintf("docs/memo_%d.docx", i))
		if err != nil {
			b.Fatalf("create zip member: %v", err)
		}
		if _, err := w.Write(benchDOCX(fmt.Sprintf("memo %d: the password is hunter2", i))); err != nil {
			b.Fatalf("write zip member: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		b.Fatalf("close zip writer: %v", err)
	}
	write("memos.zip", archive.Bytes())
	return files
}

// benchDOCX is a minimal docx: one paragraph per text in word/document.xml,
// the one part the docx reader needs.
func benchDOCX(texts ...string) []byte {
	var body strings.Builder
	for _, text := range texts {
		body.WriteString("<w:p><w:r><w:t>" + text + "</w:t></w:r></w:p>")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("word/document.xml") // writes to memory: no error to handle
	w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` + body.String() + `</w:body></w:document>`))
	zw.Close()
	return buf.Bytes()
}

// benchPDF is a valid PDF with one page per text, as the checks package's
// buildTestPDF writes it.
func benchPDF(texts ...string) []byte {
	var buf bytes.Buffer
	offsets := []int{0}
	writeObj := func(body string) {
		offsets = append(offsets, buf.Len())
		fmt.Fprintf(&buf, "%s\n", body)
	}
	buf.WriteString("%PDF-1.4\n")
	n := len(texts)
	fontObj := 3 + 2*n
	kids := make([]string, n)
	for i := range texts {
		kids[i] = fmt.Sprintf("%d 0 R", 3+2*i)
	}
	writeObj("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj")
	writeObj(fmt.Sprintf("2 0 obj << /Type /Pages /Kids [%s] /Count %d >> endobj", strings.Join(kids, " "), n))
	for i, text := range texts {
		pageObj := 3 + 2*i
		contentObj := pageObj + 1
		writeObj(fmt.Sprintf("%d 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >> endobj", pageObj, contentObj, fontObj))
		stream := fmt.Sprintf("BT /F1 12 Tf 72 720 Td (%s) Tj ET", text)
		writeObj(fmt.Sprintf("%d 0 obj << /Length %d >> stream\n%s\nendstream endobj", contentObj, len(stream), stream))
	}
	writeObj(fmt.Sprintf("%d 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj", fontObj))
	xrefStart := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, off := range offsets[1:] {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer << /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xrefStart)
	return buf.Bytes()
}
