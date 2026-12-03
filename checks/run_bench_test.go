package checks

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

// Sink: the engines' result must not be elided.
var benchPipelineMessages []model.Message

// benchPipelineDiagnostics keeps the second return live, so the benchmark
// exercises the diagnostics path the way a caller does.
var benchPipelineDiagnostics []string

// benchContentScanCap is the workload's content-scan gate.
const benchContentScanCap = 64 * 1024

// benchPipelineConfig is the end-to-end workload: the parameterised checks
// are declared here, the registry's remaining ones enter as synthesized
// default rules (6 file checks in the compiled plan).
func benchPipelineConfig() config.Config {
	cfg := anchoredConfig([]config.RuleSpec{
		{Name: "HasOnlyASCII", Check: "HasOnlyASCII", Enabled: true},
		{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
			{"keywords": []string{"password"}, "info": "Possible credentials in file"},
		}},
		{Name: "IsValidName", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{
			{"disallowed_names": []string{".Rhistory", "__pycache__"}},
		}},
	})
	cfg.General.MaxFileSize = benchContentScanCap
	return cfg
}

// benchPipelineNoListConfig is benchPipelineConfig with the checks that read
// an archive's member names switched off, which is what leaves the archive-
// file-list scope empty.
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
func benchPipelinePlan(b *testing.B, cfg config.Config) *Plan {
	b.Helper()
	plan, err := Compile(&cfg, NewRegistry())
	if err != nil {
		b.Fatalf("compile rules: %v", err)
	}
	return plan
}

// benchPipelineTree writes n real files: the content checks read from disk,
// so the fixture cannot be synthetic.
func benchPipelineTree(b *testing.B, n int) []model.File {
	b.Helper()
	dir := b.TempDir()

	files := make([]model.File, 0, n)
	write := func(name, content string) {
		path := filepath.Join(dir, name)
		testkit.WriteFile(b, path, []byte(content))
		files = append(files, model.NewFile(path, "", -1, ""))
	}
	writeTarGz := func(name string, body []byte) {
		path := filepath.Join(dir, name)
		testkit.WriteTarGz(b, path, testkit.Member{"member one.txt", string(body)})
		files = append(files, model.NewFile(path, "", -1, ""))
	}

	body := strings.Repeat("lorem ipsum dolor sit amet ", 12) // ~324 B
	write("secrets b.txt", "password = hunter2\n"+body)
	write("naïve_data.csv", "a,b\n1,2\n"+body)
	write(".Rhistory", body)

	files = append(files, model.NewFile(writeZipFixture(b, dir), "", -1, "")) // member-name walk + content scan
	writeTarGz("notes.tar.gz", []byte(body))                                  // under the cap: one fused walk serves both archive scopes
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

// BenchmarkRunAll runs the four phases over a 1000-file tree, without and with a progress
// callback, for benchstat A/B runs. The tree is written outside the timed loop.
// The secrets sub-benchmark walks the containers once; see TestSharedBenchWorkload for the counts.
func BenchmarkRunAll(b *testing.B) {
	const fileCount = 1000
	files := benchPipelineTree(b, fileCount)
	cfg := benchPipelineConfig()
	plan := benchPipelinePlan(b, cfg)

	run := func(b *testing.B, engine func() []model.Message) {
		b.ReportAllocs()
		for b.Loop() {
			benchPipelineMessages = engine()
		}
		if len(benchPipelineMessages) == 0 {
			b.Fatal("no messages - the benchmark measures the empty path")
		}
	}

	b.Run("plain", func(b *testing.B) {
		run(b, func() []model.Message {
			messages, diags, _ := runAll(context.Background(), &model.Logger{}, plan, files, nil)
			benchPipelineDiagnostics = diags
			return messages
		})
	})

	b.Run("plain-nolist", func(b *testing.B) {
		noList := benchPipelineNoListConfig()
		noListPlan := benchPipelinePlan(b, noList)
		run(b, func() []model.Message {
			messages, diags, _ := runAll(context.Background(), &model.Logger{}, noListPlan, files, nil)
			benchPipelineDiagnostics = diags
			return messages
		})
	})

	b.Run("progress", func(b *testing.B) {
		run(b, func() []model.Message {
			messages, diags, _ := runAll(context.Background(), &model.Logger{}, plan, files, func(model.Progress) {})
			benchPipelineDiagnostics = diags
			return messages
		})
	})

	b.Run("secrets", func(b *testing.B) {
		withSecrets := benchPipelineSecretsConfig(b)
		secretsPlan := benchPipelinePlan(b, withSecrets)
		secretsFiles := append(slices.Clone(files), benchContainerTree(b)...)
		run(b, func() []model.Message {
			messages, diags, _ := runAll(context.Background(), &model.Logger{}, secretsPlan, secretsFiles, nil)
			benchPipelineDiagnostics = diags
			return messages
		})
		// A scan that did not run measures staging without the scanner.
		for _, m := range benchPipelineMessages {
			if strings.Contains(m.Content, "the scanner stopped with an error") || strings.Contains(m.Content, "the scanner took longer") {
				b.Fatalf("the secrets scan did not run: %s", m.Content)
			}
		}
	})
}

// benchPipelineSecretsConfig is benchPipelineConfig with the secrets check
// on.
func benchPipelineSecretsConfig(b *testing.B) config.Config {
	b.Helper()
	cfg := benchPipelineConfig()
	cfg.Rules = append(append([]config.RuleSpec(nil), cfg.Rules...), testkit.SilentSecretsRule(b))
	return cfg
}

// benchContainerTree writes the containers both content checks extract: ten
// copies of testdata/test.docx, ten two-page PDFs and a zip of three small
// docx members, all under benchContentScanCap.
func benchContainerTree(b *testing.B) []model.File {
	b.Helper()
	dir := b.TempDir()
	docx, err := os.ReadFile(filepath.Join("..", "testdata", "test.docx"))
	if err != nil {
		b.Fatalf("read docx fixture: %v", err)
	}
	var files []model.File
	write := func(name string, data []byte) {
		path := filepath.Join(dir, name)
		testkit.WriteFile(b, path, data)
		files = append(files, model.NewFile(path, "", -1, ""))
	}
	for i := range 10 {
		write(fmt.Sprintf("report_%02d.docx", i), docx)
		write(fmt.Sprintf("scan_%02d.pdf", i), testkit.PDF(fmt.Sprintf("page one of scan %d", i), "the password is on page two"))
	}
	var memos []testkit.Member
	for i := range 3 {
		memos = append(memos, testkit.Member{fmt.Sprintf("docs/memo_%d.docx", i), string(benchDOCX(fmt.Sprintf("memo %d: the password is hunter2", i)))})
	}
	write("memos.zip", testkit.Zip(b, memos...))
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

// The limits benchmarks: the workloads a RAM pool, a junk-folder test and a
// batched secrets scan would change, so a branch that adds one compares
// against the same numbers.

// benchLimitsResult keeps the engine's result live.
var benchLimitsResult Result

// benchNameChecks are the checks that only read names. A workload that
// measures the content path switches them off, so their cost does not hide it.
var benchNameChecks = []string{"IsValidName", "HasOnlyASCII", "HasNoWhiteSpace", "HasFileNameSpecialChars", "IsFileNameTooLong"}

// benchKeywordSpec is the keyword rule the limits workloads carry, in its
// default scopes (top-level files and archive members).
func benchKeywordSpec() config.RuleSpec {
	return config.RuleSpec{Name: "IsFreeOfKeywords", Check: "IsFreeOfKeywords", Enabled: true, Params: []map[string]interface{}{
		{"keywords": []string{"password"}, "info": "Possible credentials in file"},
	}}
}

// benchLimitsPlan compiles rules (plus the anchored checks) under general.
// nameChecks false declares every name check disabled.
func benchLimitsPlan(b *testing.B, general config.GeneralConfig, nameChecks bool, rules ...config.RuleSpec) *Plan {
	b.Helper()
	if !nameChecks {
		for _, name := range benchNameChecks {
			rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: false})
		}
	}
	cfg := withRequiredAnchors(config.Config{General: &general, Rules: rules})
	return benchPipelinePlan(b, cfg)
}

// benchRun runs the engine over files once per iteration and returns the last
// result.
func benchRun(b *testing.B, plan *Plan, files []model.File) Result {
	b.Helper()
	b.ReportAllocs()
	for b.Loop() {
		benchLimitsResult = Run(context.Background(), &model.Logger{}, plan, files, nil, nil)
	}
	return benchLimitsResult
}

// countFindings counts the findings (not notes) of check in msgs.
func countFindings(msgs []model.Message, check string) int {
	n := 0
	for _, m := range msgs {
		if m.Check == check && m.Kind == model.Finding {
			n++
		}
	}
	return n
}

// requireNoNotes fails b when the run left anything out: an archive or file
// refused by a limit measures the refusal, not the work.
func requireNoNotes(b *testing.B, msgs []model.Message) {
	b.Helper()
	for _, m := range msgs {
		if m.Kind != model.Finding {
			b.Fatalf("unexpected note - the benchmark measures a refusal: %s", m.Content)
		}
	}
}

// BenchmarkArchiveZip1000 runs the engine over one 1000-member zip, alone (names) and
// with the keyword content walk (keywords). The name walk must reach the name checks.
func BenchmarkArchiveZip1000(b *testing.B) {
	files := []model.File{benchArchiveFile(b)}

	b.Run("names", func(b *testing.B) {
		badName := config.RuleSpec{Name: "IsValidName", Check: "IsValidName", Enabled: true, Params: []map[string]interface{}{
			{"disallowed_names": []string{"report_0007.txt"}},
		}}
		plan := benchLimitsPlan(b, config.GeneralConfig{}, true, badName)
		res := benchRun(b, plan, files)
		requireNoNotes(b, res.Messages)
		if got := countFindings(res.Messages, "IsValidName"); got != 1 {
			b.Fatalf("%d IsValidName findings, want 1 - the name checks did not see the members", got)
		}
	})
	b.Run("keywords", func(b *testing.B) {
		plan := benchLimitsPlan(b, config.GeneralConfig{}, true, benchKeywordSpec())
		res := benchRun(b, plan, files)
		requireNoNotes(b, res.Messages)
		// benchArchiveFile puts "password" in one member in five.
		if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != benchArchiveMembers/5 {
			b.Fatalf("%d keyword findings, want %d - the benchmark measures the wrong thing", got, benchArchiveMembers/5)
		}
	})
}

// BenchmarkArchiveZipBinary1000 runs the keyword content walk over one zip of 1000
// binary members of 64 KiB that hardly compress: the cost of telling them binary.
func BenchmarkArchiveZipBinary1000(b *testing.B) {
	rng := rand.New(rand.NewSource(1))
	members := make([]testkit.Member, 1000)
	for i := range members {
		data := make([]byte, 64<<10)
		rng.Read(data)
		data[0] = 0 // binary on the first byte, whatever the look-ahead
		members[i] = testkit.Member{fmt.Sprintf("raw/blob_%04d.dat", i), string(data)}
	}
	files := []model.File{model.NewFile(testkit.WriteZip(b, filepath.Join(b.TempDir(), "blobs.zip"), members...), "blobs.zip", -1, "")}
	plan := benchLimitsPlan(b, config.GeneralConfig{}, false, benchKeywordSpec())
	res := benchRun(b, plan, files)
	binary := 0
	for _, m := range res.Messages {
		if m.Kind == model.Warning && !m.Partial && strings.HasSuffix(m.Content, "binary file.") {
			binary++
		}
	}
	if binary != len(members) {
		b.Fatalf("%d binary notes, want %d - the members were not all read as binary", binary, len(members))
	}
}

// benchCores sets GOMAXPROCS to 4 for one benchmark: the worker pools size from it.
func benchCores(b *testing.B) {
	prev := runtime.GOMAXPROCS(4)
	b.Cleanup(func() { runtime.GOMAXPROCS(prev) })
}

// BenchmarkRunPDFs200Pages runs the keyword check over 8 top-level PDFs of 200 pages each.
func BenchmarkRunPDFs200Pages(b *testing.B) {
	benchCores(b)
	dir := b.TempDir()
	pages := make([]string, 200)
	for i := range pages {
		pages[i] = strings.Repeat("benchmark page text with several words ", 20)
	}
	pages[199] = "the password is on the last page"
	var files []model.File
	for i := range 8 {
		path := testkit.WriteFile(b, filepath.Join(dir, fmt.Sprintf("scan_%d.pdf", i)), testkit.PDF(pages...))
		files = append(files, model.NewFile(path, "", -1, ""))
	}
	plan := benchLimitsPlan(b, config.GeneralConfig{MaxPDFPages: 200, MaxMemory: 1 << 30}, false, benchKeywordSpec())
	res := benchRun(b, plan, files)
	requireNoNotes(b, res.Messages)
	if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != len(files) {
		b.Fatalf("%d keyword findings, want %d - the PDFs were not read", got, len(files))
	}
}

// BenchmarkArchiveOfficeMembers runs the keyword check over 2 zips of 20 docx
// members, each declaring about 1 MiB of text.
func BenchmarkArchiveOfficeMembers(b *testing.B) {
	benchCores(b)
	dir := b.TempDir()
	text := strings.Repeat("lorem ipsum dolor sit amet ", 1<<20/27)
	var files []model.File
	for z := range 2 {
		var members []testkit.Member
		for i := range 20 {
			members = append(members, testkit.Member{fmt.Sprintf("docs/memo_%02d.docx", i), string(benchDOCX(text, "the password is hunter2"))})
		}
		path := testkit.WriteZip(b, filepath.Join(dir, fmt.Sprintf("memos_%d.zip", z)), members...)
		files = append(files, model.NewFile(path, "", -1, ""))
	}
	plan := benchLimitsPlan(b, config.GeneralConfig{}, false, benchKeywordSpec())
	res := benchRun(b, plan, files)
	requireNoNotes(b, res.Messages)
	if got := countFindings(res.Messages, "IsFreeOfKeywords"); got != 40 {
		b.Fatalf("%d keyword findings, want 40 - the docx members were not read", got)
	}
}
