package checks

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/pkg/config"
	"github.com/eawag-rdm/pc/pkg/structs"
)

// echoReport makes fakeScanner report one finding (rule "fake-rule", line 1)
// for every file path it is given, so a test can map findings back to sources
// whose temp paths it cannot know in advance.
const echoReport = "ECHO"

// fakeScanner writes a shell script that logs its args, and the content of
// every file it is given (to contents.txt beside the args log, each file
// headed by "== <path>"), and prints the given report on stdout, standing in
// for the betterleaks binary.
func fakeScanner(t *testing.T, report string) (binPath string, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	binPath = filepath.Join(dir, "fake-betterleaks")
	argsFile = filepath.Join(dir, "args.txt")
	contentsFile := filepath.Join(dir, "contents.txt")
	// The redirect target MUST stay quoted: t.TempDir() puts the subtest name
	// into the path, and an unquoted parenthesis or space kills the script
	// silently - which would make every "the scanner never ran" assertion pass
	// for the wrong reason.
	// The child's CPU cap arrives as an environment variable, not an argument,
	// so the log carries it too - it is the only place the cap is observable.
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"" + argsFile + "\"\nprintf 'GOMAXPROCS=%s\\n' \"$GOMAXPROCS\" >> \"" + argsFile + "\"\n" +
		"for a in \"$@\"; do if [ -f \"$a\" ]; then printf '== %s\\n' \"$a\" >> \"" + contentsFile + "\"; cat \"$a\" >> \"" + contentsFile + "\"; printf '\\n' >> \"" + contentsFile + "\"; fi; done\n"
	if report == echoReport {
		script += "sep=''; printf '['; for a in \"$@\"; do if [ -f \"$a\" ]; then printf '%s{\"RuleID\":\"fake-rule\",\"StartLine\":1,\"File\":\"%s\"}' \"$sep\" \"$a\"; sep=','; fi; done; printf ']\\n'\n"
	} else {
		script += "cat <<'EOF'\n" + report + "\nEOF\n"
	}
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binPath, argsFile
}

// scannedContents returns what fakeScanner logged of the files it was given,
// keyed by path; nil when the scanner never ran.
func scannedContents(t *testing.T, argsFile string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(argsFile), "contents.txt"))
	if err != nil {
		return nil
	}
	got := map[string]string{}
	for _, entry := range strings.Split("\n"+string(raw), "\n== ")[1:] {
		p, content, _ := strings.Cut(entry, "\n")
		got[p] = content
	}
	return got
}

// zipMember is one entry of a test zip. makeZip writes the entries IN THE ORDER
// given, which the iteration-order fixtures depend on.
type zipMember struct {
	name    string
	content string
}

// makeZip writes a zip of the given members to dir/name and returns its path.
func makeZip(t *testing.T, dir, name string, members []zipMember) string {
	t.Helper()
	zipPath := filepath.Join(dir, name)
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	for _, member := range members {
		w, err := zw.Create(member.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(member.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zf.Close(); err != nil {
		t.Fatal(err)
	}
	return zipPath
}

func leakTestConfig(binary string, generalOverride *config.GeneralConfig) config.Config {
	general := &config.GeneralConfig{
		MaxArchiveFileSize:     10 * 1024 * 1024,
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024 * 1024,
	}
	if generalOverride != nil {
		general = generalOverride
	}
	return config.Config{
		General: general,
		Rules: []config.RuleSpec{{
			Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true,
			Params: []map[string]interface{}{
				{"binary": binary},
			},
		}},
	}
}

// leakRule returns the leak scan's rule in cfg, the spec the fixtures amend.
// Looked up by check, and refused where the fixture declares two, so an
// amendment can never land on a rule it was not written for.
func leakRule(t *testing.T, cfg *config.Config) *config.RuleSpec {
	t.Helper()
	var found *config.RuleSpec
	for i := range cfg.Rules {
		if cfg.Rules[i].Check != "IsFreeOfSecrets" {
			continue
		}
		if found != nil {
			t.Fatal("the fixture declares several IsFreeOfSecrets rules; which one to amend is ambiguous")
		}
		found = &cfg.Rules[i]
	}
	if found == nil {
		t.Fatal("the fixture declares no IsFreeOfSecrets rule")
	}
	return found
}

func TestIsFreeOfSecretsPlainFileFindings(t *testing.T) {
	content := tempFile([]byte("stripe_key = \"sk_live_whatever\"\n"))
	defer os.Remove(content)

	report := fmt.Sprintf(`[
  {"RuleID": "stripe-access-token", "StartLine": 1, "File": %q},
  {"RuleID": "stripe-access-token", "StartLine": 7, "File": %q},
  {"RuleID": "generic-api-key", "StartLine": 3, "File": %q}
]`, content, content, content)
	bin, argsFile := fakeScanner(t, report)

	cfg := leakTestConfig(bin, nil)
	file := structs.File{Path: content, Name: "data.txt", Size: 10}
	msgs := runRepoRule(t, "IsFreeOfSecrets", cfg, structs.Repository{Files: []structs.File{file}})

	if len(msgs) != 1 {
		t.Fatalf("expected 1 condensed message, got %d: %v", len(msgs), msgs)
	}
	want := "Possible secret(s) detected: generic-api-key (line 3); stripe-access-token (lines 1, 7)"
	if msgs[0].Content != want {
		t.Errorf("content mismatch:\n got: %s\nwant: %s", msgs[0].Content, want)
	}
	if src, ok := msgs[0].Source.(structs.File); !ok || src.Name != "data.txt" {
		t.Errorf("finding not mapped back to source file: %v", msgs[0].Source)
	}

	// The scanner must have been invoked with the fixed safety flags.
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"dir", "--redact=100", "--max-archive-depth", "--exit-code"} {
		if !strings.Contains(string(args), flag) {
			t.Errorf("scanner args missing %q: %s", flag, args)
		}
	}
}

// TestIsFreeOfSecretsSizeGate pins the two whole-file size caps and their
// COMPOSITION: the [general] gate, the rule's own maxFileSize, and - where both
// are set - the lower of the two, named in the acknowledgement so an operator
// reads which one dropped the file.
func TestIsFreeOfSecretsSizeGate(t *testing.T) {
	small := tempFile([]byte("small"))
	big := tempFile([]byte(strings.Repeat("x", 2048)))
	defer os.Remove(small)
	defer os.Remove(big)

	tests := []struct {
		name           string
		maxContentScan int64
		maxFileSize    int64 // 0 = the rule declares no cap of its own
		wantLimit      string
	}{
		{"the global gate binds with no rule cap", 1024, 0, "exceeds maximum (1024 bytes)"},
		{"the rule's cap binds below the global gate", 1024 * 1024, 1024, "exceeds the rule's maxFileSize (1024 bytes)"},
		{"the global gate still binds under a laxer rule cap", 1024, 1024 * 1024, "exceeds maximum (1024 bytes)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin, argsFile := fakeScanner(t, "null")
			cfg := leakTestConfig(bin, &config.GeneralConfig{
				MaxArchiveFileSize:     10 * 1024 * 1024,
				MaxTotalArchiveMemory:  100 * 1024 * 1024,
				MaxContentScanFileSize: tt.maxContentScan,
			})
			if tt.maxFileSize > 0 {
				leakRule(t, &cfg).Params[0]["maxFileSize"] = tt.maxFileSize
			}

			files := []structs.File{
				{Path: small, Name: "small.txt", Size: 5},
				{Path: big, Name: "big.txt", Size: 2048},
			}
			msgs := runRepoRule(t, "IsFreeOfSecrets", cfg, structs.Repository{Files: files})

			if len(msgs) != 1 || !msgs[0].Skipped {
				t.Fatalf("expected exactly one aggregate skip message, got %v", msgs)
			}
			if !strings.Contains(msgs[0].Content, "1 file(s)") || !strings.Contains(msgs[0].Content, tt.wantLimit) {
				t.Errorf("skip message should count 1 oversized file against %q: %s", tt.wantLimit, msgs[0].Content)
			}
			args, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(args), big) {
				t.Errorf("oversized file must not reach the scanner: %s", args)
			}
			if !strings.Contains(string(args), small) {
				t.Errorf("small file should reach the scanner: %s", args)
			}
		})
	}
}

// TestIsFreeOfSecretsRuleSizeGateArchive pins WHERE the rule's cap is measured
// on an archive: on the container, before extraction - so an archive over the
// cap contributes no member to the scan, however small the member is.
func TestIsFreeOfSecretsRuleSizeGateArchive(t *testing.T) {
	dir := t.TempDir()
	zipPath := makeZip(t, dir, "data.zip", []zipMember{{"inner/secret.txt", "token = abc\n"}})
	plain := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(plain, []byte("token = abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	bin, argsFile := fakeScanner(t, "null")
	cfg := leakTestConfig(bin, nil)
	zipSize := structs.GetFileSize(zipPath)
	// One byte under the container's size: the member would pass every member
	// limit, so only a gate on the container itself can keep it out.
	leakRule(t, &cfg).Params[0]["maxFileSize"] = zipSize - 1

	files := []structs.File{
		{Path: plain, Name: "notes.txt", Size: structs.GetFileSize(plain)},
		{Path: zipPath, Name: "data.zip", Size: zipSize, IsArchive: true},
	}
	msgs := runRepoRule(t, "IsFreeOfSecrets", cfg, structs.Repository{Files: files})

	if len(msgs) != 1 || !msgs[0].Skipped || !strings.Contains(msgs[0].Content, "1 file(s)") {
		t.Fatalf("expected exactly one aggregate skip message counting the archive, got %v", msgs)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(args), "secret.txt") {
		t.Errorf("no member of an archive over the rule's cap may be extracted: %s", args)
	}
	if !strings.Contains(string(args), plain) {
		t.Errorf("file within the rule's cap should reach the scanner: %s", args)
	}
}

func TestIsFreeOfSecretsArchiveExtraction(t *testing.T) {
	dir := t.TempDir()
	zipPath := makeZip(t, dir, "data.zip", []zipMember{
		{"inner/secret.txt", "token = abc\n"},
		{"inner/too-big.txt", strings.Repeat("y", 4096)},
	})

	// The fake scanner echoes a finding for whatever path it got: capture args
	// first, then rerun assertions on the mapping via a report crafted after
	// the fact is impossible - so instead scan with a null report and assert
	// extraction behavior via args, then test mapping separately.
	bin, argsFile := fakeScanner(t, "null")
	general := &config.GeneralConfig{
		MaxArchiveFileSize:     1024, // big member exceeds this
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024,
	}
	cfg := leakTestConfig(bin, general)

	archive := structs.File{Path: zipPath, Name: "data.zip", Size: structs.GetFileSize(zipPath), IsArchive: true}
	msgs := runRepoRule(t, "IsFreeOfSecrets", cfg, structs.Repository{Files: []structs.File{archive}})

	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), "secret.txt") {
		t.Errorf("small member should be extracted and scanned: %s", args)
	}
	if strings.Contains(string(args), "too-big") {
		t.Errorf("oversized member must not be extracted for scanning: %s", args)
	}
	// The iterator reports the oversized member as a skip acknowledgement
	// (the member is identified via the message Source).
	foundSkip := false
	for _, m := range msgs {
		src, isFile := m.Source.(structs.File)
		if m.Skipped && isFile && strings.Contains(src.Name, "too-big") {
			foundSkip = true
		}
	}
	if !foundSkip {
		t.Errorf("expected a skip acknowledgement for the oversized member, got %v", msgs)
	}
	// Temp extraction dir must be gone afterwards.
	entries, _ := filepath.Glob(os.TempDir() + "/pc-leakcheck-*")
	if len(entries) != 0 {
		t.Errorf("temp extraction dirs left behind: %v", entries)
	}
}

// TestExtractArchivesWriteFailureKeepsAcks pins a member whose temp copy cannot
// be written: it is left out, and the acknowledgements recorded before it are
// kept.
func TestExtractArchivesWriteFailureKeepsAcks(t *testing.T) {
	dir := t.TempDir()
	// Oversized member FIRST so its skip ack is recorded while the iterator
	// buffers the first scannable member (i.e. before the write failure).
	zipPath := makeZip(t, dir, "data.zip", []zipMember{
		{"big.txt", strings.Repeat("y", 4096)},
		{"small.txt", "token = abc\n"},
	})

	cfg := leakTestConfig("unused", &config.GeneralConfig{
		MaxArchiveFileSize:     1024, // big.txt exceeds this -> ack recorded
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024,
	})
	archive := structs.File{Path: zipPath, Name: "data.zip", Size: structs.GetFileSize(zipPath), IsArchive: true}

	// A temp dir that does not exist makes every write of a member fail.
	in := scanInput{dir: filepath.Join(dir, "missing")}
	// No lists in this config, so the scan's selector filters nothing.
	messages := extractArchivesForLeakScan(context.Background(), archiveLimits(cfg.General), nil, []structs.File{archive}, &in)

	if len(in.paths) != 0 {
		t.Errorf("no member can be extracted when its write fails, got %v", in.paths)
	}
	foundAck := false
	for _, m := range messages {
		src, ok := m.Source.(structs.File)
		if m.Skipped && ok && strings.Contains(src.Name, "big.txt") {
			foundAck = true
		}
	}
	if !foundAck {
		t.Errorf("a write failure must not drop already-recorded skip acknowledgements, got %v", messages)
	}
}

// docxXML is a minimal word/document.xml with one paragraph per text.
func docxXML(paragraphs ...string) string {
	var body strings.Builder
	for _, p := range paragraphs {
		body.WriteString("<w:p><w:r><w:t>" + p + "</w:t></w:r></w:p>")
	}
	return `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>` + body.String() + `</w:body></w:document>`
}

// TestIsFreeOfSecretsTopLevelContainers pins A10: a top-level pdf, xlsx or docx
// reaches the scanner as the text pc extracts from it, in a .txt temp file, and
// a finding in it is reported against the original file. The scanner cannot
// read those formats itself, so passing them raw scanned nothing.
func TestIsFreeOfSecretsTopLevelContainers(t *testing.T) {
	dir := t.TempDir()
	docx := makeZip(t, dir, "notes.docx", []zipMember{{"word/document.xml", docxXML("first", "token in docx")}})
	pdf := writePDFFixture(t, buildTestPDF("clean page", "token in pdf"))
	tests := []struct {
		file structs.File
		text string // a piece of the text the scanner must see
	}{
		{structs.File{Path: docx, Name: "notes.docx"}, "token in docx"},
		{structs.File{Path: "../../testdata/test.xlsx", Name: "test.xlsx"}, "column2"},
		{pdf, "token in pdf"},
	}
	for _, tt := range tests {
		t.Run(tt.file.Name, func(t *testing.T) {
			bin, argsFile := fakeScanner(t, echoReport)
			tt.file.Size = structs.GetFileSize(tt.file.Path)
			msgs := runRepoRule(t, "IsFreeOfSecrets", leakTestConfig(bin, nil), structs.Repository{Files: []structs.File{tt.file}})

			contents := scannedContents(t, argsFile)
			if len(contents) != 1 {
				t.Fatalf("want exactly the extracted text scanned, got %v", contents)
			}
			for p, content := range contents {
				if p == tt.file.Path || !strings.HasSuffix(p, "_"+tt.file.Name+".txt") {
					t.Errorf("the scanner must get a .txt copy of the extracted text, got %q", p)
				}
				if !strings.Contains(content, tt.text) {
					t.Errorf("the scanned copy lacks %q: %q", tt.text, content)
				}
			}
			if len(msgs) != 1 || msgs[0].Skipped {
				t.Fatalf("want one finding, got %v", msgs)
			}
			if src, ok := msgs[0].Source.(structs.File); !ok || src.Name != tt.file.Name || src.Path != tt.file.Path {
				t.Errorf("finding not mapped back to %s: %+v", tt.file.Name, msgs[0].Source)
			}
		})
	}
}

// TestIsFreeOfSecretsTopLevelNonContainers pins the fall-through: a file named
// like a container that is not one (no zip, no %PDF magic), and a directory so
// named, reach the scanner as themselves, with no acknowledgement.
func TestIsFreeOfSecretsTopLevelNonContainers(t *testing.T) {
	dir := t.TempDir()
	fakeDOCX := filepath.Join(dir, "fake.docx")
	fakePDF := filepath.Join(dir, "fake.pdf")
	folder := filepath.Join(dir, "folder.pdf")
	for _, p := range []string{fakeDOCX, fakePDF} {
		if err := os.WriteFile(p, []byte("token = abc\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	bin, argsFile := fakeScanner(t, "null")
	files := []structs.File{
		{Path: fakeDOCX, Name: "fake.docx", Size: 12},
		{Path: fakePDF, Name: "fake.pdf", Size: 12},
		{Path: folder, Name: "folder.pdf", Size: 1},
	}
	msgs := runRepoRule(t, "IsFreeOfSecrets", leakTestConfig(bin, nil), structs.Repository{Files: files})
	if len(msgs) != 0 {
		t.Errorf("want no message, got %v", msgs)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !strings.Contains(string(args), f.Path+"\n") {
			t.Errorf("%s must reach the scanner as itself: %s", f.Name, args)
		}
	}
}

// TestIsFreeOfSecretsDamagedContainer pins the acknowledgement: a docx pc cannot
// parse gives the keyword check's skip reason and is not passed raw, where the
// scanner would read nothing of it and say nothing.
func TestIsFreeOfSecretsDamagedContainer(t *testing.T) {
	dir := t.TempDir()
	// Two word/document.xml parts: refused as unparsable.
	damaged := makeZip(t, dir, "notes.docx", []zipMember{
		{"word/document.xml", docxXML("token")},
		{"word/document.xml", docxXML("token")},
	})
	plain := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plain, []byte("nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin, argsFile := fakeScanner(t, "null")
	files := []structs.File{
		{Path: damaged, Name: "notes.docx", Size: structs.GetFileSize(damaged)},
		{Path: plain, Name: "plain.txt", Size: 8},
	}
	msgs := runRepoRule(t, "IsFreeOfSecrets", leakTestConfig(bin, nil), structs.Repository{Files: files})

	const parseAck = "Skipped content scan of file: container could not be parsed."
	if len(msgs) != 1 || !msgs[0].Skipped || msgs[0].Content != parseAck {
		t.Fatalf("want the parse acknowledgement only, got %v", msgs)
	}
	if src, ok := msgs[0].Source.(structs.File); !ok || src.Name != "notes.docx" {
		t.Errorf("acknowledgement not on the docx: %+v", msgs[0].Source)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(args), damaged) || strings.Contains(string(args), "notes.docx") {
		t.Errorf("a damaged docx must not reach the scanner: %s", args)
	}
}

// TestIsFreeOfSecretsTempDirUnavailable pins the one acknowledgement for a temp
// dir that cannot be created: it counts every file left unscanned for it - the
// archive and the docx whose text needed a copy - and the rest is still scanned.
func TestIsFreeOfSecretsTempDirUnavailable(t *testing.T) {
	dir := t.TempDir()
	docx := makeZip(t, dir, "notes.docx", []zipMember{{"word/document.xml", docxXML("token")}})
	zipPath := makeZip(t, dir, "data.zip", []zipMember{{"inner.txt", "token = abc\n"}})
	plain := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(plain, []byte("nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin, argsFile := fakeScanner(t, "null")
	// A temp root that does not exist makes the temp dir's creation fail.
	t.Setenv("TMPDIR", filepath.Join(dir, "missing"))

	files := []structs.File{
		{Path: docx, Name: "notes.docx", Size: structs.GetFileSize(docx)},
		{Path: zipPath, Name: "data.zip", Size: structs.GetFileSize(zipPath), IsArchive: true},
		{Path: plain, Name: "plain.txt", Size: 8},
	}
	msgs := runRepoRule(t, "IsFreeOfSecrets", leakTestConfig(bin, nil), structs.Repository{Files: files})
	const want = "Skipped leak scan of 2 file(s): temp dir unavailable."
	if len(msgs) != 1 || !msgs[0].Skipped || msgs[0].Content != want {
		t.Fatalf("want %q only, got %v", want, msgs)
	}
	if _, ok := msgs[0].Source.(structs.Repository); !ok {
		t.Errorf("acknowledgement not on the repository: %+v", msgs[0].Source)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), plain+"\n") {
		t.Errorf("the plain file must still be scanned: %s", args)
	}
}

// TestStageFileTempCopyFailure pins that extracted text the scan could not
// write is acknowledged on its file, not only logged.
func TestStageFileTempCopyFailure(t *testing.T) {
	dir := t.TempDir()
	docx := makeZip(t, dir, "notes.docx", []zipMember{{"word/document.xml", docxXML("token")}})
	// A temp dir that does not exist makes the write of the copy fail.
	in := scanInput{dir: filepath.Join(dir, "missing")}

	file := structs.File{Path: docx, Name: "notes.docx", Size: structs.GetFileSize(docx)}
	cfg := leakTestConfig("unused", nil)
	msgs, noTempDir := stageFile(context.Background(), &in, file, archiveLimits(cfg.General))
	if noTempDir {
		t.Error("the temp dir exists; only the write failed")
	}
	if len(msgs) != 1 || !msgs[0].Skipped || msgs[0].Content != fileTempCopyFailedReason || !msgs[0].Transient {
		t.Fatalf("want one transient temp-copy acknowledgement, got %v", msgs)
	}
	if src, ok := msgs[0].Source.(structs.File); !ok || src.Name != "notes.docx" {
		t.Errorf("acknowledgement not on the docx: %+v", msgs[0].Source)
	}
	if len(in.paths) != 0 {
		t.Errorf("nothing may reach the scanner, got %v", in.paths)
	}
}

// TestLeakSelectorAdmission pins what a leak [[rule]]'s include/exclude lists
// mean now that one compiled selector serves both leak-scan gates. Rows marked
// "preserved" admit the subject the old per-check filter admitted; rows that
// moved name their declared change.
func TestLeakSelectorAdmission(t *testing.T) {
	tests := []struct {
		name    string
		include []string
		exclude []string
		subject string
		admit   bool
	}{
		{"no list admits everything (preserved)", nil, nil, "anything.txt", true},
		{"include regex admits a match (preserved)", []string{`.*\.txt$`}, nil, "notes.txt", true},
		{"include regex rejects a non-match (preserved)", []string{`.*\.txt$`}, nil, "notes.log", false},
		{"include matches case-sensitively (preserved)", []string{`^secret`}, nil, "SECRET.txt", false},
		{"exclude regex rejects a match (preserved)", nil, []string{`.*\.log$`}, "notes.log", false},
		{"exclude regex admits a non-match (preserved)", nil, []string{`.*\.log$`}, "notes.txt", true},
		{"exclude matches case-sensitively (preserved)", nil, []string{`\.LOG$`}, "notes.log", true},
		// Change (d): the member gate reads the same regexes as the file gate,
		// so a metachar pattern filters a member path it could not touch before.
		{"member path filtered by regex, not by literal (change (d))", nil, []string{`.*\.log$`}, "inner/deep/run.log", false},
		// Change (a): the join leaked a leading (?i) into every later entry.
		{"inline flag applies to its own entry (change (a))", []string{`(?i)readme`, `data`}, nil, "README.md", true},
		{"inline flag no longer leaks into later entries (change (a))", []string{`(?i)readme`, `data`}, nil, "DATA.csv", false},
		// Change (f): the file gate matches RelPath, the declared subject, so a
		// path pattern reaches nested files as it reaches archive members.
		{"nested file excluded by a path pattern (change (f))", nil, []string{`^sub/`}, "sub/creds.txt", false},
		{"top-level file unaffected by a path pattern (change (f))", nil, []string{`^sub/`}, "creds.txt", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := config.RuleSpec{
				Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true,
				Include: tt.include, Exclude: tt.exclude,
			}
			selectors, err := compileRuleSelectors(spec, []Scope{ScopeRepository})
			if err != nil {
				t.Fatalf("compile selectors: %v", err)
			}
			gate := selectors[0].Gate
			if got := gate.Match(tt.subject); got != tt.admit {
				t.Errorf("Match(%q) = %v, want %v", tt.subject, got, tt.admit)
			}
		})
	}
}

// TestLeakSelectorRejectedAtLoad pins change (c) in its new home: the lists that
// cannot be honoured are refused at LOAD instead of skipping an already-started
// scan. The scan itself no longer compiles anything, so there is no runtime
// fail-closed branch left to test.
//
// The gate is Compile, which validates DISABLED rules too - the leak rule
// ships disabled, and its lists are compiled through exactly the constructor
// exercised here (ruleSpecs + compileRuleSelectors). That Compile validates a
// disabled rule at all is pinned by TestCompileValidatesDisabledRules.
func TestLeakSelectorRejectedAtLoad(t *testing.T) {
	tests := []struct {
		name    string
		include []string
		exclude []string
	}{
		{"uncompilable include pattern", []string{"["}, nil},
		{"uncompilable exclude pattern", nil, []string{"(unclosed"}},
		{"empty include entry", []string{""}, nil},
		{"empty exclude entry", nil, []string{""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Through the same assembly + selector compilation the boot gate
			// runs, with the scan DISABLED - the shipped state - so the refusal
			// is the one an operator would hit.
			cfg := &config.Config{Rules: rulesWithAnchors([]config.RuleSpec{{
				Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: false,
				Include: tt.include, Exclude: tt.exclude,
			}})}
			assertLeakListsRefused(t, cfg)
		})
	}
}

// assertLeakListsRefused compiles the leak rule cfg declares and demands that
// its lists are refused, with the scan DISABLED - the shipped state, which
// Compile validates like any other rule.
func assertLeakListsRefused(t *testing.T, cfg *config.Config) {
	t.Helper()
	specs, err := ruleSpecs(cfg, NewRegistry())
	if err != nil {
		t.Fatalf("assemble rule specs: %v", err)
	}
	for _, spec := range specs {
		if spec.Check != "IsFreeOfSecrets" {
			continue
		}
		if spec.Enabled {
			t.Fatal("the fixture ships the scan disabled")
		}
		_, serr := compileRuleSelectors(spec, []Scope{ScopeRepository})
		if serr == nil {
			t.Fatal("expected the selector compile to refuse the lists")
		}
		if !strings.Contains(serr.Error(), "IsFreeOfSecrets") {
			t.Errorf("the error must name the rule: %v", serr)
		}
		return
	}
	t.Fatal("no IsFreeOfSecrets spec assembled")
}

// TestLeakFilterGatesFilesAndMembers is the wiring test: ONE compiled selector
// filters top-level files and archive members within a single scan, so a
// pattern like `secret.*\.txt$` drops both. The uppercase member pins the
// case-SENSITIVE member matching, and the nested file pins the RelPath subject
// - `^sub/` reaches a nested file exactly as it would reach a nested member.
func TestLeakFilterGatesFilesAndMembers(t *testing.T) {
	dir := t.TempDir()
	dropped := filepath.Join(dir, "secret-notes.txt")
	kept := filepath.Join(dir, "public.txt")
	nested := filepath.Join(dir, "creds.txt") // collected as sub/creds.txt
	for _, p := range []string{dropped, kept, nested} {
		if err := os.WriteFile(p, []byte("token = abc\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	zipPath := filepath.Join(dir, "data.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	for _, member := range []string{"inner/secret.txt", "inner/other.txt", "inner/SECRET.txt"} {
		w, err := zw.Create(member)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("token = abc\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zf.Close(); err != nil {
		t.Fatal(err)
	}

	bin, argsFile := fakeScanner(t, "null")
	cfg := leakTestConfig(bin, nil)
	leakRule(t, &cfg).Exclude = []string{`secret.*\.txt$`, `^sub/`}

	// RelPath is what the file gate matches; the collectors set it (here by
	// hand, since the repository is built without one).
	files := []structs.File{
		{Path: dropped, Name: "secret-notes.txt", RelPath: "secret-notes.txt", Size: structs.GetFileSize(dropped)},
		{Path: kept, Name: "public.txt", RelPath: "public.txt", Size: structs.GetFileSize(kept)},
		{Path: nested, Name: "creds.txt", RelPath: "sub/creds.txt", Size: structs.GetFileSize(nested)},
		{Path: zipPath, Name: "data.zip", RelPath: "data.zip", Size: structs.GetFileSize(zipPath), IsArchive: true},
	}
	runRepoRule(t, "IsFreeOfSecrets", cfg, structs.Repository{Files: files})

	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("scanner did not run: %v", err)
	}
	args := string(raw)
	// Extracted members are written as "<idx>_<base>", so "_x.txt" identifies a
	// member and the bare path identifies a top-level file.
	for _, want := range []string{"public.txt", "_other.txt", "_SECRET.txt"} {
		if !strings.Contains(args, want) {
			t.Errorf("admitted subject %q missing from scanner args: %s", want, args)
		}
	}
	for _, unwanted := range []string{"secret-notes.txt", "_secret.txt", "creds.txt"} {
		if strings.Contains(args, unwanted) {
			t.Errorf("filtered subject %q reached the scanner: %s", unwanted, args)
		}
	}
}

func TestCondenseLeakFindingsMemberMapping(t *testing.T) {
	member := structs.ToFileWithDisplay("/data/data.zip", "inner/secret.txt", "inner/secret.txt", 12, "", "data.zip")
	in := scanInput{sources: map[string]structs.File{"/tmp/pc-leakcheck-x/a000/0000_secret.txt": member}}
	findings := []secretFinding{{Rule: "generic-api-key", Line: 2, Path: "/tmp/pc-leakcheck-x/a000/0000_secret.txt"}}

	msgs := condenseLeakFindings(findings, &in)
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	src, ok := msgs[0].Source.(structs.File)
	if !ok || src.ArchiveName != "data.zip" || src.Name != "inner/secret.txt" {
		t.Errorf("member finding should map to archive member source, got %+v", msgs[0].Source)
	}
	if !strings.Contains(msgs[0].Format(), "data.zip > inner/secret.txt") {
		t.Errorf("formatted message should show archive context: %s", msgs[0].Format())
	}
}

func TestFormatLeakLinesCap(t *testing.T) {
	got := formatLeakLines([]int{9, 1, 5, 3, 7, 11, 13})
	want := "lines 1, 3, 5, 7, 9 +2 more"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := formatLeakLines([]int{4}); got != "line 4" {
		t.Errorf("single line format wrong: %q", got)
	}
}

func TestLeakAttrsDefaults(t *testing.T) {
	a := leakAttrsFrom(nil, &config.GeneralConfig{MaxCores: 64})
	if a.binary != "" || a.timeoutSeconds != 120 || a.maxProcs != 4 || a.maxFileSize != 0 {
		t.Errorf("unexpected defaults: %+v", a)
	}
	a = leakAttrsFrom(map[string]interface{}{
		"binary": "/opt/bl", "timeoutSeconds": int64(30), "maxProcs": int64(1), "maxFileSize": int64(4096),
	}, &config.GeneralConfig{MaxCores: 64})
	if a.binary != "/opt/bl" || a.timeoutSeconds != 30 || a.maxProcs != 1 || a.maxFileSize != 4096 {
		t.Errorf("unexpected parsed attrs: %+v", a)
	}
}

// TestNewSecretScannerDefaultBinary pins that a rule naming no binary runs
// betterleaks, and that the binary and the cap reach the scanner unchanged.
func TestNewSecretScannerDefaultBinary(t *testing.T) {
	s, err := newSecretScanner("", 3, false)
	if err != nil || s != (betterleaks{binary: "betterleaks", maxProcs: 3}) {
		t.Errorf("default scanner = %#v, %v", s, err)
	}
	s, err = newSecretScanner("/opt/bl", 1, false)
	if err != nil || s != (betterleaks{binary: "/opt/bl", maxProcs: 1}) {
		t.Errorf("named scanner = %#v, %v", s, err)
	}
}

// TestLeakAttrsInheritMaxCores pins that the CHILD scanner obeys the CONFIGURED
// CPU cap: it is a separate process, so it inherits nothing from this one's
// GOMAXPROCS and would otherwise be the single place that ignores the cap.
func TestLeakAttrsInheritMaxCores(t *testing.T) {
	capped := leakAttrsFrom(map[string]interface{}{"maxProcs": int64(8)}, &config.GeneralConfig{MaxCores: 2})
	if capped.maxProcs != 2 {
		t.Errorf("maxProcs %d: the rule asked for 8 on a 2-core budget, want the budget", capped.maxProcs)
	}
	// Below the budget the rule's own, smaller number stands.
	under := leakAttrsFrom(map[string]interface{}{"maxProcs": int64(1)}, &config.GeneralConfig{MaxCores: 8})
	if under.maxProcs != 1 {
		t.Errorf("maxProcs %d: the budget must not RAISE the rule's own limit", under.maxProcs)
	}
	// The rule setting nothing still takes the budget, not its own default.
	silent := leakAttrsFrom(nil, &config.GeneralConfig{MaxCores: 1})
	if silent.maxProcs != 1 {
		t.Errorf("maxProcs %d with no rule param on a 1-core budget, want 1", silent.maxProcs)
	}
}

// TestSecretScanChildInheritsMaxCores pins the wiring, not the clamp: the bind
// must take the cap from the config it is handed, so the child scanner honours
// [general] maxCores however the rule was written.
func TestSecretScanChildInheritsMaxCores(t *testing.T) {
	content := tempFile([]byte("nothing to find\n"))
	defer os.Remove(content)

	bin, argsFile := fakeScanner(t, "null")
	cfg := leakTestConfig(bin, &config.GeneralConfig{
		MaxArchiveFileSize:     10 * 1024 * 1024,
		MaxTotalArchiveMemory:  100 * 1024 * 1024,
		MaxContentScanFileSize: 1024 * 1024 * 1024,
		MaxCores:               2,
	})
	rule := leakRule(t, &cfg)
	if len(rule.Params) != 1 {
		t.Fatalf("the leak rule carries %d parameter sets, want the fixture's one", len(rule.Params))
	}
	rule.Params[0]["maxProcs"] = int64(8)

	file := structs.File{Path: content, Name: "data.txt", Size: 10}
	runRepoRule(t, "IsFreeOfSecrets", cfg, structs.Repository{Files: []structs.File{file}})

	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(args), "GOMAXPROCS=2\n") {
		t.Errorf("child scanner ran without the configured 2-core cap (rule asked for 8): %s", args)
	}
}

// TestSecretParamsRefuseEnabled pins that "enabled" stays the RULE's own key:
// a parameter set carrying it is a load error, not a second switch over the
// scan that the rule's own one would silently disagree with.
func TestSecretParamsRefuseEnabled(t *testing.T) {
	cfg := leakTestConfig("betterleaks", nil)
	spec := leakRule(t, &cfg)
	if len(spec.Params) != 1 {
		t.Fatalf("the leak rule carries %d parameter sets, want the fixture's one", len(spec.Params))
	}
	spec.Params[0]["enabled"] = true

	def, known := NewRegistry().Lookup("IsFreeOfSecrets")
	if !known {
		t.Fatal("check \"IsFreeOfSecrets\" is not registered")
	}
	_, err := def.Bind(*spec, cfg.General)
	if err == nil || !strings.Contains(err.Error(), "enabled") {
		t.Errorf("a parameter set carrying enabled must be refused by name: %v", err)
	}
}

// TestSecretScannerProbedAtLoad pins that an enabled scan whose scanner is
// missing fails at load, while a disabled one still loads.
func TestSecretScannerProbedAtLoad(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-betterleaks")
	tests := []struct {
		name    string
		enabled bool
		binary  string // "" = the default name, searched on PATH
		onPath  bool   // PATH holds a default-named scanner
		wantErr string // "" = the rule loads
	}{
		{"an enabled scan is refused without its scanner", true, missing, false, missing},
		{"a disabled scan loads without its scanner", false, missing, false, ""},
		{"an enabled scan is refused when PATH lacks the default scanner", true, "", false, "betterleaks"},
		{"an enabled scan finds the default scanner on PATH", true, "", true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := config.RuleSpec{Name: "secret-scan", Check: "IsFreeOfSecrets", Enabled: tt.enabled}
			if tt.binary != "" {
				spec.Params = []map[string]interface{}{{"binary": tt.binary}}
			} else {
				dir := t.TempDir()
				if tt.onPath {
					if err := os.WriteFile(filepath.Join(dir, "betterleaks"), []byte("#!/bin/sh\n"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("PATH", dir)
			}
			cfg := anchoredConfig([]config.RuleSpec{spec})
			_, err := Compile(&cfg, NewRegistry())
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("want the rule to load, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("want an error naming %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestBetterleaksScanEdgeCases(t *testing.T) {
	scan := func(binary string, paths []string) ([]secretFinding, error) {
		return betterleaks{binary: binary, maxProcs: 1}.Scan(context.Background(), paths)
	}
	// Relative paths are refused.
	if _, err := scan("true", []string{"relative.txt"}); err == nil {
		t.Error("expected error for relative path")
	}
	// Empty path list is a no-op.
	if fs, err := scan("/nonexistent-binary", nil); err != nil || fs != nil {
		t.Errorf("empty path list should be a no-op, got %v, %v", fs, err)
	}
	// A failing binary surfaces stderr.
	dir := t.TempDir()
	failing := filepath.Join(dir, "failing")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(failing, []string{dir}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("expected stderr in error, got %v", err)
	}
	// Junk stdout is a parse error, valid JSON parses.
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("#!/bin/sh\necho 'not json'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(junk, []string{dir}); err == nil {
		t.Error("expected parse error for junk output")
	}
	good := filepath.Join(dir, "good")
	report := `[{"RuleID": "r", "StartLine": 1, "File": "/f"}]`
	if err := os.WriteFile(good, []byte("#!/bin/sh\ncat <<'EOF'\n"+report+"\nEOF\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, err := scan(good, []string{dir})
	if err != nil || len(fs) != 1 || fs[0].Rule != "r" || fs[0].Path != "/f" || fs[0].Line != 1 {
		t.Errorf("expected one finding, got %v, %v", fs, err)
	}
	// JSON `null` means no findings.
	null := filepath.Join(dir, "null")
	if err := os.WriteFile(null, []byte("#!/bin/sh\necho null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, err := scan(null, []string{dir}); err != nil || fs != nil {
		t.Errorf("null report should be no findings, got %v, %v", fs, err)
	}
	// JSON `[]` (betterleaks v1.9.0+) also means no findings.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("#!/bin/sh\necho '[]'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, err := scan(empty, []string{dir}); err != nil || len(fs) != 0 {
		t.Errorf("[] report should be no findings, got %v, %v", fs, err)
	}
}

// TestIsFreeOfSecretsRealBinary exercises the full path against a real
// betterleaks binary when one is on PATH; skipped otherwise (CI-safe). A planted
// GitHub token must be found by its own rule - in a text file and, through the extracted text,
// in a top-level docx - and its value must never reach a message.
func TestIsFreeOfSecretsRealBinary(t *testing.T) {
	if _, err := os.Stat("/usr/local/bin/betterleaks"); err != nil {
		if _, err := exec.LookPath("betterleaks"); err != nil {
			t.Skip("betterleaks binary not available")
		}
	}
	// Built at run time, so the token literal never appears in the source.
	tail := "8vK2mQ7xLpZ4wT9nB6cJ3hF5dS1gY0aE7uWq"
	token := "gh" + "p_" + tail
	dir := t.TempDir()
	text := filepath.Join(dir, "config.txt")
	if err := os.WriteFile(text, []byte("github_token = \""+token+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	docx := makeZip(t, dir, "notes.docx", []zipMember{{"word/document.xml", docxXML("intro", "github_token = "+token)}})

	for _, path := range []string{text, docx} {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			cfg := leakTestConfig("betterleaks", nil)
			file := structs.File{Path: path, Name: name, Size: structs.GetFileSize(path)}
			msgs := runRepoRule(t, "IsFreeOfSecrets", cfg, structs.Repository{Files: []structs.File{file}})
			found := false
			for _, m := range msgs {
				if strings.Contains(m.Content, tail) {
					t.Errorf("secret value leaked into message: %s", m.Content)
				}
				if m.Skipped {
					t.Errorf("unexpected skip message with real binary: %s", m.Content)
					continue
				}
				// The token rule itself, not a generic key rule that the
				// assignment alone could trip.
				if src, ok := m.Source.(structs.File); ok && src.Name == name && strings.Contains(m.Content, "github-pat") {
					found = true
				}
			}
			if !found {
				t.Errorf("the planted token was not found in %s: %v", name, msgs)
			}
		})
	}
}

// TestCheckSecretAttrsUnknownKeyLists pins the unknown-key error's allowed-key
// list: it names every knob a parameter set may carry, so a typo tells the
// operator what to write instead - and never "enabled", which is the rule's
// own key rather than a knob.
func TestCheckSecretAttrsUnknownKeyLists(t *testing.T) {
	ruleErr := checkSecretAttrs(map[string]interface{}{"nonsense": true})
	if ruleErr == nil {
		t.Fatal("an unknown parameter key must be a load error")
	}
	for _, knob := range []string{"binary", "timeoutSeconds", "maxProcs", "maxFileSize"} {
		if !strings.Contains(ruleErr.Error(), knob) {
			t.Errorf("the allowed-key list must name %q: %v", knob, ruleErr)
		}
	}
	if strings.Contains(ruleErr.Error(), "enabled") {
		t.Errorf("the rule allowed-key list must not name enabled: %v", ruleErr)
	}
}

// TestCheckSecretAttrsRefusesZeroTimeout pins that zero is an invalid VALUE,
// not an omission: a rule declaring it gets no default, so a scan with no time
// to run at all is refused here, where the knobs are type-checked.
func TestCheckSecretAttrsRefusesZeroTimeout(t *testing.T) {
	err := checkSecretAttrs(map[string]interface{}{"timeoutSeconds": int64(0)})
	if err == nil || !strings.Contains(err.Error(), "timeoutSeconds") {
		t.Errorf("a zero timeout must be refused by name: %v", err)
	}
}

// TestCheckSecretAttrsMaxFileSizeValues pins the size cap's two edges: zero is
// the OMISSION - the rule caps nothing of its own, the [general] limits alone
// stand - while a negative size is a value no gate can honour and so a load
// error, like every other invalid knob.
func TestCheckSecretAttrsMaxFileSizeValues(t *testing.T) {
	if err := checkSecretAttrs(map[string]interface{}{"maxFileSize": int64(0)}); err != nil {
		t.Errorf("a zero size cap means no cap of the rule's own and must load: %v", err)
	}
	err := checkSecretAttrs(map[string]interface{}{"maxFileSize": int64(-1)})
	if err == nil || !strings.Contains(err.Error(), "maxFileSize") {
		t.Errorf("a negative size cap must be refused by name: %v", err)
	}
}
