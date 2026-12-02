package main

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	jsonformatter "github.com/eawag-rdm/pc/output/json"
	plainformatter "github.com/eawag-rdm/pc/output/plain"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/testkit"
)

// testBinaryPath holds the path to the `pc` binary built once by TestMain and
// shared across all binary/integration tests in this package.
var testBinaryPath string

// TestMain builds the `pc` binary a single time before running the test
// suite, rather than rebuilding it in every individual test. The binary is
// written to a temporary directory that is removed after the run.
func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

// runTests holds the body of TestMain and returns the exit code, so deferred cleanup runs
// before the process exits. os.Exit does not run deferred functions.
func runTests(m *testing.M) int {
	if os.Getenv(testkit.ChildEnv) != "" {
		return m.Run() // a child of testkit.RunInChild needs no binary
	}
	tmpDir, err := os.MkdirTemp("", "pc-test-binary-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: failed to create temp dir for test binary: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmpDir)

	testBinaryPath = filepath.Join(tmpDir, "pc")

	buildCmd := exec.Command("go", "build", "-ldflags", "-X "+versionPath+"="+testVersion, "-o", testBinaryPath, ".")
	if output, err := buildCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: failed to build pc test binary: %v\nOutput: %s\n", err, string(output))
		return 1
	}

	return m.Run()
}

// versionPath is the variable the release builds stamp with -X, and
// testVersion the value TestMain stamps; TestVersionFlag pins that the stamp
// lands, since the linker ignores a wrong path silently.
const (
	versionPath = "github.com/eawag-rdm/pc/config.version"
	testVersion = "v9.9.9-test"
)

// cliRules is the [[rule]] set every CLI test config shares.
const cliRules = `
[[rule]]
name  = "IsFreeOfKeywords"
check = "IsFreeOfKeywords"
  [rule.params]
  keywords = ["password", "secret"]
  info     = "Test security check"

[[rule]]
name  = "IsValidName"
check = "IsValidName"
  [rule.params]
  disallowed_names = [".DS_Store"]

[[rule]]
name  = "HasReadme"
check = "HasReadme"
  [rule.params]
  readme_names = ["readme.md", "readme.txt"]

[[rule]]
name  = "HasOnlyASCII"
check = "HasOnlyASCII"

[[rule]]
name  = "HasNoWhiteSpace"
check = "HasNoWhiteSpace"
`

// writeConfig writes a CLI config into dir: an [operation.main] naming
// collector (none if empty), cliRules, then tail. It returns the path.
func writeConfig(t *testing.T, dir, collector, tail string) string {
	t.Helper()
	doc := cliRules + tail
	if collector != "" {
		doc = "[operation.main]\ncollector = \"" + collector + "\"\n" + doc
	}
	return testkit.WriteFile(t, filepath.Join(dir, "test_config.toml"), []byte(doc))
}

// localTail is the LocalCollector section of the default test config.
const localTail = "\n[collector.LocalCollector]\nattrs = {includeFolders = true}\n"

// createTestConfigFile writes the default test config: the local collector
// and cliRules.
func createTestConfigFile(t *testing.T, tempDir string) string {
	return writeConfig(t, tempDir, "LocalCollector", localTail)
}

// Test helper to create test files for scanning
func createTestFiles(t *testing.T, tempDir string) string {
	testDir := filepath.Join(tempDir, "test_scan")
	err := os.MkdirAll(testDir, 0755)
	if err != nil {
		t.Fatalf("Failed to create test directory: %v", err)
	}

	// Create a test Go file with potential issues
	testFile := filepath.Join(testDir, "test.go")
	testContent := `package main

import "fmt"

func main() {
	password := "secret123" // This should trigger keyword detection
	fmt.Println(password)
}
`
	err = os.WriteFile(testFile, []byte(testContent), 0644)
	if err != nil {
		t.Fatalf("Failed to create test file: %v", err)
	}

	return testDir
}

func TestPDFWorkerSentinel(t *testing.T) {
	// The PDF pool extracts by re-executing this binary with an argv sentinel, so the shipped
	// binary must take that argv over before it parses flags. The bound is generous because the
	// first run compiles the wasm module; it makes a wedged worker fail here, not as a timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, testBinaryPath, "__pc-pdf-worker")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	// A panicking worker dumps every goroutine, so only the tail is reported.
	stderrTail := func() string {
		s := strings.TrimSpace(stderr.String())
		if len(s) > 2000 {
			s = "..." + s[len(s)-2000:]
		}
		return s
	}
	if runErr != nil {
		t.Fatalf("worker run failed: %v (stderr %q)", runErr, stderrTail())
	}

	// The greeting is the whole conversation: whatever else the binary does on
	// stdout (a JSON report, a TUI) must not have happened.
	var hello struct {
		ProtocolVersion uint8
		Err             string
	}
	dec := gob.NewDecoder(&stdout)
	if err := dec.Decode(&hello); err != nil {
		t.Fatalf("worker did not greet its parent: %v (stdout %q, stderr %q)", err, stdout.String(), stderrTail())
	}
	if hello.Err != "" {
		t.Errorf("worker reported a broken runtime: %s (stderr %q)", hello.Err, stderrTail())
	}
	if hello.ProtocolVersion == 0 {
		t.Errorf("worker greeted with no protocol version (stderr %q)", stderrTail())
	}
	if err := dec.Decode(&hello); err == nil {
		t.Errorf("worker wrote more than its greeting with no job to answer (stderr %q)", stderrTail())
	}
}

func TestHelpFlagWins(t *testing.T) {
	expectedFlags := []string{"-config", "-location", "-help", "-version", "-no-tui", "-html", "-json", "-plain", "-json-file", "-plain-file", "-depth"}
	for _, args := range [][]string{
		{"-help"},
		{"-help", "-version"},
		{"-help", "-json", "-plain"},
		{"-help", "foo"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			output, err := exec.Command(testBinaryPath, args...).CombinedOutput()
			if err != nil {
				t.Fatalf("want exit status 0, got %v\n%s", err, output)
			}
			for _, flag := range expectedFlags {
				if !strings.Contains(string(output), flag) {
					t.Errorf("help output missing flag: %s", flag)
				}
			}
		})
	}
}

// TestVersionFlag pins -version: the stamped version on stdout, exit 0, no
// config read. A positional argument after it is still a usage error.
func TestVersionFlag(t *testing.T) {
	out, err := exec.Command(testBinaryPath, "-config", "/nonexistent.toml", "-version").Output()
	if err != nil {
		t.Fatalf("-version: %v", err)
	}
	if got, want := string(out), "pc "+testVersion+"\n"; got != want {
		t.Errorf("-version printed %q, want %q", got, want)
	}

	err = exec.Command(testBinaryPath, "-version", "x").Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Errorf("-version x: want exit status 2, got %v", err)
	}
}

// TestScanFindsResults pins that a scan's results reach every non-TUI
// output: the keyword in test.go and the missing readme, each where that
// output puts it.
func TestScanFindsResults(t *testing.T) {
	const keywordHit = "Test security check 'password', 'secret'"
	const noReadme = "No ReadMe file at the top level of the repository."

	// checkJSON requires the JSON document to carry both findings.
	checkJSON := func(t *testing.T, stdout []byte) {
		t.Helper()
		type finding struct{ Check, Message string }
		var doc struct {
			Timestamp string
			Files     []struct {
				Path     string
				Findings []finding
			}
			Repository struct{ Findings []finding }
		}
		if err := json.Unmarshal(stdout, &doc); err != nil {
			t.Fatalf("stdout is not the JSON document: %v\n%s", err, stdout)
		}
		if _, err := time.Parse(time.RFC3339, doc.Timestamp); err != nil {
			t.Errorf("timestamp %q is not RFC 3339: %v", doc.Timestamp, err)
		}
		if len(doc.Files) != 1 || doc.Files[0].Path != "test.go" ||
			!slices.Equal(doc.Files[0].Findings, []finding{{"IsFreeOfKeywords", keywordHit}}) {
			t.Errorf("files = %+v, want test.go with its keyword finding", doc.Files)
		}
		if !slices.Equal(doc.Repository.Findings, []finding{{"HasReadme", noReadme}}) {
			t.Errorf("repository findings = %+v, want the missing readme", doc.Repository.Findings)
		}
	}

	tempDir := t.TempDir()
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)
	htmlPath := filepath.Join(tempDir, "report.html")

	// checkHTML requires the report at htmlPath, written by this run, to carry
	// both findings: the page embeds the JSON document its script draws.
	checkHTML := func(t *testing.T) {
		t.Helper()
		page, err := os.ReadFile(htmlPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{keywordHit, noReadme} {
			if !strings.Contains(string(page), want) {
				t.Errorf("the HTML report does not carry %q", want)
			}
		}
	}

	for _, tc := range []struct {
		name  string
		args  []string
		check func(t *testing.T, stdout []byte)
	}{
		{"json", []string{"-json"}, checkJSON},
		{"plain", []string{"-plain"}, func(t *testing.T, stdout []byte) {
			for _, want := range []string{
				"📄 test.go (1 issue):\n  • [Should fix] " + keywordHit + "\n",
				"📁 Repository Issues:\n  • [Should fix] " + noReadme + "\n",
				"Total issues: 2\n",
			} {
				if !strings.Contains(string(stdout), want) {
					t.Errorf("plain output lacks %q:\n%s", want, stdout)
				}
			}
		}},
		// -json -html leaves stdout the JSON document: the notice is on stderr.
		{"json and html", []string{"-json", "-html", htmlPath}, func(t *testing.T, stdout []byte) {
			checkJSON(t, stdout)
			checkHTML(t)
		}},
		{"html alone", []string{"-html", htmlPath, "-no-tui"}, func(t *testing.T, stdout []byte) {
			if len(stdout) != 0 {
				t.Errorf("stdout = %q, want nothing", stdout)
			}
			checkHTML(t)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.Remove(htmlPath) // each row's report is its own
			cmd := exec.Command(testBinaryPath, append([]string{"-config", configPath, "-location", testDir}, tc.args...)...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			if err != nil {
				t.Fatalf("scan failed: %v\nstderr: %s", err, stderr.String())
			}
			tc.check(t, stdout)
			if want := "HTML report generated: " + htmlPath; slices.Contains(tc.args, "-html") && !strings.Contains(stderr.String(), want) {
				t.Errorf("stderr %q lacks %q", stderr.String(), want)
			}
		})
	}
}

// TestFileOutputs pins that the file outputs combine with each other and with either stdout
// format: the stdout format equals its file byte for byte, and file outputs alone print nothing.
func TestFileOutputs(t *testing.T) {
	tempDir := t.TempDir()
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)
	jsonPath := filepath.Join(tempDir, "r.json")
	plainPath := filepath.Join(tempDir, "r.txt")
	htmlPath := filepath.Join(tempDir, "r.html")
	all := []string{"-json-file", jsonPath, "-plain-file", plainPath, "-html", htmlPath}

	for _, tc := range []struct {
		name   string
		args   []string
		stdout string // path of the file stdout must equal; "" for no stdout
	}{
		{"json and every file", append([]string{"-json"}, all...), jsonPath},
		{"plain and every file", append([]string{"-plain"}, all...), plainPath},
		{"files only", append([]string{"-no-tui"}, all...), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, p := range []string{jsonPath, plainPath, htmlPath} {
				os.Remove(p) // each row's files are its own
			}
			cmd := exec.Command(testBinaryPath, append([]string{"-config", configPath, "-location", testDir}, tc.args...)...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			if err != nil {
				t.Fatalf("scan failed: %v\nstderr: %s", err, stderr.String())
			}
			read := func(p string) []byte {
				t.Helper()
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			jsonDoc, plain, page := read(jsonPath), read(plainPath), read(htmlPath)

			if tc.stdout == "" {
				if len(stdout) != 0 {
					t.Errorf("stdout = %q, want nothing", stdout)
				}
			} else if want := read(tc.stdout); !bytes.Equal(stdout, want) {
				t.Errorf("stdout differs from %s:\n%s\nfile:\n%s", tc.stdout, stdout, want)
			}

			var doc struct {
				Summary struct {
					FileFindings       int `json:"file_findings"`
					RepositoryFindings int `json:"repository_findings"`
				}
			}
			if err := json.Unmarshal(jsonDoc, &doc); err != nil {
				t.Fatalf("%s is not the JSON document: %v", jsonPath, err)
			}
			total := doc.Summary.FileFindings + doc.Summary.RepositoryFindings
			if want := fmt.Sprintf("Total issues: %d\n", total); total == 0 || !strings.Contains(string(plain), want) {
				t.Errorf("plain file lacks %q (JSON summary %+v):\n%s", want, doc.Summary, plain)
			}
			if !bytes.Contains(page, bytes.TrimSpace(jsonDoc)) {
				t.Errorf("the HTML report does not embed the JSON file's document")
			}
			for _, want := range []string{
				"HTML report generated: " + htmlPath,
				"JSON report generated: " + jsonPath,
				"plain text report generated: " + plainPath,
			} {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr %q lacks %q", stderr.String(), want)
				}
			}
		})
	}
}

// TestWriteOutputs pins the one file-writing step of both the terminal view
// and the run without it: every requested file is written, in order, and the
// first failure stops the rest and names its output.
func TestWriteOutputs(t *testing.T) {
	dir := t.TempDir()
	rep := report.Build(nil, nil, nil, nil, nil, time.Now())
	doc, err := jsonformatter.Render(rep)
	if err != nil {
		t.Fatal(err)
	}
	htmlPath, jsonPath, plainPath := filepath.Join(dir, "r.html"), filepath.Join(dir, "r.json"), filepath.Join(dir, "r.txt")

	if _, err := writeOutputs(rep, doc, fileOutputs(htmlPath, jsonPath, plainPath, "loc")); err != nil {
		t.Fatalf("writeOutputs: %v", err)
	}
	page, _ := os.ReadFile(htmlPath)
	if !bytes.Contains(page, doc) {
		t.Errorf("%s does not embed the JSON document", htmlPath)
	}
	if got, _ := os.ReadFile(jsonPath); string(got) != string(doc)+"\n" {
		t.Errorf("%s = %q, want the JSON document and a newline", jsonPath, got)
	}
	if got, _ := os.ReadFile(plainPath); string(got) != plainformatter.Render("loc", rep) {
		t.Errorf("%s = %q, want the plain summary", plainPath, got)
	}

	// The JSON file cannot be written: its parent is a regular file.
	for _, p := range []string{htmlPath, plainPath} {
		os.Remove(p)
	}
	badJSON := filepath.Join(jsonPath, "r.json")
	o, err := writeOutputs(rep, doc, fileOutputs(htmlPath, badJSON, plainPath, "loc"))
	if err == nil || o.path != badJSON || o.errType != "json_error" {
		t.Fatalf("writeOutputs = (%+v, %v), want the JSON output and its error", o, err)
	}
	if _, err := os.Stat(htmlPath); err != nil {
		t.Errorf("the HTML report before the failure was not written: %v", err)
	}
	if _, err := os.Stat(plainPath); !os.IsNotExist(err) {
		t.Errorf("the plain file after the failure was written (stat: %v)", err)
	}
}

// TestDepthFlag pins -depth: it overrides the config's folder depth in both
// directions, and without it the config decides.
func TestDepthFlag(t *testing.T) {
	tempDir := t.TempDir()
	tree := filepath.Join(tempDir, "tree")
	for _, p := range []string{"top.txt", "a/mid.txt", "a/b/deep.txt"} {
		testkit.WriteFile(t, filepath.Join(tree, p), []byte("the password\n"))
	}
	topOnly := writeConfig(t, filepath.Join(tempDir, "top"), "LocalCollector", "\n[collector.LocalCollector]\nattrs = {maxFolderDepth = 0}\n")
	unlimited := writeConfig(t, filepath.Join(tempDir, "all"), "LocalCollector", localTail)

	for _, tc := range []struct {
		name   string
		config string
		depth  []string
		want   []string
		note   string
	}{
		{"config top level", topOnly, nil, []string{"top.txt"}, ""},
		{"one level over top level", topOnly, []string{"-depth", "1"}, []string{"a/mid.txt", "top.txt"}, "a/b: Folder contents skipped: deeper than maxFolderDepth (1)."},
		{"unlimited over top level", topOnly, []string{"-depth", "-1"}, []string{"a/b/deep.txt", "a/mid.txt", "top.txt"}, ""},
		{"config unlimited", unlimited, nil, []string{"a/b/deep.txt", "a/mid.txt", "top.txt"}, ""},
		{"top level over unlimited", unlimited, []string{"-depth", "0"}, []string{"top.txt"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-config", tc.config, "-location", tree, "-json"}, tc.depth...)
			out, err := exec.Command(testBinaryPath, args...).Output()
			if err != nil {
				t.Fatalf("scan failed: %v\n%s", err, out)
			}
			var doc struct {
				Files []struct {
					Path    string
					Skipped []struct{ Reason string }
				}
			}
			if err := json.Unmarshal(out, &doc); err != nil {
				t.Fatalf("stdout is not the JSON document: %v\n%s", err, out)
			}
			var got, notes []string
			for _, f := range doc.Files {
				for _, n := range f.Skipped {
					notes = append(notes, f.Path+": "+n.Reason)
				}
				if len(f.Skipped) == 0 {
					got = append(got, f.Path)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("files with findings = %v, want %v", got, tc.want)
			}
			if tc.note != "" && !slices.Contains(notes, tc.note) {
				t.Errorf("notes %q, want %q among them", notes, tc.note)
			}
		})
	}
}

// TestScanCKANPackage pins the CKAN collector end to end: the CLI reads the
// package from package_show, its upload from the FileStore, and scans it.
func TestScanCKANPackage(t *testing.T) {
	tempDir := t.TempDir()
	storage := filepath.Join(tempDir, "storage")
	ckan := testkit.FakeCKAN(t, storage, "demo-pkg", "", "",
		testkit.Upload{ID: "abcdef0123456789", Name: "notes.txt", Data: []byte("the password is here\n")})
	configPath := writeConfig(t, tempDir, "CkanCollector", fmt.Sprintf(
		"\n[collector.CkanCollector]\nattrs = {url = %q, token = \"\", verify = false, ckan_storage_path = %q}\n", ckan.URL, storage))

	var stderr bytes.Buffer
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", "demo-pkg", "-json")
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if err != nil {
		t.Fatalf("scan failed: %v\nstderr: %s", err, stderr.String())
	}
	var doc struct {
		Files []struct {
			Name     string
			Findings []struct{ Check string }
		}
	}
	if err := json.Unmarshal(stdout, &doc); err != nil {
		t.Fatalf("stdout is not the JSON document: %v\n%s", err, stdout)
	}
	if len(doc.Files) != 1 || doc.Files[0].Name != "notes.txt" || len(doc.Files[0].Findings) != 1 || doc.Files[0].Findings[0].Check != "IsFreeOfKeywords" {
		t.Errorf("files = %+v, want notes.txt with its keyword finding\n%s", doc.Files, stdout)
	}
}

// TestScanCKANPackageTimesOut: a CKAN that accepts the call and never answers
// ends the CLI after [server] ckanRequestTimeoutSeconds with a collector error,
// instead of keeping it waiting.
func TestScanCKANPackageTimesOut(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	tempDir := t.TempDir()
	release := make(chan struct{})
	ckan := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(ckan.Close)
	t.Cleanup(func() { close(release) })
	configPath := writeConfig(t, tempDir, "CkanCollector", fmt.Sprintf(
		"\n[server]\nckanRequestTimeoutSeconds = 1\n[collector.CkanCollector]\nattrs = {url = %q, token = \"\", verify = false, ckan_storage_path = %q}\n", ckan.URL, tempDir))

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, testBinaryPath, "-config", configPath, "-location", "demo-pkg", "-json")
	start := time.Now()
	stdout, err := cmd.Output()
	if ctx.Err() != nil {
		t.Fatalf("the CLI still waited on CKAN after %v", time.Since(start))
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("exit = %v, want exit code 1\n%s", err, stdout)
	}
	if !strings.Contains(string(stdout), "collector_error") {
		t.Errorf("stdout lacks the collector error:\n%s", stdout)
	}
}

// TestScanCKANPackageRefusesZeroTimeout: a ckanRequestTimeoutSeconds of 0 is
// refused by name, as the server refuses it at boot, before CKAN is called.
func TestScanCKANPackageRefusesZeroTimeout(t *testing.T) {
	tempDir := t.TempDir()
	configPath := writeConfig(t, tempDir, "CkanCollector", fmt.Sprintf(
		"\n[server]\nckanRequestTimeoutSeconds = 0\n[collector.CkanCollector]\nattrs = {url = \"http://127.0.0.1:1\", token = \"\", verify = false, ckan_storage_path = %q}\n", tempDir))

	stdout, err := exec.Command(testBinaryPath, "-config", configPath, "-location", "demo-pkg", "-json").Output()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("exit = %v, want exit code 1\n%s", err, stdout)
	}
	if !strings.Contains(string(stdout), "collector_error") || !strings.Contains(string(stdout), "ckanRequestTimeoutSeconds") {
		t.Errorf("stdout lacks the collector error naming the key:\n%s", stdout)
	}
}

// TestScanContextSignals pins the CLI's signal handling: the first SIGINT
// cancels the scan's context and leaves the run's temp directory to the run;
// the second removes it and calls exit with 1.
func TestScanContextSignals(t *testing.T) {
	if !testkit.RunInChild(t) {
		return
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	rules := testkit.WithAnchors([]config.RuleSpec{testkit.SilentSecretsRule(t)}, checks.AnchoredChecks())
	cfg := config.Config{General: &config.GeneralConfig{MaxFileSize: 1 << 20}, Rules: rules}
	plan, err := checks.Compile(&cfg, checks.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	sess := plan.Begin(nil) // a run in flight
	defer sess.End()
	live := func() int {
		dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*"))
		return len(dirs)
	}

	exited := make(chan int, 1)
	ctx, stop := scanContext(func(code int) { exited <- code })
	defer stop() // gives SIGINT its default handling back

	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the first signal did not cancel the scan's context")
	}
	if live() != 1 {
		t.Error("the first signal must leave the temp directory to the run")
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exited:
		if code != 1 {
			t.Errorf("exit code %d, want 1", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second signal did not exit")
	}
	if live() != 0 {
		t.Error("the second signal must remove the temp directory before exit")
	}
}

func TestScanOutcome(t *testing.T) {
	failed := errors.New("HTML generation error: boom")
	tests := []struct {
		name string
		send bool
		err  error
		want error
	}{
		{"nothing arrived", false, nil, errScanUnfinished},
		{"completed", true, nil, nil},
		{"failed", true, failed, failed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outcome := make(chan error, 1)
			if tt.send {
				outcome <- tt.err
			}
			if got := scanOutcome(outcome); got != tt.want {
				t.Errorf("scanOutcome() = %v, want %v", got, tt.want)
			}
		})
	}
}

// wantErrorEnvelope runs the pc binary with args and requires exit status 1
// and a JSON error envelope of wantType whose message contains wantMsg.
func wantErrorEnvelope(t *testing.T, args []string, wantType, wantMsg string) {
	t.Helper()
	output, err := exec.Command(testBinaryPath, args...).CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("want exit status 1, got %v\nOutput: %s", err, output)
	}
	var envelope struct {
		Error *struct{ Type, Message string }
	}
	if err := json.Unmarshal(output, &envelope); err != nil || envelope.Error == nil {
		t.Fatalf("output is not a JSON error envelope (%v):\n%s", err, output)
	}
	if envelope.Error.Type != wantType || !strings.Contains(envelope.Error.Message, wantMsg) {
		t.Errorf("error = %+v, want type %q and a message containing %q", *envelope.Error, wantType, wantMsg)
	}
}

func TestInvalidConfig(t *testing.T) {
	tempDir := t.TempDir()

	// Create invalid config file
	invalidConfigPath := filepath.Join(tempDir, "invalid.toml")
	invalidContent := `[invalid toml content`
	err := os.WriteFile(invalidConfigPath, []byte(invalidContent), 0644)
	if err != nil {
		t.Fatalf("Failed to create invalid config file: %v", err)
	}

	wantErrorEnvelope(t, []string{"-config", invalidConfigPath, "-location", "."}, "config_error", "Error loading config")
}

// TestInvalidFilterPattern asserts the second boot gate: an include/exclude
// pattern that does not compile is refused before anything is scanned, with
// the same config_error envelope a malformed config produces.
func TestInvalidFilterPattern(t *testing.T) {
	tempDir := t.TempDir()

	configPath := writeConfig(t, tempDir, "LocalCollector", `
[[rule]]
name    = "HasOnlyASCII-bad-pattern"
check   = "HasOnlyASCII"
include = ["("]
`+localTail)
	wantErrorEnvelope(t, []string{"-config", configPath, "-location", tempDir, "-no-tui", "-json"}, "config_error", "HasOnlyASCII")
}

func TestNonexistentLocation(t *testing.T) {
	tempDir := t.TempDir()

	// Create valid config
	configPath := createTestConfigFile(t, tempDir)

	// Run scanner with nonexistent location
	nonexistentPath := filepath.Join(tempDir, "nonexistent")
	wantErrorEnvelope(t, []string{"-config", configPath, "-location", nonexistentPath}, "collector_error", nonexistentPath)
}

// TestLocationPathForms pins that the location is taken as given: a relative
// path that climbs with "..", a folder whose name contains "..", and an
// absolute path all scan, with no warning about the path.
func TestLocationPathForms(t *testing.T) {
	tempDir := t.TempDir()
	configPath := createTestConfigFile(t, tempDir)
	workDir := filepath.Join(tempDir, "work")
	dataDir := filepath.Join(tempDir, "x..y")
	for _, dir := range []string{workDir, dataDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	testkit.WriteFile(t, filepath.Join(dataDir, "readme.md"), []byte("x"))

	for _, location := range []string{"../x..y", dataDir} {
		t.Run(location, func(t *testing.T) {
			cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", location, "-json")
			cmd.Dir = workDir
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("scan of %q failed: %v\nOutput: %s", location, err, output)
			}
			var result struct {
				Summary struct {
					Files int `json:"files"`
				} `json:"summary"`
				Warnings []struct {
					Message string `json:"message"`
				} `json:"warnings"`
			}
			if err := json.Unmarshal(output, &result); err != nil {
				t.Fatalf("output is not valid JSON: %v\nOutput: %s", err, output)
			}
			if result.Summary.Files != 1 {
				t.Errorf("want 1 file scanned, got %d", result.Summary.Files)
			}
			if len(result.Warnings) != 0 {
				t.Errorf("want no warnings, got %+v", result.Warnings)
			}
		})
	}
}

// TestJunkFolderNotCounted: what lies below a junk folder is not collected,
// so the files scanned are only the others.
func TestJunkFolderNotCounted(t *testing.T) {
	tempDir := t.TempDir()
	tree := filepath.Join(tempDir, "tree")
	for _, p := range []string{"readme.md", "a.txt", ".DS_Store/x.txt", ".DS_Store/y.txt", ".DS_Store/z.txt"} {
		testkit.WriteFile(t, filepath.Join(tree, p), []byte("x"))
	}
	out, err := exec.Command(testBinaryPath, "-config", createTestConfigFile(t, tempDir), "-location", tree, "-json").Output()
	if err != nil {
		t.Fatalf("scan failed: %v\n%s", err, out)
	}
	var doc struct{ Summary struct{ Files int } }
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("stdout is not the JSON document: %v\n%s", err, out)
	}
	if doc.Summary.Files != 2 {
		t.Errorf("files scanned = %d, want 2", doc.Summary.Files)
	}
}

func TestEmptyDirectory(t *testing.T) {
	tempDir := t.TempDir()

	// Create valid config
	configPath := createTestConfigFile(t, tempDir)

	// Create empty directory
	emptyDir := filepath.Join(tempDir, "empty")
	if err := os.MkdirAll(emptyDir, 0755); err != nil {
		t.Fatalf("Failed to create empty directory: %v", err)
	}

	// Run scanner with empty directory. An empty location is NOT an error: it
	// produces a normal result carrying a clear "no files to analyse" notice
	// (surfaced like a skipped file). Use -json for deterministic, non-TUI output.
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", emptyDir, "-json")
	output, _ := cmd.CombinedOutput()

	var result map[string]interface{}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	// No error envelope: an empty directory is no longer treated as an error.
	if _, hasError := result["error"]; hasError {
		t.Errorf("empty directory must not produce an error result anymore. Output: %s", string(output))
	}

	// It must clearly state there were no files to analyse, as a skip-style
	// notice of the repository.
	repository, _ := result["repository"].(map[string]interface{})
	skipped, ok := repository["skipped"].([]interface{})
	if !ok || len(skipped) == 0 {
		t.Fatalf("expected a 'skipped' notice for an empty directory. Output: %s", string(output))
	}
	found := false
	for _, s := range skipped {
		if m, ok := s.(map[string]interface{}); ok {
			if reason, _ := m["reason"].(string); strings.Contains(reason, "no files found in the package") {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("expected a 'no files were found to analyse' skip notice. Output: %s", string(output))
	}
}

// TestConfigWithCKANCollector exercises the CKAN collector branch without network access: it
// omits -location, so the binary fails on the package name check before contacting CKAN.
func TestConfigWithCKANCollector(t *testing.T) {
	tempDir := t.TempDir()

	configPath := writeConfig(t, tempDir, "CkanCollector", `
[collector.CkanCollector]
attrs = {url = "https://example.com", token = "", verify = true}
`)

	wantErrorEnvelope(t, []string{"-config", configPath}, "collector_error", "Please provide a CKAN package name")
}

func TestProfileFlags(t *testing.T) {
	tempDir := t.TempDir()

	// Create test config and files
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)
	cpuProfilePath := filepath.Join(tempDir, "cpu.prof")
	memProfilePath := filepath.Join(tempDir, "mem.prof")

	// Run scanner with profiling flags (need --json since TUI is now default)
	cmd := exec.Command(testBinaryPath,
		"-config", configPath,
		"-location", testDir,
		"-cpuprofile", cpuProfilePath,
		"-memprofile", memProfilePath,
		"-json")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Scanner with profiling failed: %v\nOutput: %s", err, string(output))
	}

	// Verify profile files were created
	if _, err := os.Stat(cpuProfilePath); os.IsNotExist(err) {
		t.Error("CPU profile file was not created")
	}

	if _, err := os.Stat(memProfilePath); os.IsNotExist(err) {
		t.Error("Memory profile file was not created")
	}

	// Verify JSON output is still valid
	var result map[string]interface{}
	err = json.Unmarshal(output, &result)
	if err != nil {
		t.Fatalf("Output is not valid JSON with profiling: %v", err)
	}

	t.Run("cpu profile complete on a fatal exit", func(t *testing.T) {
		badConfig := testkit.WriteFile(t, filepath.Join(tempDir, "bad.toml"), []byte("[general]\nmaxFileSize = -1\n"))
		cpuPath := filepath.Join(tempDir, "fatal-cpu.prof")
		wantErrorEnvelope(t, []string{"-config", badConfig, "-cpuprofile", cpuPath, "-json"}, "config_error", "maxFileSize")
		info, err := os.Stat(cpuPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() == 0 {
			t.Error("the CPU profile is empty after the fatal exit")
		}
	})
}

func TestUnwritableOutput(t *testing.T) {
	tempDir := t.TempDir()

	// Create test config and files
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)

	// The parent of the output path is a regular file, so creating the folder
	// and writing the file fail even when the tests run as root.
	notADir := filepath.Join(tempDir, "not-a-dir")
	testkit.WriteFile(t, notADir, nil)
	invalidPath := filepath.Join(notADir, "report")

	for _, tt := range []struct{ flag, wantType, wantMsg string }{
		{"-html", "html_error", "Error generating HTML report"},
		{"-json-file", "json_error", "Error generating JSON report"},
		{"-plain-file", "plain_error", "Error generating plain text report"},
	} {
		t.Run(tt.flag, func(t *testing.T) {
			wantErrorEnvelope(t, []string{"-config", configPath, "-location", testDir, tt.flag, invalidPath, "-no-tui"}, tt.wantType, tt.wantMsg)
		})
	}
}

// TestDepthNotForCKAN: -depth sets how deep a local scan goes; a CKAN run is
// refused instead of ignoring the flag.
func TestDepthNotForCKAN(t *testing.T) {
	tempDir := t.TempDir()
	configPath := writeConfig(t, tempDir, "CkanCollector", fmt.Sprintf(
		"\n[collector.CkanCollector]\nattrs = {url = \"http://127.0.0.1:1\", token = \"\", verify = false, ckan_storage_path = %q}\n", tempDir))
	wantErrorEnvelope(t, []string{"-config", configPath, "-location", "demo-pkg", "-json", "-depth", "1"}, "collector_error", "-depth applies to a local folder only")
}

func TestUnknownCollector(t *testing.T) {
	tempDir := t.TempDir()

	configPath := writeConfig(t, tempDir, "UnknownCollector", "")

	// The config load refuses the name before any collector runs.
	wantErrorEnvelope(t, []string{"-config", configPath, "-location", "."}, "config_error", `[operation.main] collector must be "LocalCollector" or "CkanCollector", got "UnknownCollector"`)
}

// TestMissingOperationMain asserts that a config lacking an [operation.main]
// section fails cleanly with a collector_error envelope instead of panicking on
// a nil-map dereference of generalConfig.Operation["main"].
func TestMissingOperationMain(t *testing.T) {
	tempDir := t.TempDir()

	// Config without an [operation.main] section, but with the rules the
	// checks-config boot validation requires (so the failure under test is the
	// missing operation, not the missing rules).
	configPath := writeConfig(t, tempDir, "", "")

	wantErrorEnvelope(t, []string{"-config", configPath, "-location", "."}, "collector_error", "operation.main")
}

func TestJSONAndPlainConflict(t *testing.T) {
	tempDir := t.TempDir()

	// Create test config and files
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)

	// Run scanner with both --json and --plain (should fail)
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", testDir, "-json", "-plain")
	output, err := cmd.CombinedOutput()

	// Command should exit with non-zero code
	if err == nil {
		t.Fatal("Expected error when using both --json and --plain, but command succeeded")
	}

	// Verify error message
	outputStr := string(output)
	if !strings.Contains(outputStr, "--json and --plain cannot be used together") {
		t.Errorf("Expected conflict error message, got: %s", outputStr)
	}
}

func TestUsageErrors(t *testing.T) {
	// A positional argument would otherwise be dropped silently, together with
	// every flag after it, and the run would scan "." instead; it is refused
	// like an unknown flag: exit 2, a message on stderr, nothing on stdout.
	tempDir := t.TempDir()
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)
	htmlPath := filepath.Join(tempDir, "r.html")

	tests := []struct {
		name       string
		args       []string
		wantStderr []string
	}{
		{"positional location", []string{"-plain", testDir}, []string{"unexpected argument", fmt.Sprintf("%q", testDir)}},
		{"flag after positional", []string{"-plain", testDir, "-html", htmlPath}, []string{"unexpected argument", fmt.Sprintf("%q", testDir)}},
		{"unknown flag", []string{"-bogus"}, []string{"-bogus"}},
		{"depth below -1", []string{"-depth", "-2"}, []string{`invalid value "-2" for flag -depth`}},
		{"depth not a number", []string{"-depth", "all"}, []string{`invalid value "all" for flag -depth`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(testBinaryPath, append([]string{"-config", configPath}, tt.args...)...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()

			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
				t.Fatalf("want exit status 2, got %v (stdout %q, stderr %q)", err, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("want nothing on stdout, got %q", stdout.String())
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr %q does not contain %q", stderr.String(), want)
				}
			}
			if _, err := os.Stat(htmlPath); !os.IsNotExist(err) {
				t.Errorf("report %s was written (stat: %v)", htmlPath, err)
			}
		})
	}
}
