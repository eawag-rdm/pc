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

	"github.com/eawag-rdm/pc/internal/testkit"
	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/config"
)

// testBinaryPath holds the path to the `pc` binary built once by TestMain and
// shared across all binary/integration tests in this package.
var testBinaryPath string

// TestMain builds the `pc` binary a single time before running the test suite,
// rather than rebuilding it in every individual test. The binary is written to
// a temporary directory that is removed after the run.
//
// These tests build only with the Go toolchain (which any CI running `go test`
// already has), so they run everywhere -- local and CI -- with no external
// resources required.
func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

// runTests holds the body of TestMain and returns the exit code so that
// deferred cleanup runs before the process exits. os.Exit (used by TestMain)
// does not run deferred functions, so the temp dir holding the compiled test
// binary must be removed here, where no os.Exit is called.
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

	buildCmd := exec.Command("go", "build", "-o", testBinaryPath, ".")
	if output, err := buildCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: failed to build pc test binary: %v\nOutput: %s\n", err, string(output))
		return 1
	}

	return m.Run()
}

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
	// The PDF pool extracts by re-executing this very binary with an argv
	// sentinel, so the shipped binary must take that argv over before it parses
	// a flag or scans anything: it greets its parent on stdout and ends on the
	// first EOF, which with no stdin is immediately.
	//
	// The bound is generous because the first run compiles the wasm module; it
	// is there so a wedged worker fails here, with what it said on stderr,
	// rather than as the suite's own timeout.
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

func TestHelpFlag(t *testing.T) {
	// Test help flag
	cmd := exec.Command(testBinaryPath, "-help")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Help flag failed: %v", err)
	}

	// Verify help output contains expected flags
	helpText := string(output)
	expectedFlags := []string{"-config", "-location", "-help", "-no-tui", "-html", "-json", "-plain"}
	for _, flag := range expectedFlags {
		if !strings.Contains(helpText, flag) {
			t.Errorf("Help output missing flag: %s", flag)
		}
	}
}

func TestJSONOutput(t *testing.T) {
	tempDir := t.TempDir()

	// Create test config and files
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)

	// Run scanner with JSON output (explicit --json flag, since TUI is now default)
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", testDir, "-json")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Scanner failed: %v\nOutput: %s", err, string(output))
	}

	// Verify output is valid JSON
	var result map[string]interface{}
	err = json.Unmarshal(output, &result)
	if err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	// Verify JSON structure contains expected fields
	expectedFields := []string{"timestamp", "summary", "files", "repository", "metadata", "checks", "rules", "pdf_files", "errors", "warnings"}
	for _, field := range expectedFields {
		if _, exists := result[field]; !exists {
			t.Errorf("JSON output missing field: %s", field)
		}
	}

	// Verify timestamp format
	if timestamp, ok := result["timestamp"].(string); ok {
		_, err := time.Parse(time.RFC3339, timestamp)
		if err != nil {
			t.Errorf("Invalid timestamp format: %s", timestamp)
		}
	} else {
		t.Error("Timestamp field is not a string")
	}
}

func TestHTMLOutput(t *testing.T) {
	tempDir := t.TempDir()

	// Create test config and files
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)
	htmlPath := filepath.Join(tempDir, "report.html")

	// Run scanner with HTML output (need --no-tui since --html alone launches TUI)
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", testDir, "-html", htmlPath, "-no-tui")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Scanner with HTML output failed: %v\nOutput: %s", err, string(output))
	}

	// Verify HTML file was created
	if _, err := os.Stat(htmlPath); os.IsNotExist(err) {
		t.Fatal("HTML report file was not created")
	}

	// Verify HTML content
	htmlContent, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("Failed to read HTML file: %v", err)
	}

	htmlStr := string(htmlContent)

	// Verify basic HTML structure
	if !strings.Contains(htmlStr, "<!DOCTYPE html>") {
		t.Error("HTML file is missing DOCTYPE declaration")
	}

	if !strings.Contains(htmlStr, "Package Checker Scanner Report") {
		t.Error("HTML file is missing title")
	}

	// Verify output message
	outputStr := string(output)
	if !strings.Contains(outputStr, "HTML report generated") {
		t.Error("Missing HTML generation confirmation message")
	}

	if !strings.Contains(outputStr, htmlPath) {
		t.Error("Output message doesn't contain HTML file path")
	}
}

func TestJSONWithHTMLKeepsStdoutJSON(t *testing.T) {
	tempDir := t.TempDir()

	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)
	htmlPath := filepath.Join(tempDir, "report.html")

	// -json -html must leave stdout parseable: the notice belongs on stderr.
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", testDir, "-json", "-html", htmlPath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Scanner failed: %v\nStdout: %s\nStderr: %s", err, stdout.String(), stderr.String())
	}

	var result map[string]interface{}
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("Stdout is not valid JSON: %v\nStdout: %s", err, stdout.String())
	}

	if !strings.Contains(stderr.String(), "HTML report generated: "+htmlPath) {
		t.Errorf("Stderr lacks the HTML notice with the path: %q", stderr.String())
	}

	if _, err := os.Stat(htmlPath); err != nil {
		t.Fatalf("HTML report file was not created: %v", err)
	}
}

// TestScanFindsResults pins that a scan's results reach every non-TUI output:
// the keyword in test.go and the missing readme, each where that output puts
// it. The other output tests only check the shape, which an empty result has
// too.
func TestScanFindsResults(t *testing.T) {
	const keywordHit = "Test security check 'password', 'secret'"
	const noReadme = "No ReadMe file at the top level of the repository."

	// checkJSON requires the JSON document to carry both findings.
	checkJSON := func(t *testing.T, stdout []byte) {
		t.Helper()
		type finding struct{ Check, Message string }
		var doc struct {
			Files []struct {
				Path     string
				Findings []finding
			}
			Repository struct{ Findings []finding }
		}
		if err := json.Unmarshal(stdout, &doc); err != nil {
			t.Fatalf("stdout is not the JSON document: %v\n%s", err, stdout)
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

	for _, tc := range []struct {
		name  string
		args  []string
		check func(t *testing.T, stdout []byte)
	}{
		{"json", []string{"-json"}, checkJSON},
		{"plain", []string{"-plain"}, func(t *testing.T, stdout []byte) {
			for _, want := range []string{
				"📄 test.go (1 issue):\n  • " + keywordHit + "\n",
				"📁 Repository Issues:\n  • " + noReadme + "\n",
				"Total issues: 2\n",
			} {
				if !strings.Contains(string(stdout), want) {
					t.Errorf("plain output lacks %q:\n%s", want, stdout)
				}
			}
		}},
		{"json and html", []string{"-json", "-html", htmlPath}, func(t *testing.T, stdout []byte) {
			checkJSON(t, stdout)
			page, err := os.ReadFile(htmlPath)
			if err != nil {
				t.Fatal(err)
			}
			// The page embeds the JSON document its script draws.
			for _, want := range []string{keywordHit, noReadme} {
				if !strings.Contains(string(page), want) {
					t.Errorf("the HTML report does not carry %q", want)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(testBinaryPath, append([]string{"-config", configPath, "-location", testDir}, tc.args...)...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			if err != nil {
				t.Fatalf("scan failed: %v\nstderr: %s", err, stderr.String())
			}
			tc.check(t, stdout)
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
// the second removes it and calls exit with 1. It runs in a child process,
// because the second signal latches checks.RemoveScanTempDirs process-wide.
func TestScanContextSignals(t *testing.T) {
	if !testkit.RunInChild(t) {
		return
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	scanner := filepath.Join(t.TempDir(), "fake-betterleaks")
	if err := os.WriteFile(scanner, []byte("#!/bin/sh\necho '[]'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rules := []config.RuleSpec{{
		Name: "IsFreeOfSecrets", Check: "IsFreeOfSecrets", Enabled: true,
		Params: []map[string]interface{}{{"binary": scanner}},
	}}
	for _, name := range checks.AnchoredChecks() {
		rules = append(rules, config.RuleSpec{Name: name, Check: name, Enabled: true})
	}
	cfg := config.Config{General: &config.GeneralConfig{MaxContentScanFileSize: 1 << 20}, Rules: rules}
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

func TestInvalidConfig(t *testing.T) {
	tempDir := t.TempDir()

	// Create invalid config file
	invalidConfigPath := filepath.Join(tempDir, "invalid.toml")
	invalidContent := `[invalid toml content`
	err := os.WriteFile(invalidConfigPath, []byte(invalidContent), 0644)
	if err != nil {
		t.Fatalf("Failed to create invalid config file: %v", err)
	}

	// Run scanner with invalid config
	cmd := exec.Command(testBinaryPath, "-config", invalidConfigPath, "-location", ".")
	output, err := cmd.CombinedOutput()

	// Command should exit 1
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Expected exit code 1 for an invalid config, got %v", err)
	}

	// Check for error in JSON output
	var errorResult map[string]interface{}
	err = json.Unmarshal(output, &errorResult)
	if err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	// Verify error is present in JSON output
	if _, hasError := errorResult["error"]; !hasError {
		t.Errorf("Expected error in JSON output for invalid config, but none found. Output: %s", string(output))
	}

	// Verify error structure
	if errorField, exists := errorResult["error"]; exists {
		if errorMap, ok := errorField.(map[string]interface{}); ok {
			if errorType, exists := errorMap["type"]; !exists || errorType != "config_error" {
				t.Error("Error type should be 'config_error'")
			}
		} else {
			t.Error("Error field is not a map")
		}
	} else {
		t.Error("JSON error output missing 'error' field")
	}
}

// TestInvalidFilterPattern asserts the second boot gate: an include/exclude
// pattern that does not compile is refused before anything is scanned, with the
// same config_error envelope a malformed config produces. Before the selector
// rework a bad whitelist silently skipped every file instead.
func TestInvalidFilterPattern(t *testing.T) {
	tempDir := t.TempDir()

	configPath := writeConfig(t, tempDir, "LocalCollector", `
[[rule]]
name    = "HasOnlyASCII-bad-pattern"
check   = "HasOnlyASCII"
include = ["("]
`+localTail)

	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", tempDir, "-no-tui", "-json")
	output, err := cmd.CombinedOutput()

	// Command should exit 1
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Expected exit code 1 for an uncompilable pattern, got %v", err)
	}

	var errorResult map[string]interface{}
	if err := json.Unmarshal(output, &errorResult); err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}
	errorMap, ok := errorResult["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("Expected a config_error envelope for an uncompilable pattern. Output: %s", string(output))
	}
	if errorMap["type"] != "config_error" {
		t.Errorf("Error type should be 'config_error', got %v", errorMap["type"])
	}
	if msg, _ := errorMap["message"].(string); !strings.Contains(msg, "HasOnlyASCII") {
		t.Errorf("Error message should name the offending rule, got %q", msg)
	}
}

func TestNonexistentLocation(t *testing.T) {
	tempDir := t.TempDir()

	// Create valid config
	configPath := createTestConfigFile(t, tempDir)

	// Run scanner with nonexistent location
	nonexistentPath := filepath.Join(tempDir, "nonexistent")
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", nonexistentPath)
	output, err := cmd.CombinedOutput()

	// Command should exit 1
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Expected exit code 1 for a nonexistent location, got %v", err)
	}

	// Check for error in JSON output
	var errorResult map[string]interface{}
	err = json.Unmarshal(output, &errorResult)
	if err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	// Verify error is present in JSON output
	if _, hasError := errorResult["error"]; !hasError {
		t.Errorf("Expected error in JSON output for nonexistent location, but none found. Output: %s", string(output))
	}

	// Verify error indicates collector error
	if errorField, exists := errorResult["error"]; exists {
		if errorMap, ok := errorField.(map[string]interface{}); ok {
			if errorType, exists := errorMap["type"]; !exists || errorType != "collector_error" {
				t.Error("Error type should be 'collector_error'")
			}
		}
	}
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
			if reason, _ := m["reason"].(string); strings.Contains(reason, "No files were found to analyse") {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("expected a 'no files were found to analyse' skip notice. Output: %s", string(output))
	}
}

// TestConfigWithCkanCollector exercises the CkanCollector branch WITHOUT any
// network access: it omits the -location flag, so the binary fails fast on the
// "Please provide a CKAN package name" validation in main.go before it would
// ever contact a CKAN server. It is therefore safe to run in CI.
func TestConfigWithCkanCollector(t *testing.T) {
	tempDir := t.TempDir()

	configPath := writeConfig(t, tempDir, "CkanCollector", `
[collector.CkanCollector]
attrs = {url = "https://example.com", token = "", verify = true}
`)

	// Run scanner with CKAN collector but default location (should fail)
	cmd := exec.Command(testBinaryPath, "-config", configPath)
	output, err := cmd.CombinedOutput()

	// Command should exit 1
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Expected exit code 1 for a CKAN collector without -location, got %v", err)
	}

	// Check for error in JSON output
	var errorResult map[string]interface{}
	if err := json.Unmarshal(output, &errorResult); err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	// Verify error is present in JSON output
	if _, hasError := errorResult["error"]; !hasError {
		t.Errorf("Expected error in JSON output for CKAN collector with default location, but none found. Output: %s", string(output))
	}

	if errorField, exists := errorResult["error"]; exists {
		if errorMap, ok := errorField.(map[string]interface{}); ok {
			if message, exists := errorMap["message"]; exists {
				if !strings.Contains(message.(string), "CKAN package name") {
					t.Error("Error message should mention CKAN package name")
				}
			}
		}
	}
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
}

func TestInvalidHTMLPath(t *testing.T) {
	tempDir := t.TempDir()

	// Create test config and files
	configPath := createTestConfigFile(t, tempDir)
	testDir := createTestFiles(t, tempDir)

	// The parent of the HTML path is a regular file, so creating the folder
	// and writing the report fail even when the tests run as root.
	notADir := filepath.Join(tempDir, "not-a-dir")
	testkit.WriteFile(t, notADir, nil)
	invalidHTMLPath := filepath.Join(notADir, "report.html")

	// Run scanner with invalid HTML path (need --no-tui since --html alone launches TUI)
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", testDir, "-html", invalidHTMLPath, "-no-tui")
	output, err := cmd.CombinedOutput()

	// Command should exit 1
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Expected exit code 1 for an unwritable HTML path, got %v", err)
	}

	// Check for error in JSON output
	var errorResult map[string]interface{}
	err = json.Unmarshal(output, &errorResult)
	if err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	// Verify error is present in JSON output
	if _, hasError := errorResult["error"]; !hasError {
		t.Errorf("Expected error in JSON output for invalid HTML path, but none found. Output: %s", string(output))
	}

	// Verify error indicates HTML error
	if errorField, exists := errorResult["error"]; exists {
		if errorMap, ok := errorField.(map[string]interface{}); ok {
			if errorType, exists := errorMap["type"]; !exists || errorType != "html_error" {
				t.Error("Error type should be 'html_error'")
			}
		}
	}
}

func TestUnknownCollector(t *testing.T) {
	tempDir := t.TempDir()

	configPath := writeConfig(t, tempDir, "UnknownCollector", "")

	// Run scanner with unknown collector
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", ".")
	output, err := cmd.CombinedOutput()

	// Command should exit 1
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Expected exit code 1 for an unknown collector, got %v", err)
	}

	// Check for error in JSON output
	var errorResult map[string]interface{}
	if err := json.Unmarshal(output, &errorResult); err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	// Verify error is present in JSON output
	if _, hasError := errorResult["error"]; !hasError {
		t.Errorf("Expected error in JSON output for unknown collector, but none found. Output: %s", string(output))
	}

	if errorField, exists := errorResult["error"]; exists {
		if errorMap, ok := errorField.(map[string]interface{}); ok {
			if message, exists := errorMap["message"]; exists {
				// The config load refuses the name before any collector runs.
				if !strings.Contains(message.(string), `[operation.main] collector must be "LocalCollector" or "CkanCollector", got "UnknownCollector"`) {
					t.Errorf("Error message should name the unknown collector: %s", message)
				}
			}
		}
	}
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

	// Run scanner: must emit a JSON error envelope, not panic.
	cmd := exec.Command(testBinaryPath, "-config", configPath, "-location", ".")
	output, err := cmd.CombinedOutput()

	// Command should exit 1
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("Expected exit code 1 for a config missing [operation.main], got %v", err)
	}

	var errorResult map[string]interface{}
	if err := json.Unmarshal(output, &errorResult); err != nil {
		t.Fatalf("Output is not valid JSON: %v\nOutput: %s", err, string(output))
	}

	errorField, exists := errorResult["error"]
	if !exists {
		t.Fatalf("Expected an error envelope for a config missing [operation.main]. Output: %s", string(output))
	}
	errorMap, ok := errorField.(map[string]interface{})
	if !ok {
		t.Fatalf("Error field is not a map. Output: %s", string(output))
	}
	if errorType, _ := errorMap["type"].(string); errorType != "collector_error" {
		t.Errorf("Error type should be 'collector_error', got %q", errorType)
	}
	if message, _ := errorMap["message"].(string); !strings.Contains(message, "operation.main") {
		t.Errorf("Error message should mention [operation.main], got %q", message)
	}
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
