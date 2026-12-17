package main

import (
	"archive/zip"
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
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/output/report"
	"github.com/eawag-rdm/pc/testkit"
)

// testBinaryPath is the pc binary TestMain builds once for all tests.
var testBinaryPath string

func TestMain(m *testing.M) {
	os.Exit(runTests(m))
}

// runTests returns the exit code, so its deferred cleanup runs before os.Exit.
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
// testVersion the value TestMain stamps; TestCommandLine pins that the stamp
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

func writeTestFiles(t *testing.T, tempDir string) string {
	testDir := filepath.Join(tempDir, "test_scan")
	testkit.WriteFile(t, filepath.Join(testDir, "test.go"), []byte("password := \"secret123\"\n"))
	return testDir
}

// scanJSON runs a -json scan into doc and returns its stderr.
func scanJSON(t *testing.T, doc any, args ...string) string {
	t.Helper()
	cmd := exec.Command(testBinaryPath, append(args, "-json")...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("scan failed: %v\nstderr: %s", err, stderr.String())
	}
	if err := json.Unmarshal(out, doc); err != nil {
		t.Fatalf("stdout is not the JSON document: %v\n%s", err, out)
	}
	return stderr.String()
}

func exitCode(err error) int {
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exitErr):
		return exitErr.ExitCode()
	}
	return -1
}

func TestPDFWorkerSentinel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, testBinaryPath, "__pc-pdf-worker")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	var hello struct{ Err string }
	if err != nil || gob.NewDecoder(bytes.NewReader(stdout)).Decode(&hello) != nil || hello.Err != "" {
		t.Fatalf("no worker greeting: run %v, greeting %+v, stderr %.2000s", err, hello, stderr.String())
	}
}

func TestCommandLine(t *testing.T) {
	tempDir := t.TempDir()
	configPath := writeConfig(t, tempDir, "LocalCollector", localTail)
	testDir := writeTestFiles(t, tempDir)
	htmlPath := filepath.Join(tempDir, "r.html")
	usage := "Usage of"
	help := []string{usage, "-json-file"}

	for _, tt := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr []string
	}{
		{"help", []string{"-help"}, 0, "", help},
		{"help over version", []string{"-help", "-version"}, 0, "", help},
		{"help over positional", []string{"-help", "foo"}, 0, "", help},
		{"version without config", []string{"-config", "/nonexistent.toml", "-version"}, 0, "pc " + testVersion + "\n", nil},
		{"version and positional", []string{"-version", "x"}, 2, "", []string{`unexpected argument "x"`, usage}},
		{"json and plain", []string{"-config", configPath, "-location", testDir, "-json", "-plain"}, 1, "", []string{"--json and --plain cannot be used together"}},
		{"positional location", []string{"-config", configPath, "-plain", testDir, "-html", htmlPath}, 2, "", []string{fmt.Sprintf("unexpected argument %q", testDir), usage}},
		{"depth below -1", []string{"-depth", "-2"}, 2, "", []string{`invalid value "-2" for flag -depth`}},
		{"depth not a number", []string{"-depth", "all"}, 2, "", []string{`invalid value "all" for flag -depth`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(testBinaryPath, tt.args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			code := exitCode(cmd.Run())
			if code != tt.wantCode || stdout.String() != tt.wantStdout {
				t.Errorf("exit %d, stdout %q; want exit %d, stdout %q (stderr %q)", code, stdout.String(), tt.wantCode, tt.wantStdout, stderr.String())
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

func TestFileOutputs(t *testing.T) {
	const keywordHit = "Test security check 'password', 'secret'"
	const noReadme = "No readme.md or readme.txt at the top level. Please add one."
	tempDir := t.TempDir()
	configPath := writeConfig(t, tempDir, "LocalCollector", localTail)
	testDir := writeTestFiles(t, tempDir)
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
				os.Remove(p)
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

			type finding struct{ Check, Message string }
			var doc struct {
				Files []struct {
					Path     string
					Findings []finding
				}
				Repository struct{ Findings []finding }
			}
			if err := json.Unmarshal(jsonDoc, &doc); err != nil {
				t.Fatalf("%s is not the JSON document: %v", jsonPath, err)
			}
			if len(doc.Files) != 1 || doc.Files[0].Path != "test.go" ||
				!slices.Equal(doc.Files[0].Findings, []finding{{"IsFreeOfKeywords", keywordHit}}) {
				t.Errorf("files = %+v, want test.go with its keyword finding", doc.Files)
			}
			if !slices.Equal(doc.Repository.Findings, []finding{{"HasReadme", noReadme}}) {
				t.Errorf("repository findings = %+v, want the missing readme", doc.Repository.Findings)
			}
			for _, want := range []string{
				"Location: " + testDir + "\n",
				"📄 test.go (1 finding):\n  • [Should fix] " + keywordHit + "\n",
				"📁 Repository findings:\n  • [Should fix] " + noReadme + "\n",
				"Total findings: 2\n",
			} {
				if !strings.Contains(string(plain), want) {
					t.Errorf("plain file lacks %q:\n%s", want, plain)
				}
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

	t.Run("plain alone", func(t *testing.T) {
		out, err := exec.Command(testBinaryPath, "-config", configPath, "-location", testDir, "-plain").Output()
		if err != nil || !strings.Contains(string(out), "Total findings: 2\n") {
			t.Errorf("-plain: %v, stdout lacks the totals line:\n%s", err, out)
		}
	})
	t.Run("html alone", func(t *testing.T) {
		os.Remove(htmlPath)
		out, err := exec.Command(testBinaryPath, "-config", configPath, "-location", testDir, "-no-tui", "-html", htmlPath).Output()
		if err != nil || len(out) != 0 {
			t.Errorf("-html: %v, stdout %q, want nothing", err, out)
		}
		if _, err := os.Stat(htmlPath); err != nil {
			t.Error(err)
		}
	})
}

func TestOperatorLinesOnStderr(t *testing.T) {
	tempDir := t.TempDir()
	args := []string{"-config", writeConfig(t, tempDir, "LocalCollector", localTail), "-location", writeTestFiles(t, tempDir)}
	var doc struct {
		Files []struct {
			Path   string
			Errors []struct{ Reason string }
		}
	}
	if stderr := scanJSON(t, &doc, args...); stderr != "" {
		t.Errorf("stderr without a system error = %q, want nothing", stderr)
	}
	testkit.WriteFile(t, filepath.Join(args[3], "broken\x1b.zip"), []byte("not a zip"))
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	member, _ := zw.CreateHeader(&zip.FileHeader{Name: "in/m.txt", Method: zip.Store})
	member.Write([]byte("plain words"))
	zw.Close()
	testkit.WriteFile(t, filepath.Join(args[3], "sub", "a.zip"), bytes.Replace(zipped.Bytes(), []byte("plain words"), []byte("plain wordz"), 1))
	stderr := scanJSON(t, &doc, args...)
	if len(doc.Files) == 0 || doc.Files[0].Path != "broken\x1b.zip" || len(doc.Files[0].Errors) == 0 {
		t.Fatalf("files = %+v, want broken\\x1b.zip with an error", doc.Files)
	}
	if want := report.TermSafe("broken\x1b.zip") + ": " + doc.Files[0].Errors[0].Reason + " (zip: not a valid zip file)\n"; !strings.Contains(stderr, want) || strings.Contains(stderr, "\x1b") {
		t.Errorf("stderr = %q, want the line %q", stderr, want)
	}
	if !strings.Contains(stderr, "sub/a.zip > in/m.txt: ") {
		t.Errorf("stderr = %q, want the member labelled as in the result", stderr)
	}
}

func TestCrashLineKeepsItsLines(t *testing.T) {
	crash := "Check names on file 'a\x1b.txt' panicked: boom\ngoroutine 7 [running]:\nruntime/debug.Stack()\n\t/usr/lib/go/src/runtime/debug/stack.go:26 +0x5e\n"
	var stderr bytes.Buffer
	writeOperatorLines(&stderr, []string{"one line", crash}, nil, nil)
	want := "Warning: one line\nWarning: Check names on file 'a\\x1b.txt' panicked: boom\ngoroutine 7 [running]:\nruntime/debug.Stack()\n    /usr/lib/go/src/runtime/debug/stack.go:26 +0x5e\n"
	if stderr.String() != want {
		t.Errorf("stderr = %q, want %q", stderr.String(), want)
	}
}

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
			var doc struct {
				Files []struct {
					Path     string
					Warnings []struct{ Reason string }
				}
			}
			scanJSON(t, &doc, append([]string{"-config", tc.config, "-location", tree}, tc.depth...)...)
			var got, notes []string
			for _, f := range doc.Files {
				for _, n := range f.Warnings {
					notes = append(notes, f.Path+": "+n.Reason)
				}
				if len(f.Warnings) == 0 {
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

func TestScanCKANPackage(t *testing.T) {
	tempDir := t.TempDir()
	storage := filepath.Join(tempDir, "storage")
	ckan := testkit.FakeCKAN(t, storage, "demo-pkg", "", "",
		testkit.Upload{ID: "abcdef0123456789", Name: "notes.txt", Data: []byte("the password is here\n")})
	configPath := writeConfig(t, tempDir, "CkanCollector", fmt.Sprintf(
		"\n[collector.CkanCollector]\nattrs = {url = %q, token = \"\", verify = false, ckan_storage_path = %q}\n", ckan.URL, storage))

	var doc struct {
		Files []struct {
			Name     string
			Findings []struct{ Check string }
		}
	}
	scanJSON(t, &doc, "-config", configPath, "-location", "demo-pkg")
	if len(doc.Files) != 1 || doc.Files[0].Name != "notes.txt" || len(doc.Files[0].Findings) != 1 || doc.Files[0].Findings[0].Check != "IsFreeOfKeywords" {
		t.Errorf("files = %+v, want notes.txt with its keyword finding", doc.Files)
	}
}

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

	wantErrorEnvelope(t, []string{"-config", configPath, "-location", "demo-pkg", "-json"}, "collector_error", "transport error")
}

func TestScanContextSignals(t *testing.T) {
	if !testkit.RunInChild(t) {
		return
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	live := func() int {
		dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*"))
		return len(dirs)
	}
	exited, code := make(chan int, 1), -1
	ctx, stop := scanContext(func(code int) { exited <- code })
	defer stop() // gives SIGINT its default handling back

	// The signals come while the run is in flight: from a repository check, with the temp directory live.
	signaller := checks.CheckType{
		Name:   "signaller",
		Scopes: checks.ScopesOf(checks.ScopeRepository),
		Bind: func(config.RuleSpec, *config.GeneralConfig) (*checks.BoundRule, error) {
			return &checks.BoundRule{}, nil
		},
		RunRepository: func(context.Context, model.Repository, *checks.Batch, []*checks.BoundRule) []model.Message {
			if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
				t.Error(err)
				return nil
			}
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
				t.Error("the first signal did not cancel the scan's context")
				return nil
			}
			if live() != 1 {
				t.Error("the first signal must leave the temp directory to the run")
			}

			if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
				t.Error(err)
				return nil
			}
			select {
			case code = <-exited:
			case <-time.After(5 * time.Second):
				t.Error("the second signal did not exit")
				return nil
			}
			if live() != 0 {
				t.Error("the second signal must remove the temp directory before exit")
			}
			return nil
		},
	}
	rules := testkit.WithAnchors([]config.RuleSpec{testkit.SilentSecretsRule(t)})
	cfg := config.Config{General: &config.GeneralConfig{MaxFileSize: 1 << 20}, Rules: rules}
	plan, err := checks.Compile(&cfg, append(checks.NewRegistry(), signaller))
	if err != nil {
		t.Fatal(err)
	}
	checks.Run(ctx, &model.Logger{}, plan, nil, nil, nil, nil)
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
}

func TestScanOutcomeUnfinished(t *testing.T) {
	if err := scanOutcome(make(chan error, 1)); err != errScanUnfinished {
		t.Errorf("scanOutcome with nothing arrived = %v, want %v", err, errScanUnfinished)
	}
}

func wantErrorEnvelope(t *testing.T, args []string, wantType, wantMsg string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, testBinaryPath, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.Output()
	if ctx.Err() != nil {
		t.Fatalf("pc still ran after 20 s\nstderr: %s", stderr.String())
	}
	if exitCode(err) != 1 {
		t.Fatalf("want exit status 1, got %v\nstdout: %s\nstderr: %s", err, stdout, stderr.String())
	}
	var envelope struct {
		Error *struct{ Type, Message string }
	}
	if err := json.Unmarshal(stdout, &envelope); err != nil || envelope.Error == nil {
		t.Fatalf("stdout is not a JSON error envelope (%v):\n%s", err, stdout)
	}
	if envelope.Error.Type != wantType || !strings.Contains(envelope.Error.Message, wantMsg) {
		t.Errorf("error = %+v, want type %q and a message containing %q", *envelope.Error, wantType, wantMsg)
	}
}

func TestErrorEnvelope(t *testing.T) {
	tempDir := t.TempDir()
	missing := filepath.Join(tempDir, "nonexistent")
	ckanTail := fmt.Sprintf("\n[collector.CkanCollector]\nattrs = {url = \"http://127.0.0.1:1\", token = \"\", verify = false, ckan_storage_path = %q}\n", tempDir)
	badPattern := "\n[[rule]]\nname = \"HasOnlyASCII-bad-pattern\"\ncheck = \"HasOnlyASCII\"\ninclude = [\"(\"]\n"

	for _, tt := range []struct {
		name, collector, tail string
		args                  []string
		wantType, wantMsg     string
	}{
		{"config not TOML", "LocalCollector", "\n[invalid toml content", []string{"-location", "."}, "config_error", "Error loading config"},
		{"filter pattern", "LocalCollector", badPattern + localTail, []string{"-location", tempDir, "-json"}, "config_error", "HasOnlyASCII"},
		{"no operation.main", "", "", []string{"-location", "."}, "collector_error", "operation.main"},
		{"location missing", "LocalCollector", localTail, []string{"-location", missing}, "collector_error", missing},
		{"CKAN without package name", "CkanCollector", ckanTail, nil, "collector_error", "Please provide a CKAN package name"},
		{"depth for CKAN", "CkanCollector", ckanTail, []string{"-location", "demo-pkg", "-json", "-depth", "1"}, "collector_error", "-depth applies to a local folder only"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configPath := writeConfig(t, t.TempDir(), tt.collector, tt.tail)
			wantErrorEnvelope(t, append([]string{"-config", configPath}, tt.args...), tt.wantType, tt.wantMsg)
		})
	}
}

func TestSecretsTimeoutOverServerRequestTimeoutScans(t *testing.T) {
	tempDir := t.TempDir()
	secrets := "\n[[rule]]\nname = \"IsFreeOfSecrets\"\ncheck = \"IsFreeOfSecrets\"\nenabled = false\n  [rule.params]\n  timeoutSeconds = 400\n"
	configPath := writeConfig(t, tempDir, "LocalCollector", secrets+localTail)
	var doc struct{}
	scanJSON(t, &doc, "-config", configPath, "-location", writeTestFiles(t, tempDir))
}

func TestJunkFolderNotCounted(t *testing.T) {
	tempDir := t.TempDir()
	tree := filepath.Join(tempDir, "tree")
	for _, p := range []string{"readme.md", "a.txt", ".DS_Store/x.txt", ".DS_Store/y.txt", ".DS_Store/z.txt"} {
		testkit.WriteFile(t, filepath.Join(tree, p), []byte("x"))
	}
	configPath := writeConfig(t, filepath.Join(tempDir, "work"), "LocalCollector", localTail)
	t.Chdir(filepath.Dir(configPath))
	var doc struct{ Summary struct{ Files int } }
	scanJSON(t, &doc, "-config", configPath, "-location", "../tree")
	if doc.Summary.Files != 2 {
		t.Errorf("files scanned = %d, want 2", doc.Summary.Files)
	}
}

func TestProfileFlags(t *testing.T) {
	tempDir := t.TempDir()
	cpuPath := filepath.Join(tempDir, "cpu.prof")
	memPath := filepath.Join(tempDir, "mem.prof")
	out, err := exec.Command(testBinaryPath, "-config", writeConfig(t, tempDir, "LocalCollector", localTail), "-location", writeTestFiles(t, tempDir),
		"-cpuprofile", cpuPath, "-memprofile", memPath, "-json").CombinedOutput()
	if err != nil {
		t.Fatalf("scan failed: %v\n%s", err, out)
	}
	for _, p := range []string{cpuPath, memPath} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}

	t.Run("cpu profile complete on a fatal exit", func(t *testing.T) {
		badConfig := testkit.WriteFile(t, filepath.Join(tempDir, "bad.toml"), []byte("[general]\nmaxFileSize = -1\n"))
		cpuPath := filepath.Join(tempDir, "fatal-cpu.prof")
		wantErrorEnvelope(t, []string{"-config", badConfig, "-cpuprofile", cpuPath, "-json"}, "config_error", "maxFileSize")
		if info, err := os.Stat(cpuPath); err != nil || info.Size() == 0 {
			t.Errorf("the CPU profile is missing or empty after the fatal exit (stat: %v)", err)
		}
	})
}

func TestUnwritableOutput(t *testing.T) {
	tempDir := t.TempDir()
	configPath := writeConfig(t, tempDir, "LocalCollector", localTail)
	testDir := writeTestFiles(t, tempDir)
	// The parent is a regular file, so the write fails even as root.
	unwritable := filepath.Join(testkit.WriteFile(t, filepath.Join(tempDir, "not-a-dir"), nil), "report")
	flags := []string{"-html", "-json-file", "-plain-file"}

	for _, tt := range []struct {
		flag, wantType, wantMsg string
		written                 []string
	}{
		{"-html", "html_error", "Error generating HTML report", nil},
		{"-json-file", "json_error", "Error generating JSON report", []string{"-html"}},
		{"-plain-file", "plain_error", "Error generating plain text report", []string{"-html", "-json-file"}},
	} {
		t.Run(tt.flag, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"-config", configPath, "-location", testDir, "-no-tui"}
			for _, f := range flags {
				p := filepath.Join(dir, f)
				if f == tt.flag {
					p = unwritable
				}
				args = append(args, f, p)
			}
			wantErrorEnvelope(t, args, tt.wantType, tt.wantMsg)
			for _, f := range flags {
				_, err := os.Stat(filepath.Join(dir, f))
				if written := slices.Contains(tt.written, f); (err == nil) != written {
					t.Errorf("%s written = %v, want %v", f, err == nil, written)
				}
			}
		})
	}
}
