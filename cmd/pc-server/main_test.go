package main

import (
	"bytes"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/testkit"
)

// TestForceExitRemovesScanTempDirs pins the second-signal path: the temp
// directory of a run still in flight is removed before exit is called, with 1.
// It runs in a child process, because forceExit latches
// checks.RemoveScanTempDirs process-wide.
func TestForceExitRemovesScanTempDirs(t *testing.T) {
	if !testkit.RunInChild(t) {
		return
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	rules := testkit.WithAnchors([]config.RuleSpec{testkit.SilentSecretsRule(t)}, checks.AnchoredChecks())
	cfg := config.Config{General: &config.GeneralConfig{MaxContentScanFileSize: 1 << 20}, Rules: rules}
	plan, err := checks.Compile(&cfg, checks.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}

	sess := plan.Begin(nil) // a run in flight
	defer sess.End()
	if dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*")); len(dirs) != 1 {
		t.Fatalf("the fixture must hold one live directory, got %v", dirs)
	}
	code := -1
	forceExit(func(c int) {
		code = c
		if dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*")); len(dirs) != 0 {
			t.Errorf("exit called with the temp copies still there: %v", dirs)
		}
	})
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
}

// TestPositionalArguments pins that a positional argument is refused like an
// unknown flag: exit 2, the reason and the usage on stderr, nothing on stdout.
// Without the check, "-version x" printed the version and "foo" started the
// server. The -version row is the control: the same binary exits 0 without one.
func TestPositionalArguments(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "pc-server")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	tests := []struct {
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{[]string{"-version"}, 0, "pc-server dev\n", ""},
		{[]string{"-version", "x"}, 2, "", `unexpected argument "x"`},
		{[]string{"foo"}, 2, "", `unexpected argument "foo"`},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			cmd := exec.Command(bin, tt.args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			code := 0
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tt.wantCode || stdout.String() != tt.wantStdout {
				t.Errorf("exit %d, stdout %q; want exit %d, stdout %q (stderr %q)", code, stdout.String(), tt.wantCode, tt.wantStdout, stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr %q does not contain %q", stderr.String(), tt.wantStderr)
			}
			if tt.wantCode == 2 && !strings.Contains(stderr.String(), "Usage:") {
				t.Errorf("stderr %q has no usage", stderr.String())
			}
		})
	}
}
