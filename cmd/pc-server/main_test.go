package main

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/checks"
	"github.com/eawag-rdm/pc/config"
	"github.com/eawag-rdm/pc/model"
	"github.com/eawag-rdm/pc/testkit"
)

func TestForceExitRemovesScanTempDirs(t *testing.T) {
	if !testkit.RunInChild(t) {
		return
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	code := -1
	// The second signal comes while the run is in flight: from a repository check, with the temp directory live.
	signaller := checks.CheckType{
		Name:   "signaller",
		Scopes: checks.ScopesOf(checks.ScopeRepository),
		Bind: func(config.RuleSpec, *config.GeneralConfig) (*checks.BoundRule, error) {
			return &checks.BoundRule{}, nil
		},
		RunRepository: func(context.Context, model.Repository, *checks.Batch, []*checks.BoundRule) []model.Message {
			if dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*")); len(dirs) != 1 {
				t.Errorf("the fixture must hold one live directory, got %v", dirs)
				return nil
			}
			forceExit(func(c int) {
				code = c
				if dirs, _ := filepath.Glob(filepath.Join(tmp, "pc-secrets-*")); len(dirs) != 0 {
					t.Errorf("exit called with the temp copies still there: %v", dirs)
				}
			})
			return nil
		},
	}
	rules := testkit.WithAnchors([]config.RuleSpec{testkit.SilentSecretsRule(t)})
	cfg := config.Config{General: &config.GeneralConfig{MaxFileSize: 1 << 20}, Rules: rules}
	plan, err := checks.Compile(&cfg, append(checks.NewRegistry(), signaller))
	if err != nil {
		t.Fatal(err)
	}
	checks.Run(context.Background(), &model.Logger{}, plan, nil, nil, nil, nil)
	if code != 1 {
		t.Errorf("exit code %d, want 1", code)
	}
}

func TestCommandLine(t *testing.T) {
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
