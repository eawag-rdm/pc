package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/eawag-rdm/pc/internal/testkit"
	"github.com/eawag-rdm/pc/pkg/checks"
	"github.com/eawag-rdm/pc/pkg/config"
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
