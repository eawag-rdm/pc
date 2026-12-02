package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eawag-rdm/pc/config"
)

// TestBetterleaksScanArgsAndCap pins how the adapter runs the child: the fixed
// safety flags, the one folder after them, and the CPU cap, which arrives as
// an environment variable rather than an argument.
func TestBetterleaksScanArgsAndCap(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fake-betterleaks")
	argsFile := filepath.Join(dir, "args.txt")
	// The redirect target MUST stay quoted: t.TempDir() puts the test name into
	// the path, and an unquoted parenthesis or space kills the script silently.
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"" + argsFile + "\"\nprintf 'GOMAXPROCS=%s\\n' \"$GOMAXPROCS\" >> \"" + argsFile + "\"\necho '[]'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "scan-1")
	if _, err := (betterleaks{binary: bin, maxProcs: 2}).Scan(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("scanner did not run: %v", err)
	}
	args := string(raw)
	for _, want := range []string{"dir\n", "--redact=100\n", "--max-archive-depth\n0\n", "--exit-code\n0\n", "--follow-symlinks\n", "\n" + target + "\nGOMAXPROCS=2\n"} {
		if !strings.Contains(args, want) {
			t.Errorf("scanner run lacks %q: %s", want, args)
		}
	}
}

// TestBetterleaksReportCap pins the cap on the report: a report over it
// aborts the scan, and one that fills it exactly is read.
func TestBetterleaksReportCap(t *testing.T) {
	if testing.Short() {
		t.Skip("slow: runs without -short (merge gate, CI)")
	}
	const prefix, suffix = `[{"RuleID":"r","StartLine":1,"File":"f","Pad":"`, `"}]`
	want := fmt.Sprintf("report exceeded %d bytes", config.SecretsReportMax)
	for _, tt := range []struct {
		name    string
		pad     int
		wantErr bool
	}{
		{"over the cap", config.SecretsReportMax, true},
		{"filling the cap", config.SecretsReportMax - len(prefix) - len(suffix), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "fake-betterleaks")
			script := "#!/bin/sh\n" +
				"printf '%s' '" + prefix + "'\n" +
				"head -c " + fmt.Sprint(tt.pad) + " /dev/zero | tr '\\0' a\n" +
				"printf '%s' '" + suffix + "'\n"
			if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			found, err := betterleaks{binary: bin}.Scan(context.Background(), dir)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want %q", err, want)
				}
			} else if err != nil || len(found) != 1 {
				t.Errorf("got %d findings, err %v; want 1, nil", len(found), err)
			}
		})
	}
}

func TestBetterleaksScanEdgeCases(t *testing.T) {
	scan := func(binary string, dir string) ([]secretFinding, error) {
		return betterleaks{binary: binary, maxProcs: 1}.Scan(context.Background(), dir)
	}
	// A relative path is refused.
	if _, err := scan("true", "relative"); err == nil {
		t.Error("expected error for relative path")
	}
	// A failing binary surfaces stderr.
	dir := t.TempDir()
	failing := filepath.Join(dir, "failing")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(failing, dir); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("expected stderr in error, got %v", err)
	}
	// Junk stdout is a parse error, valid JSON parses.
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("#!/bin/sh\necho 'not json'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(junk, dir); err == nil {
		t.Error("expected parse error for junk output")
	}
	good := filepath.Join(dir, "good")
	// A file found through a symlink is named by the link, not its target.
	report := `[{"RuleID": "r", "StartLine": 1, "File": "/f"}, {"RuleID": "s", "StartLine": 2, "File": "/target", "SymlinkFile": "/dir/files/link"}]`
	if err := os.WriteFile(good, []byte("#!/bin/sh\ncat <<'EOF'\n"+report+"\nEOF\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, err := scan(good, dir)
	want := []secretFinding{{Path: "/f", Rule: "r", Line: 1}, {Path: "/dir/files/link", Rule: "s", Line: 2}}
	if err != nil || !slices.Equal(fs, want) {
		t.Errorf("got %v, %v; want %v", fs, err, want)
	}
	// JSON `null` means no findings.
	null := filepath.Join(dir, "null")
	if err := os.WriteFile(null, []byte("#!/bin/sh\necho null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, err := scan(null, dir); err != nil || fs != nil {
		t.Errorf("null report should be no findings, got %v, %v", fs, err)
	}
	// JSON `[]` (betterleaks v1.9.0+) also means no findings.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("#!/bin/sh\necho '[]'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if fs, err := scan(empty, dir); err != nil || len(fs) != 0 {
		t.Errorf("[] report should be no findings, got %v, %v", fs, err)
	}
}
