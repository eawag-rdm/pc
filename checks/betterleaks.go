package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// secretFinding is one scanner hit, independent of the scanner used.
type secretFinding struct {
	Path string // the path in the scanned folder the file was found through
	Rule string
	Line int
}

// secretScanner scans the files in one folder on disk. The folder is pc's,
// made for the run, and its path absolute. It holds regular files and
// symlinks to regular files, in subfolders too, and nothing else: the
// scanner reads each file, a symlink's target for a symlink. Every finding
// names the path in the folder the file was found through - a symlink's own
// path, not its target's: that is how pc maps a finding back to its file. It
// must not unpack archives: pc hands it archive members already extracted,
// within the configured size limits.
type secretScanner interface {
	Scan(ctx context.Context, dir string) ([]secretFinding, error)
}

// betterleaksDefaultBinary is the scanner run when a rule names no binary,
// looked up on PATH.
const betterleaksDefaultBinary = "betterleaks"

// newSecretScanner builds the scanner a rule runs: binary, or the default
// when binary is "", capped to maxProcs. probe looks the binary up first, so
// an enabled rule whose scanner is missing fails at load instead of on every
// request; a disabled rule is built without the lookup.
func newSecretScanner(binary string, maxProcs int, probe bool) (secretScanner, error) {
	if binary == "" {
		binary = betterleaksDefaultBinary
	}
	if probe {
		if _, err := exec.LookPath(binary); err != nil {
			return nil, fmt.Errorf("scanner not usable: %v", err)
		}
	}
	return betterleaks{binary: binary, maxProcs: maxProcs}, nil
}

// betterleaks is the secretScanner backed by the external betterleaks binary.
// This file owns how it is run: the default binary and the PATH probe, its
// flags, the child process and how its CPU use is capped, its report format
// and report caps. How many procs comes from the rule (secrets.go).
type betterleaks struct {
	binary   string
	maxProcs int // > 0 caps the child's GOMAXPROCS
}

// blFinding is the subset of a betterleaks JSON report entry the secrets check
// consumes. The Secret/Match report fields are deliberately not decoded: the
// scanner runs with --redact=100 and secret values must never reach analysis
// output.
type blFinding struct {
	RuleID      string `json:"RuleID"`
	StartLine   int    `json:"StartLine"`
	File        string `json:"File"` // a symlink's target, resolved
	SymlinkFile string `json:"SymlinkFile"`
}

const (
	// betterleaksMaxReportBytes caps the JSON report accepted from the
	// scanner; a larger one aborts the scan instead of exhausting memory.
	betterleaksMaxReportBytes = 64 * 1024 * 1024
	// betterleaksMaxStderrBytes caps captured scanner logging kept for error messages.
	betterleaksMaxStderrBytes = 8 * 1024
)

// limitedBuffer accepts writes up to max bytes and silently discards the rest,
// so a runaway child process cannot grow pc-server's heap unbounded.
type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := l.max - l.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
			l.truncated = true
		}
		l.buf.Write(p)
	} else if n > 0 {
		l.truncated = true
	}
	return n, nil
}

// Scan scans the folder dir in one run and returns the parsed findings. All
// unpacking and size gating happens in pc before this call, so the scanner
// itself never opens archives (--max-archive-depth 0); it follows the
// folder's symlinks to the files pc links there (--follow-symlinks). The
// caller bounds the run through ctx; on cancellation the child process is
// killed.
func (b betterleaks) Scan(ctx context.Context, dir string) ([]secretFinding, error) {
	// An absolute path only: a relative name could be parsed as a flag by
	// the scanner and is ambiguous against pc-server's working directory.
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("betterleaks: refusing non-absolute path %q", dir)
	}
	cmd := exec.CommandContext(ctx, b.binary, "dir",
		"--no-banner", "--no-color",
		"--log-level", "error",
		"--exit-code", "0", // findings are results, not a process failure
		"--redact=100", // never emit secret values into the report
		"--report-format", "json",
		"--report-path", "-",
		"--max-archive-depth", "0", // pc unpacks archives itself (size-gated)
		"--follow-symlinks", // the files pc scans where they are are linked in dir
		dir,
	)
	stdout := &limitedBuffer{max: betterleaksMaxReportBytes}
	stderr := &limitedBuffer{max: betterleaksMaxStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if b.maxProcs > 0 {
		cmd.Env = append(os.Environ(), "GOMAXPROCS="+strconv.Itoa(b.maxProcs))
	}

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("betterleaks: scan aborted: %v", ctx.Err())
		}
		return nil, fmt.Errorf("betterleaks: %v (stderr: %s)", err, strings.TrimSpace(stderr.buf.String()))
	}

	report := bytes.TrimSpace(stdout.buf.Bytes())
	// No findings: betterleaks writes `[]` (v1.9.0+) or `null` (older); both yield none.
	if len(report) == 0 || string(report) == "null" {
		// An empty buffer of a run that wrote output is a spent budget.
		if stdout.truncated {
			return nil, fmt.Errorf("betterleaks: report exceeded %d bytes", betterleaksMaxReportBytes)
		}
		return nil, nil
	}
	var findings []blFinding
	if err := json.Unmarshal(report, &findings); err != nil {
		if stdout.truncated {
			return nil, fmt.Errorf("betterleaks: report exceeded %d bytes", betterleaksMaxReportBytes)
		}
		return nil, fmt.Errorf("betterleaks: unparsable report: %v", err)
	}
	out := make([]secretFinding, len(findings))
	for i, fd := range findings {
		// A file found through a symlink is named by the link: File is the
		// resolved target, which pc never handed on as such.
		path := fd.SymlinkFile
		if path == "" {
			path = fd.File
		}
		out[i] = secretFinding{Path: path, Rule: fd.RuleID, Line: fd.StartLine}
	}
	return out, nil
}
