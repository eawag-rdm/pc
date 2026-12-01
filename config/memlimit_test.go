package config

import (
	"runtime/debug"
	"testing"
)

// TestApplyMemoryLimitKeepsGOMEMLIMIT: a limit set by the operator is left alone.
func TestApplyMemoryLimitKeepsGOMEMLIMIT(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "1GiB")
	before := debug.SetMemoryLimit(-1)
	if got := ApplyMemoryLimit(64 << 20); got != before || debug.SetMemoryLimit(-1) != before {
		t.Fatalf("limit %d, want the one in force (%d)", got, before)
	}
}
