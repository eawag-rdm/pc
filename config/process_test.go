package config

import (
	"runtime"
	"runtime/debug"
	"testing"
)

func TestApply(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 2 {
		// With a budget of 1 a cap cannot be told from a no-op.
		t.Skip("needs a CPU budget above 1")
	}
	start := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(start)

	if got := ApplyMaxCores(1); got != 1 || runtime.GOMAXPROCS(0) != 1 {
		t.Errorf("ApplyMaxCores(1) settled on %d (GOMAXPROCS %d), want 1", got, runtime.GOMAXPROCS(0))
	}
	if got := ApplyMaxCores(1024); got != 1 || runtime.GOMAXPROCS(0) != 1 {
		t.Errorf("ApplyMaxCores(1024) raised the budget to %d (GOMAXPROCS %d); the cap is a ceiling only", got, runtime.GOMAXPROCS(0))
	}
	if got := ApplyMaxCores(0); got != 1 || runtime.GOMAXPROCS(0) != 1 {
		t.Errorf("ApplyMaxCores(0) settled on %d (GOMAXPROCS %d), want the unchanged budget 1", got, runtime.GOMAXPROCS(0))
	}
}

// A cap equal to the budget must still call GOMAXPROCS: that call stops the
// runtime raising the budget past the cap later.
func TestApplyPinsEqualBudget(t *testing.T) {
	start := runtime.GOMAXPROCS(0)
	orig := runtime.GOMAXPROCS
	pinned := []int{}
	set := func(n int) int {
		pinned = append(pinned, n)
		return orig(n)
	}
	defer runtime.GOMAXPROCS(start)

	if got := apply(set, start); got != start {
		t.Errorf("apply(set, %d) settled on %d, want the budget unchanged", start, got)
	}
	if len(pinned) != 1 || pinned[0] != start {
		t.Errorf("apply(set, %d) pinned %v, want exactly one call with %d: a cap that only lowers leaves the budget free to rise past maxCores later", start, pinned, start)
	}
}

func TestApplyMemoryLimitKeepsGOMEMLIMIT(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "1GiB")
	before := debug.SetMemoryLimit(-1)
	if got := ApplyMemoryLimit(64 << 20); got != before || debug.SetMemoryLimit(-1) != before {
		t.Fatalf("limit %d, want the one in force (%d)", got, before)
	}
}
