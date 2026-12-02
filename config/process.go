// process.go applies the operator's CPU ceiling to this process.

package config

import (
	"os"
	"runtime"
	"runtime/debug"
)

// ApplyMaxCores caps this process's CPU budget at maxCores and returns the
// budget. A cap above the current budget, or 0, changes nothing.
func ApplyMaxCores(maxCores int) int {
	return apply(runtime.GOMAXPROCS, maxCores)
}

// apply is ApplyMaxCores with the setter as a parameter, so a test can prove the pin
// happens when the cap does not lower the budget - the guarantee this package
// exists for, and one the runtime exposes no way to observe after the fact.
func apply(set func(int) int, maxCores int) int {
	budget := runtime.GOMAXPROCS(0)
	if maxCores > 0 && maxCores < budget {
		budget = maxCores
	}
	set(budget)
	return budget
}

// ApplyMemoryLimit sets Go's soft memory limit to maxMemory + MemoryHeadroom (runtime, scratch, garbage),
// once, at a composition root, unless GOMEMLIMIT is set. It returns the limit in force.
func ApplyMemoryLimit(maxMemory int64) int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return debug.SetMemoryLimit(-1) // -1 reads the limit without changing it
	}
	limit := maxMemory + MemoryHeadroom
	debug.SetMemoryLimit(limit)
	return limit
}
