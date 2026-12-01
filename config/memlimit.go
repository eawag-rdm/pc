package config

import (
	"os"
	"runtime/debug"
)

// ApplyMemoryLimit sets Go's soft memory limit to maxMemory + 256 MiB (runtime, scratch, garbage),
// once, at a composition root, unless GOMEMLIMIT is set. It returns the limit in force.
func ApplyMemoryLimit(maxMemory int64) int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return debug.SetMemoryLimit(-1) // -1 reads the limit without changing it
	}
	limit := maxMemory + 256<<20
	debug.SetMemoryLimit(limit)
	return limit
}
