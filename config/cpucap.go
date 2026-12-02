// cpucap.go applies the operator's CPU ceiling to this process.

package config

import "runtime"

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
