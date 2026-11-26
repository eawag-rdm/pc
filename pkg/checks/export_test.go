package checks

import (
	"context"

	"github.com/eawag-rdm/pc/pkg/config"
)

// The lifetime tests live in pkg/checks: only its test files reach the fake scanner.

// SecretsRegistryForTest is the real registry with the secrets check's scanner
// replaced by the in-process fake, for the tests outside this package that
// drive a whole run. onScan, when non-nil, runs at the start of every scanner
// run with the paths it was handed; the fake then reports one finding per
// regular file among them.
func SecretsRegistryForTest(onScan func(ctx context.Context, paths []string)) Registry {
	fake := &hookScanner{goScanner: goScanner{report: echoFinding}, onScan: onScan}
	registry := NewRegistry()
	i, ok := registry.index["IsFreeOfSecrets"]
	if !ok {
		panic("SecretsRegistryForTest: no IsFreeOfSecrets in the registry")
	}
	registry.defs[i].Bind = func(spec config.RuleSpec, general *config.GeneralConfig) (*BoundRule, error) {
		return bindSecretsWith(spec, general, func(string, int, bool) (secretScanner, error) { return fake, nil })
	}
	return registry
}

// hookScanner is the goScanner with a hook at the start of each run.
type hookScanner struct {
	goScanner
	onScan func(ctx context.Context, paths []string)
}

func (s *hookScanner) Scan(ctx context.Context, paths []string) ([]secretFinding, error) {
	if s.onScan != nil {
		s.onScan(ctx, paths)
	}
	return s.goScanner.Scan(ctx, paths)
}

// UndoRemoveScanTempDirsForTest lets newSpool create directories again after a
// test called RemoveScanTempDirs, so the tests after it can still run scans.
func UndoRemoveScanTempDirsForTest() {
	liveSpools.mu.Lock()
	liveSpools.removed = false
	liveSpools.mu.Unlock()
}

// OnBeginForTest hands every Session p.Begin starts to f, so a test that runs
// the engine can read the run's counters. Set it before the plan's first run.
func OnBeginForTest(p *Plan, f func(*Session)) { p.onBegin = f }

// CountsForTest returns how many top-level containers the run's checks
// extracted and how many archives they walked.
func (s *Session) CountsForTest() (extractions, walks int64) {
	return s.extractions.Load(), s.walks.Load()
}

// BuildTestPDFForTest is buildTestPDF, for the tests outside this package.
func BuildTestPDFForTest(texts ...string) []byte { return buildTestPDF(texts...) }
