package config

import (
	"fmt"
	"testing"
)

var benchSink int

// benchSubjects builds member-path shaped subjects: nested directories and
// realistic names, 60-130 bytes, the range archive member paths actually fall
// in. Short base names flatter every scan; the gate is read from these.
func benchSubjects(b *testing.B, n int, forms []string) []string {
	b.Helper()
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(forms[i%len(forms)], i, i)
		if len(out[i]) < 60 || len(out[i]) > 130 {
			b.Fatalf("subject %q is %d bytes, want 60-130", out[i], len(out[i]))
		}
	}
	return out
}

var pathForms = []string{
	"campaign_2024/site_alpha/raw_measurements/sensor_%04d/timeseries_%04d.csv",
	"deliverables/reports/quarterly/2024_q3/analysis_summary_%04d_v%04d.pdf",
	"processing/intermediate/scratch/temp_run_%04d/checkpoint_%04d.log",
	"documentation/methods/supplementary/protocol_%04d/section_%04d.md",
	"archive/scans/high_resolution/plate_%04d/microscopy_capture_%04d.tif",
}

func benchSelector(b *testing.B, spec SelectorSpec) Selector {
	b.Helper()
	sel, err := CompileSelector(spec)
	if err != nil {
		b.Fatalf("Compile(%+v) failed: %v", spec, err)
	}
	return sel
}

// reportPerMatch converts the per-iteration cost into the per-match cost the
// gate is stated in.
func reportPerMatch(b *testing.B, matches int) {
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(matches), "ns/match")
}

var benchInclude = []string{"temp", `\.log`, "backup"}

// BenchmarkSelectorLiteral1000 is the gate: 1000 literal matches per iteration
// over member-path shaped subjects, 0 allocs/op and <= 150 ns per match.
func BenchmarkSelectorLiteral1000(b *testing.B) {
	sel := benchSelector(b, SelectorSpec{Rule: "bench", Include: benchInclude})
	subjects := benchSubjects(b, 1000, pathForms)
	hits := 0
	var sc Scratch
	b.ReportAllocs()
	for b.Loop() {
		for _, s := range subjects {
			sc.Set(s)
			if sel.MatchScratch(&sc) {
				hits++
			}
		}
	}
	reportPerMatch(b, len(subjects))
	benchSink = hits
}
