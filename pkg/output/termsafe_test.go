package output

import "testing"

func TestTermSafe(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"clean ascii", `plain "quoted" back\slash`, `plain "quoted" back\slash`},
		{"printable non-ascii", "café 📄", "café 📄"},
		{"esc", "a\x1b[31mb", `a\x1b[31mb`},
		{"newline cr tab", "a\nb\rc\td", `a\nb\rc\td`},
		{"nul", "a\x00b", `a\x00b`},
		{"del", "a\x7fb", `a\x7fb`},
		{"c1 control", "a\u009bb", `a\u009bb`},
		{"invalid utf-8", "a\xffb", `a\xffb`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := TermSafe(tt.in); got != tt.want {
				t.Errorf("TermSafe(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}

	clean := "résumé 📄 data.csv"
	if n := testing.AllocsPerRun(100, func() { _ = TermSafe(clean) }); n != 0 {
		t.Errorf("TermSafe allocated %v times on a clean string", n)
	}
}
