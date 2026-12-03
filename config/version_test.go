package config

import "testing"

func TestVersion(t *testing.T) {
	saved := version
	t.Cleanup(func() { version = saved })
	for stamp, want := range map[string]string{"": "dev", "v1.2.3": "v1.2.3"} {
		version = stamp
		if got := Version(); got != want {
			t.Errorf("stamp %q: Version() = %q, want %q", stamp, got, want)
		}
	}
}
