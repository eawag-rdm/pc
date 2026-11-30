package config

import "testing"

// TestVersion pins that an empty -X stamp (PC_VERSION=) reads as "dev".
func TestVersion(t *testing.T) {
	saved := version
	t.Cleanup(func() { version = saved })
	for stamp, want := range map[string]string{"": "dev", "dev": "dev", "v1.2.3": "v1.2.3"} {
		version = stamp
		if got := Version(); got != want {
			t.Errorf("stamp %q: Version() = %q, want %q", stamp, got, want)
		}
	}
}
