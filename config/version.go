package config

// version is the build's version. Release builds stamp it with
// -ldflags "-X github.com/eawag-rdm/pc/config.version=<tag>".
var version = "dev"

// Version returns the version stamped at build time, "dev" when unstamped
// or stamped empty.
func Version() string {
	if version == "" {
		return "dev"
	}
	return version
}
