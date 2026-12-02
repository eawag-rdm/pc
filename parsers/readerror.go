package parsers

import (
	"errors"
	"io/fs"
	"syscall"
)

// IsTransientReadError reports whether a failed read of a file may succeed on a
// retry: an *fs.PathError in the chain, as os.Open, os.Stat, os.ReadFile,
// File.Read and File.ReadAt return.
func IsTransientReadError(err error) bool {
	var pe *fs.PathError
	if !errors.As(err, &pe) {
		return false
	}
	return !errors.Is(err, syscall.EISDIR) &&
		!errors.Is(err, syscall.ENOTDIR) &&
		!errors.Is(err, syscall.ENAMETOOLONG) &&
		!errors.Is(err, syscall.ELOOP)
}
