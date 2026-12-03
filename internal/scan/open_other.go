//go:build !unix

package scan

import "os"

// openNoFollow falls back to a plain open where O_NOFOLLOW is not available;
// the caller still checks that the opened file is regular.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
