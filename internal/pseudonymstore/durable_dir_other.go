//go:build !windows

package pseudonymstore

import "os"

// syncDir flushes a directory's entries to stable storage, so a rename or
// a removal in it survives a power loss. It is a variable only so tests
// can make it fail.
var syncDir = func(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- the store's own sessions directory, opened only to fsync it
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
