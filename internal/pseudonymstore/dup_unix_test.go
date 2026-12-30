//go:build unix

package pseudonymstore_test

import "syscall"

// dupFD duplicates a descriptor, so the store can close its copy without
// touching the test's own.
func dupFD(fd uintptr) (uintptr, error) {
	dup, err := syscall.Dup(int(fd))
	return uintptr(dup), err
}
