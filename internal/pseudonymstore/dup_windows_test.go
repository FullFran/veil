//go:build windows

package pseudonymstore_test

import "golang.org/x/sys/windows"

// dupFD duplicates a handle, so the store can close its copy without
// touching the test's own. VEIL_KEY_FD carries a handle on Windows.
func dupFD(fd uintptr) (uintptr, error) {
	process := windows.CurrentProcess()
	var dup windows.Handle
	err := windows.DuplicateHandle(process, windows.Handle(fd), process, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS)
	return uintptr(dup), err
}
