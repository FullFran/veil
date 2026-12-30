//go:build windows

package pseudonymstore

import (
	"os"

	"golang.org/x/sys/windows"
)

// syncDir flushes a directory's entries to stable storage, so a rename or
// a removal in it survives a power loss. It is a variable only so tests
// can make it fail.
//
// os.Open cannot be used here: it opens a directory for reading, and
// FlushFileBuffers needs a handle with write access, so File.Sync on it
// fails with ERROR_ACCESS_DENIED. The handle is opened for writing
// instead; FILE_FLAG_BACKUP_SEMANTICS is what lets CreateFile open a
// directory at all.
var syncDir = func(dir string) error {
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return &os.PathError{Op: "sync", Path: dir, Err: err}
	}
	h, err := windows.CreateFile(path, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	// Nothing was written through this handle, so a failed close loses nothing.
	defer func() { _ = windows.CloseHandle(h) }()
	if err := windows.FlushFileBuffers(h); err != nil {
		return &os.PathError{Op: "sync", Path: dir, Err: err}
	}
	return nil
}
