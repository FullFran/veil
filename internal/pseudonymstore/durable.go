package pseudonymstore

import "os"

// syncFile flushes a file's data to stable storage. It is a variable only
// so tests can make it fail. syncDir, which does the same for a
// directory's entries, is per OS (durable_dir_*.go).
var syncFile = func(f *os.File) error { return f.Sync() }
