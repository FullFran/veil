package pseudonymstore

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSyncDir_RealDirectory runs the real directory sync, with no fake,
// after each kind of change the store makes in its directory. Every write
// of the store ends in it, so where it fails no session can be saved: on
// Windows, syncing a directory opened read-only is refused.
func TestSyncDir_RealDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir(empty dir) = %v", err)
	}

	path := filepath.Join(dir, "s.ctr")
	if err := writeDurable(dir, path, []byte(`{"version":1}`)); err != nil {
		t.Fatalf("writeDurable = %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != `{"version":1}` {
		t.Fatalf("ReadFile = (%q, %v), want the content written", got, err)
	}
	if exists(path + ".tmp") {
		t.Fatal("writeDurable left its temp file")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir(after a removal) = %v", err)
	}
}

// TestSyncDir_MissingDirectory_Fails: a directory that cannot be synced is
// an error, never a silent success.
func TestSyncDir_MissingDirectory_Fails(t *testing.T) {
	if err := syncDir(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("syncDir(missing dir) = nil, want an error")
	}
}
