//go:build !windows

package helper

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A key directory that cannot be listed is an error, never "nothing held".
func TestForgetReportsADirectoryItCannotList(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if _, err := os.ReadDir(dir); err == nil {
		t.Skip("this user reads a mode 0 directory (root)")
	}
	if n, err := (&keyStore{dir: dir}).forget("https://s", ""); err == nil || n != 0 {
		t.Errorf("%d %v", n, err)
	}
}

func TestSyncDirNamesAMissingDirectory(t *testing.T) {
	if err := syncDir(t.TempDir()); err != nil {
		t.Errorf("a directory: %v", err)
	}
	if err := syncDir(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
}
