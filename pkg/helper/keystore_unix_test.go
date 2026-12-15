//go:build !windows

package helper

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncDirNamesAMissingDirectory(t *testing.T) {
	if err := syncDir(t.TempDir()); err != nil {
		t.Errorf("a directory: %v", err)
	}
	if err := syncDir(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
}
