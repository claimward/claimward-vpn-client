//go:build windows

package helper

import "os"

// openKey opens a key file; its protection is the directory's DACL (see
// checkSecret).
func openKey(path string) (*os.File, error) { return os.Open(path) }

// syncDir is not available for a directory on Windows; the rename is atomic.
func syncDir(string) error { return nil }
