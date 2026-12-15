//go:build windows

package helper

import (
	"errors"
	"os"
)

// openKey opens a key file and checks on the handle that it is a regular
// file; its protection is the directory's DACL (see checkSecret).
func openKey(path string) (*os.File, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := fh.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		fh.Close()
		return nil, err
	}
	return fh, nil
}

// syncDir is not available for a directory on Windows; the rename is atomic.
func syncDir(string) error { return nil }
