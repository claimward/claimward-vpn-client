//go:build !windows

package helper

import (
	"errors"
	"os"
	"syscall"
)

// openKey opens a key file without following a symbolic link, and checks on
// the descriptor (not on the name) that it is a regular file.
func openKey(path string) (*os.File, error) {
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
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

// syncDir flushes a directory entry (a rename) to disk.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
