//go:build !windows

package helper

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// rootGID is 0; a variable so that tests run by a person can stand in for it.
var rootGID uint32 = 0

// ensureSocketDir makes sure dir is a real directory owned by root that only
// root can write, creating it (0755, root:root) when it is absent.
//
// The directory is opened with O_NOFOLLOW|O_DIRECTORY and every test is made
// on that descriptor (fstat, fchown), so a name swapped for a symlink or
// another directory after the check changes nothing. Whatever exists and is
// not acceptable is REFUSED, never repaired: somebody else may have made it,
// and refusing costs the helper its start (a denial of service), never its
// token.
func ensureSocketDir(dir string) error {
	created := false
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := syscall.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("creating %s: %w", dir, err)
		}
		created = true
	} else if err != nil {
		return err
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%s must be a real directory, not a symlink or a file: %w", dir, err)
	}
	defer syscall.Close(fd)
	if created {
		if err := syscall.Fchown(fd, int(rootUID), int(rootGID)); err != nil {
			return fmt.Errorf("making %s root's: %w", dir, err)
		}
		if err := syscall.Fchmod(fd, 0o755); err != nil { // whatever the umask was
			return fmt.Errorf("setting the mode of %s: %w", dir, err)
		}
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st.Uid != rootUID || st.Mode&0o022 != 0 {
		return fmt.Errorf("%s exists but is not root's alone (owner %d, mode %o); refusing it: the helper's socket would not be its own", dir, st.Uid, st.Mode&0o7777)
	}
	return nil
}
