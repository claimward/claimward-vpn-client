//go:build !windows

package helper

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/hproto"
)

// None of these needs root: this person stands in for root, and a second
// owner is only simulated by changing the expected uid.
func standInForRoot(t *testing.T) {
	t.Helper()
	oldU, oldG := rootUID, rootGID
	rootUID, rootGID = uint32(os.Getuid()), uint32(os.Getgid())
	t.Cleanup(func() { rootUID, rootGID = oldU, oldG })
}

func TestEnsureSocketDirCreatesIt(t *testing.T) {
	standInForRoot(t)
	old := syscall.Umask(0o077) // a restrictive umask must not leave 0700
	defer syscall.Umask(old)
	dir := filepath.Join(t.TempDir(), "run")
	if err := ensureSocketDir(dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("created %v, %v", fi, err)
	}
	if err := ensureSocketDir(dir); err != nil { // and again: now it exists
		t.Fatalf("second start: %v", err)
	}
	// checkDir compares with the literal uid 0: only meaningful as root
	if err := checkDir(dir); err != nil && os.Getuid() == 0 {
		t.Fatalf("checkDir refuses what ensureSocketDir made: %v", err)
	}
}

func TestEnsureSocketDirCreatesWithLooseUmask(t *testing.T) {
	standInForRoot(t)
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir := filepath.Join(t.TempDir(), "run")
	if err := ensureSocketDir(dir); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(dir); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestEnsureSocketDirRefuses(t *testing.T) {
	standInForRoot(t)
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	groupW := filepath.Join(base, "groupw")
	otherW := filepath.Join(base, "otherw")
	sticky := filepath.Join(base, "sticky")
	for _, d := range []string{groupW, otherW, sticky} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for d, m := range map[string]os.FileMode{groupW: 0o775, otherW: 0o757, sticky: 0o777 | os.ModeSticky} {
		if err := os.Chmod(d, m); err != nil {
			t.Fatal(err)
		}
	}
	dangling := filepath.Join(base, "dangling")
	if err := os.Symlink(filepath.Join(base, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct{ path, want string }{
		"symlink to a good directory": {link, "real directory"},
		"dangling symlink":            {dangling, "real directory"},
		"file instead of directory":   {file, "real directory"},
		"group-writable":              {groupW, "not root's alone"},
		"world-writable":              {otherW, "not root's alone"},
		"sticky but writable":         {sticky, "not root's alone"}, // unlike checkDir, no sticky exception
	} {
		t.Run(name, func(t *testing.T) {
			err := ensureSocketDir(tc.path)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
	// the symlink's target was not touched
	if fi, _ := os.Stat(real); fi.Mode().Perm() != 0o755 {
		t.Fatalf("target changed to %v", fi.Mode().Perm())
	}
}

func TestEnsureSocketDirRefusesWrongOwner(t *testing.T) {
	standInForRoot(t)
	dir := t.TempDir()
	rootUID = uint32(os.Getuid()) + 1 // "root" is somebody else: we own it, so it is not root's
	err := ensureSocketDir(dir)
	if err == nil || !strings.Contains(err.Error(), "not root's alone") {
		t.Fatalf("got %v", err)
	}
}

func TestEnsureSocketDirParentMissing(t *testing.T) {
	standInForRoot(t)
	if err := ensureSocketDir(filepath.Join(t.TempDir(), "a", "b")); err == nil {
		t.Fatal("made a directory under a missing parent")
	}
}

func TestListenInManagedDirNeedsNoManagedDirElsewhere(t *testing.T) {
	// A socket anywhere but the platform's default directory is only checked,
	// never created: a missing directory is an error, not a mkdir.
	missing := filepath.Join(t.TempDir(), "missing", "h.sock")
	if _, err := Listen(missing, "nonexistent-group-xyz"); err == nil {
		t.Fatal("listened")
	}
	if _, err := os.Lstat(filepath.Dir(missing)); err == nil {
		t.Fatal("the directory was created for an overridden path")
	}
}

func TestDefaultSocketDir(t *testing.T) {
	if hproto.ManagedSocketDir != "" && filepath.Dir(hproto.DefaultSocketPath) != hproto.ManagedSocketDir {
		t.Fatalf("default %s is not in the managed dir %s", hproto.DefaultSocketPath, hproto.ManagedSocketDir)
	}
}
