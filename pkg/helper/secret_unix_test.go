//go:build unix

package helper

import (
	"os"
	"path/filepath"
	"testing"
)

// ⛔ checkSecret accepts only what root owns and nobody else can touch.
func TestCheckSecretWantsRootAndNobodyElse(t *testing.T) {
	old := rootUID
	t.Cleanup(func() { rootUID = old })
	rootUID = uint32(os.Getuid()) // this person stands in for root

	dir := t.TempDir()
	file := filepath.Join(dir, "k")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[os.FileMode]bool{
		0o600: true, 0o400: true, 0o700: true,
		0o640: false, 0o604: false, 0o660: false, 0o606: false, 0o610: false, 0o601: false, 0o644: false,
	} {
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		if err := checkSecret(file); (err == nil) != want {
			t.Errorf("mode %v: %v, want accepted=%v", mode, err, want)
		}
	}
	rootUID = uint32(os.Getuid()) + 1 // somebody else owns it
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkSecret(file); err == nil {
		t.Error("a file of another owner accepted")
	}
	if err := checkSecret(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file accepted")
	}
}
