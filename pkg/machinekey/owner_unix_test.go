//go:build unix

package machinekey

import "testing"

// Every mode and owner test skips when strictModes is false, so flipping the
// constant would silence them all. On Unix it must stay true.
func TestStrictModesIsOnOnUnix(t *testing.T) {
	if !strictModes {
		t.Fatal("strictModes is false on a Unix build: the directory and file mode checks are off")
	}
}
