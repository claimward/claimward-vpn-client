//go:build !unix

package machinekey

import "os"

// strictModes is false: permission bits and owners are not Unix ones here.
const strictModes = false

// ownedBy: this platform has no Unix owner. The key store has no backend here
// (Open returns ErrUnavailable), so nothing depends on it.
func ownedBy(os.FileInfo, int) bool { return true }
