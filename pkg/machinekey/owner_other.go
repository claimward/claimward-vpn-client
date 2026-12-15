//go:build !unix

package machinekey

import "os"

// strictModes is false: permission bits and owners are not Unix ones here.
const strictModes = false

// flushDir: a directory cannot be flushed here, and the key store has no
// backend on this platform.
var flushDir = func(*os.File) error { return nil }

// ownedBy: this platform has no Unix owner. The key store has no backend here
// (Open returns ErrUnavailable), so nothing depends on it.
func ownedBy(os.FileInfo, int) bool { return true }
