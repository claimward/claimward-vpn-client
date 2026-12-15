//go:build unix

package machinekey

import (
	"os"
	"syscall"
)

// strictModes: Unix permission bits and owners mean something here.
const strictModes = true

// flushDir is a seam: it makes an open directory's entries durable.
var flushDir = func(d *os.File) error { return d.Sync() }

// ownedBy reports whether fi belongs to uid.
func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}
