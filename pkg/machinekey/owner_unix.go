//go:build unix

package machinekey

import (
	"os"
	"syscall"
)

// strictModes: Unix permission bits and owners mean something here.
const strictModes = true

// ownedBy reports whether fi belongs to uid.
func ownedBy(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}
