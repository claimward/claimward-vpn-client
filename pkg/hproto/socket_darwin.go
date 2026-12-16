//go:build darwin

package hproto

// ManagedSocketDir is the directory the helper creates and checks itself when
// the socket is at its default path.
//
// ⛔ Not /var/run: on a stock Mac /var/run is root:daemon drwxrwxr-x without
// the sticky bit, so the helper's checkDir refuses it, and a member of group
// daemon could rename a directory made inside it and steal the app's bearer
// token. /var/db is root:wheel 0755, so nobody but root can swap a directory
// made inside it, and /var/db/claimward (keys, approvals) is already where this
// helper keeps its state. The directory is separate from that one because the
// app, a member of "admin", must be able to traverse it.
const ManagedSocketDir = "/var/db/claimward-helper"

// DefaultSocketPath is where the privileged helper listens.
const DefaultSocketPath = ManagedSocketDir + "/helper.sock"

// DefaultElevatedSocketPath is empty off Windows: approval is obtained from
// Authorization Services, not from a second socket.
const DefaultElevatedSocketPath = ""
