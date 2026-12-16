//go:build !windows && !darwin

package hproto

// DefaultSocketPath is where the privileged helper listens.
const DefaultSocketPath = "/var/run/claimward-helper.sock"

// ManagedSocketDir is empty here: /run (/var/run) is root-owned 0755 on Linux
// and the BSDs, so the socket lives directly in it.
const ManagedSocketDir = ""

// DefaultElevatedSocketPath is empty off Windows: approval is obtained from
// polkit (Linux) or Authorization Services (macOS), not from a second socket.
const DefaultElevatedSocketPath = ""
