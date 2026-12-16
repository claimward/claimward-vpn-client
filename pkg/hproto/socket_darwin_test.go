//go:build darwin

package hproto

import "testing"

// /var/run is root:daemon drwxrwxr-x on a stock Mac; the helper refuses to
// listen there, so the default must never be directly in it.
func TestDarwinDefaultIsNotInVarRun(t *testing.T) {
	if DefaultSocketPath != "/var/db/claimward-helper/helper.sock" {
		t.Fatalf("default socket %s", DefaultSocketPath)
	}
}
