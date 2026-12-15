// Package machinekey is the machine identity key: one P-256 key per machine,
// created inside the platform's key hardware, never exportable, that signs the
// device proof (pkg/deviceproof) the helper sends on enrollment.
//
// There is no software backend in this release (the design's opt-in software
// key, 3.3, is a later, separate decision). A machine with no key hardware gets
// ErrUnavailable and the helper refuses to enroll on a server that requires
// approval. The only software key is machinekeytest.New, for tests: nothing in
// a production build may import it (TestNoProductionImportOfMachinekeytest).
package machinekey

import (
	"errors"
	"fmt"

	"github.com/claimward/claimward-vpn-client/pkg/deviceproof"
)

// ErrUnavailable is returned when the machine has no key hardware this client
// can use: no Secure Enclave, no TPM, a platform without a backend yet, or (on
// macOS) the Security framework refusing to create a key, which is how a Mac
// without an enclave answers and which this package cannot tell apart from a
// refusal on a Mac that has one. Either way no key is made and the machine is
// not enrolled; a later start tries again.
var ErrUnavailable = errors.New("machinekey: no hardware key store available on this machine")

// Key is a machine key. Its private part never leaves the hardware: there is no
// method that returns it.
type Key interface {
	// Public is the 65-byte uncompressed P-256 point, 0x04 || X || Y.
	Public() ([]byte, error)
	// Protection is protocol.ProtectionSecureEnclave, ProtectionTPM or
	// ProtectionSoftware, the class a proof declares.
	Protection() string
	// Sign returns an ECDSA signature over SHA-256(message), ASN.1 DER.
	Sign(message []byte) ([]byte, error)
	// Close releases the key's handles. The key is not deleted.
	Close() error
}

var _ deviceproof.Signer = Key(nil)

// Info is what the helper's read-only "machine" action reports: everything a
// person needs to ask an administrator to approve this machine, and nothing
// secret.
type Info struct {
	// Point is the public key, 65 bytes.
	Point []byte `json:"point"`
	// Fingerprint is 64 lower-case hex digits; Short is the form to read aloud.
	Fingerprint string `json:"fingerprint"`
	Short       string `json:"short"`
	// Protection is the key's class.
	Protection string `json:"protection"`
}

// Describe reads k's public identity.
func Describe(k Key) (*Info, error) {
	point, err := k.Public()
	if err != nil {
		return nil, fmt.Errorf("machinekey: public key: %w", err)
	}
	hexFP, short, err := deviceproof.Identity(point)
	if err != nil {
		return nil, err
	}
	if !deviceproof.ValidProtection(k.Protection()) {
		return nil, errors.New("machinekey: backend reports an unknown protection class")
	}
	return &Info{Point: point, Fingerprint: hexFP, Short: short, Protection: k.Protection()}, nil
}
