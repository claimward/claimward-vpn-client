package machinekey

import (
	"errors"
	"fmt"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/go-macos/keychain"
)

// DefaultPath is where the root helper keeps the Secure Enclave key's opaque
// representation. The blob is not a secret (it only works on this machine's
// Secure Enclave), but a replaced file would be a different machine identity,
// so the directory is root-only.
const DefaultPath = "/var/db/claimward/machine-key.blob"

// seBackend is the real Secure Enclave, through github.com/go-macos/keychain.
// On a platform without one the package returns keychain.ErrUnsupported, which
// becomes ErrUnavailable.
type seBackend struct{}

func (seBackend) Class() string { return protocol.ProtectionSecureEnclave }

func (seBackend) New() (hwKey, error) {
	k, err := keychain.NewSecureEnclaveKey()
	return seResult(k, "create", err)
}

func (seBackend) Load(blob []byte) (hwKey, error) {
	k, err := keychain.LoadSecureEnclaveKey(blob)
	return seResult(k, "load", err)
}

// seResult turns the keychain package's answer into a hwKey, with no typed nil
// inside the interface when it failed.
func seResult(k *keychain.SecureEnclaveKey, op string, err error) (hwKey, error) {
	if err == nil {
		return k, nil
	}
	if errors.Is(err, keychain.ErrUnsupported) {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil, fmt.Errorf("secure enclave %s: %w", op, err)
}

// Open returns the machine key kept at path (DefaultPath in production),
// creating it in the Secure Enclave on first use. It returns ErrUnavailable on
// a machine without a Secure Enclave, and ErrBlobUnusable, never a new key,
// when the file exists but the Secure Enclave refuses it or does not answer.
func Open(path string) (Key, error) {
	return openBlobStore(path, seBackend{})
}
