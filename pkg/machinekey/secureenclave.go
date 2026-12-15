package machinekey

import (
	"errors"
	"fmt"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/go-macos/keychain"
)

// DefaultPath is where the root helper keeps the Secure Enclave key's opaque
// representation. The blob is not a secret, but whoever holds it can ask the
// enclave to sign (the key needs no user presence), and a replaced or deleted
// file is a different machine identity: the directory must be the helper's own
// and not writable by others (checkDir refuses it otherwise).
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
	if errors.Is(err, keychain.ErrUnsupported) || (op == "create" && seRefused(err)) {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil, fmt.Errorf("secure enclave %s: %w", op, err)
}

// seRefused reports whether err is the Security framework refusing to create a
// key, which is how a Mac with no Secure Enclave (Intel without a T2 chip)
// answers, as opposed to a call that did not return in time: a timeout says
// nothing about the hardware and stays an ordinary error. The status code of
// that refusal has not been observed on such a Mac, so any refusal is mapped,
// including one on a Mac that has an enclave: both fail closed (no key is made,
// nothing is stored) and the next start tries again. Only creation is mapped; a
// blob that was stored once proves the enclave existed.
func seRefused(err error) bool {
	var ke *keychain.Error
	return errors.As(err, &ke) && ke.Op != "secureenclave-create-timeout"
}

// Open returns the machine key kept at path (DefaultPath in production),
// creating it in the Secure Enclave on first use. It returns ErrUnavailable on
// a machine without a Secure Enclave, and ErrBlobUnusable, never a new key,
// when the file exists but the Secure Enclave refuses it or does not answer.
func Open(path string) (Key, error) {
	return openBlobStore(path, seBackend{})
}
