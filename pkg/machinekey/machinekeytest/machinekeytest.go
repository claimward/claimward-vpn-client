// Package machinekeytest is a SOFTWARE machine key for tests, in the manner of
// net/http/httptest. A software key is copyable, so it proves nothing about a
// machine: a production build must never import this package, and
// pkg/machinekey's TestNoProductionImportOfMachinekeytest fails if one does.
package machinekeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/machinekey"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
)

// Key is an in-memory P-256 key that declares the class Prot.
type Key struct {
	priv *ecdsa.PrivateKey
	// Prot is what Protection returns. New sets protocol.ProtectionSoftware;
	// a test may change it to exercise a mismatch.
	Prot string
	// SignHook, when set, replaces the signature (to make a faulty backend).
	SignHook func(message []byte) ([]byte, error)
}

var _ machinekey.Key = (*Key)(nil)

// New makes a fresh key. The *testing.T argument is the reminder that this is
// for tests; it is also used to fail on a key-generation error.
func New(t testing.TB) *Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{priv: priv, Prot: protocol.ProtectionSoftware}
}

// Public implements machinekey.Key.
func (k *Key) Public() ([]byte, error) {
	return k.priv.PublicKey.Bytes()
}

// Protection implements machinekey.Key.
func (k *Key) Protection() string { return k.Prot }

// Sign implements machinekey.Key.
func (k *Key) Sign(message []byte) ([]byte, error) {
	if k.SignHook != nil {
		return k.SignHook(message)
	}
	d := sha256.Sum256(message)
	return ecdsa.SignASN1(rand.Reader, k.priv, d[:])
}

// Close implements machinekey.Key.
func (k *Key) Close() error { return nil }
