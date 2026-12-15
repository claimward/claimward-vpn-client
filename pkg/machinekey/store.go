package machinekey

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrBlobUnusable is returned when the stored key file exists but the hardware
// refuses it or does not answer. The helper never replaces the key then: a new
// key is a new machine identity, and a refusal or a timeout is not proof that
// the old key is gone (see the keychain package's LoadSecureEnclaveKey). An
// operator decides, by removing the file on purpose.
var ErrBlobUnusable = errors.New("machinekey: the stored machine key cannot be loaded")

// maxBlobFile bounds what is read from the key file. A Secure Enclave blob is a
// few hundred bytes.
const maxBlobFile = 4096

// hwKey is a hardware key the store can persist: the Secure Enclave key of
// github.com/go-macos/keychain satisfies it.
type hwKey interface {
	Blob() []byte
	PublicKey() []byte
	Sign(message []byte) ([]byte, error)
	Close()
}

// hwBackend creates and reloads hardware keys. Both methods return
// ErrUnavailable (wrapped) when this machine has no key hardware.
type hwBackend interface {
	New() (hwKey, error)
	Load(blob []byte) (hwKey, error)
	// Class is the protection class of the keys: protocol.ProtectionSecureEnclave.
	Class() string
}

// blobStore is a Key backed by a hardware key whose opaque representation is
// kept in a root-only file.
type blobStore struct {
	k     hwKey
	class string
}

func (s *blobStore) Public() ([]byte, error) {
	return append([]byte(nil), s.k.PublicKey()...), nil
}

func (s *blobStore) Protection() string { return s.class }

func (s *blobStore) Sign(m []byte) ([]byte, error) { return s.k.Sign(m) }

func (s *blobStore) Close() error { s.k.Close(); return nil }

// openBlobStore loads the key kept at path, or creates one when there is no
// file. It never creates a key to replace one it failed to load.
func openBlobStore(path string, b hwBackend) (Key, error) {
	blob, err := readBlob(path)
	switch {
	case err == nil:
		k, err := b.Load(blob)
		if err != nil {
			if errors.Is(err, ErrUnavailable) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", ErrBlobUnusable, err)
		}
		return &blobStore{k: k, class: b.Class()}, nil
	case errors.Is(err, fs.ErrNotExist):
		k, err := b.New()
		if err != nil {
			return nil, err
		}
		if err := writeBlob(path, k.Blob()); err != nil {
			k.Close()
			return nil, err
		}
		return &blobStore{k: k, class: b.Class()}, nil
	default:
		return nil, err
	}
}

// readBlob reads the key file, refusing anything but a regular file that only
// its owner can touch (a key file readable by others means the directory or the
// file was tampered with, and the blob names a key the caller could use).
func readBlob(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("machinekey: %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("machinekey: %s is accessible by others (mode %o), refusing it", path, fi.Mode().Perm())
	}
	if fi.Size() == 0 || fi.Size() > maxBlobFile {
		return nil, fmt.Errorf("%w: %s has %d bytes", ErrBlobUnusable, path, fi.Size())
	}
	return os.ReadFile(path)
}

// syncFile is a seam: a test makes the flush fail.
var syncFile = (*os.File).Sync

// writeBlob stores blob at path atomically (a rename), 0600, in a directory
// created 0700. It refuses to replace a file that exists.
func writeBlob(path string, blob []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".machine-key-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	// CreateTemp makes the file 0600. Every step's error is joined, none is
	// dropped, and a failed write is never linked into place.
	_, werr := tmp.Write(blob)
	serr := syncFile(tmp)
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return err
	}
	// Link, not rename: it fails if path exists, so two helpers that start at
	// once cannot overwrite each other's key (one machine, one key). The
	// deferred cleanup removes the temporary name; the link keeps the data.
	return os.Link(name, path)
}
