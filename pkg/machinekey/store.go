package machinekey

import (
	"errors"
	"fmt"
	"io"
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
		return loadBlob(blob, b)
	case errors.Is(err, fs.ErrNotExist):
		k, err := b.New()
		if err != nil {
			return nil, err
		}
		if err := writeBlob(path, k.Blob()); err != nil {
			k.Close()
			if errors.Is(err, fs.ErrExist) {
				// Another helper started at the same moment and linked its key
				// first: one machine, one key, so use theirs.
				blob, err := readBlob(path)
				if err != nil {
					return nil, err
				}
				return loadBlob(blob, b)
			}
			return nil, err
		}
		return &blobStore{k: k, class: b.Class()}, nil
	default:
		return nil, err
	}
}

func loadBlob(blob []byte, b hwBackend) (Key, error) {
	k, err := b.Load(blob)
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", ErrBlobUnusable, err)
	}
	return &blobStore{k: k, class: b.Class()}, nil
}

// callerUID is a seam: the user the key files must belong to.
var callerUID = os.Geteuid

// afterLstat is a seam: a test swaps the file between the check and the read.
var afterLstat = func() {}

// checkDir refuses a key directory that is not the caller's own, real
// directory not writable by group or others: whoever can write it can plant a key
// blob (a signing capability on this machine) or delete the real one, which
// silently becomes a new identity. A missing directory returns its fs error.
func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("machinekey: %s is not a directory", dir)
	}
	if strictModes && fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("machinekey: %s is writable by others (mode %o), refusing it", dir, fi.Mode().Perm())
	}
	if !ownedBy(fi, callerUID()) {
		return fmt.Errorf("machinekey: %s belongs to another user, refusing it", dir)
	}
	return nil
}

// readBlob reads the key file, refusing anything but a regular file, owned by
// the caller, that only its owner can touch, in a directory checkDir accepts.
// The file is opened once and the open file is compared with what was checked,
// so a swap in between is refused.
func readBlob(path string) ([]byte, error) {
	if err := checkDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("machinekey: %s is not a regular file", path)
	}
	if strictModes && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("machinekey: %s is accessible by others (mode %o), refusing it", path, fi.Mode().Perm())
	}
	if !ownedBy(fi, callerUID()) {
		return nil, fmt.Errorf("machinekey: %s belongs to another user, refusing it", path)
	}
	if fi.Size() == 0 || fi.Size() > maxBlobFile {
		return nil, fmt.Errorf("%w: %s has %d bytes", ErrBlobUnusable, path, fi.Size())
	}
	afterLstat()
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Unix: the file we opened is the file we checked. (On Windows os.Lstat
	// resolves the identity lazily by path, so this cannot see a swap there.)
	fi2, err := f.Stat()
	if err != nil || !os.SameFile(fi, fi2) {
		return nil, fmt.Errorf("machinekey: %s changed while it was being read, refusing it", path)
	}
	return io.ReadAll(io.LimitReader(f, maxBlobFile))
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
	if err := checkDir(dir); err != nil {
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
	if err := os.Link(name, path); err != nil {
		return err
	}
	// Flush the directory entry too: after a crash a missing entry would make
	// the next start create a second key, which an administrator must approve
	// again.
	return syncDir(dir)
}

// syncDir is a seam: a test makes the directory flush fail.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err == nil {
		err = errors.Join(flushDir(d), d.Close())
	}
	return err
}
