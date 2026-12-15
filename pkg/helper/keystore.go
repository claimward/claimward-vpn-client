package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

// DefaultKeysDir is where the WireGuard keys the helper holds are kept: a
// directory beside the approved-servers file, readable by root alone.
var DefaultKeysDir = filepath.Join(filepath.Dir(DefaultApprovalsPath), "keys")

// keyFile is one held key. It names the server and the owner it belongs to,
// and the helper checks both against the request, so that a file copied or
// renamed over another one's name is refused rather than used.
type keyFile struct {
	Version    int    `json:"version"`
	Server     string `json:"server"`
	Owner      string `json:"owner"`
	PrivateKey string `json:"private_key"`
}

const (
	keyFileVersion  = 1
	maxKeyFileBytes = 4096
	// maxKeyFiles bounds how many entries forget reads in the key directory.
	maxKeyFiles = 4096
)

// parseKeyFile decodes and validates the content of a key file. It reads
// bytes a person with the file could have written, so it is strict and
// bounded, and fuzzed.
func parseKeyFile(b []byte) (keyFile, wgkey.Pair, error) {
	var f keyFile
	if len(b) > maxKeyFileBytes {
		return f, wgkey.Pair{}, errors.New("key file too large")
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return keyFile{}, wgkey.Pair{}, fmt.Errorf("key file: %w", err)
	}
	if f.Version != keyFileVersion {
		return keyFile{}, wgkey.Pair{}, fmt.Errorf("key file: unknown version %d", f.Version)
	}
	if f.Server == "" || f.Owner == "" {
		return keyFile{}, wgkey.Pair{}, errors.New("key file: no server or owner")
	}
	pair, err := wgkey.ParsePrivate(f.PrivateKey)
	if err != nil {
		return keyFile{}, wgkey.Pair{}, errors.New("key file: bad private key")
	}
	// Base64 decoding is lenient about the unused low bits of the last
	// character, so several texts name one key. Only the canonical text is a
	// key file: one key, one encoding.
	if f.PrivateKey != pair.Private.String() {
		return keyFile{}, wgkey.Pair{}, errors.New("key file: private key is not canonical base64")
	}
	if pair.Private == ([32]byte{}) {
		return keyFile{}, wgkey.Pair{}, errors.New("key file: all-zero private key")
	}
	return f, pair, nil
}

// keyStore holds, for each (server, owner), the WireGuard private key the
// helper made for a server that asks for a device proof (design 7.6). The key
// is in this process's memory and in a file root alone can read; it is never
// part of any response.
type keyStore struct {
	dir string
	// verify refuses a file or directory somebody other than root could have
	// read or written; nil in tests that stand in for root.
	verify func(path string) error
	// generate makes a key pair; nil is wgkey.Generate. A field so that a
	// failing random source can be tested.
	generate func() (wgkey.Pair, error)
	// open opens a key file for reading; nil is openKey. A field so that a
	// read that fails midway can be tested.
	open func(path string) (io.ReadCloser, error)
	// trusted says whether the helper still deals with server; nil means yes. It
	// is asked under mu, just before a key is made, so that a key is not made
	// for a server whose approval a revoke has just removed: the revoke removes
	// the approval first and then waits for mu in forget, so either the key is
	// made before forget (and forgotten) or trusted refuses it.
	trusted func(server string) bool
	mu      sync.Mutex
}

// path is the file of (server, owner): a hash, so the name carries neither
// separators nor anything a caller chose.
func (k *keyStore) path(server, owner string) string {
	h := sha256.Sum256([]byte(server + "\x00" + owner))
	return filepath.Join(k.dir, hex.EncodeToString(h[:])+".key")
}

func (k *keyStore) newPair() (wgkey.Pair, error) {
	if k.generate != nil {
		return k.generate()
	}
	return wgkey.Generate()
}

func (k *keyStore) check(path string) error {
	if k.verify == nil {
		return nil
	}
	return k.verify(path)
}

// readFile reads and checks one key file.
func (k *keyStore) readFile(path string) (keyFile, wgkey.Pair, error) {
	if err := k.check(k.dir); err != nil { // a missing directory is ErrNotExist: nothing held
		return keyFile{}, wgkey.Pair{}, err
	}
	if err := k.check(path); err != nil {
		return keyFile{}, wgkey.Pair{}, err
	}
	open := k.open
	if open == nil {
		open = func(p string) (io.ReadCloser, error) { return openKey(p) }
	}
	fh, err := open(path)
	if err != nil {
		return keyFile{}, wgkey.Pair{}, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxKeyFileBytes+1))
	if err != nil {
		return keyFile{}, wgkey.Pair{}, err
	}
	return parseKeyFile(b)
}

// resolve is the key held for (server, owner); with none held it makes a new
// one and keeps it. ⛔ It never takes a key from a request (design 7.6): a key
// a caller could name would be a key malware could plant. A key that is held
// but unreadable is an error, not a reason to make another: that would
// silently change the device's identity.
func (k *keyStore) resolve(server, owner string) (wgkey.Pair, error) {
	if server == "" || owner == "" {
		return wgkey.Pair{}, errors.New("no server or owner to hold a key for")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	path := k.path(server, owner)
	f, pair, err := k.readFile(path)
	switch {
	case err == nil:
		if f.Server != server || f.Owner != owner {
			return wgkey.Pair{}, fmt.Errorf("%s holds the key of another server or user; remove it", path)
		}
		return pair, nil
	case !errors.Is(err, os.ErrNotExist):
		return wgkey.Pair{}, fmt.Errorf("held key %s: %w (remove it to make a new one)", path, err)
	}
	if k.trusted != nil && !k.trusted(server) {
		return wgkey.Pair{}, errors.New("the server is no longer approved: no key made")
	}
	if ents, derr := os.ReadDir(k.dir); derr == nil && len(ents) >= maxKeyFiles {
		return wgkey.Pair{}, fmt.Errorf("%s holds %d entries, the most it keeps: no key made; remove the strays", k.dir, len(ents))
	}
	if pair, err = k.newPair(); err != nil {
		return wgkey.Pair{}, fmt.Errorf("make a key: %w", err)
	}
	if err := k.write(path, keyFile{Version: keyFileVersion, Server: server, Owner: owner, PrivateKey: pair.Private.String()}); err != nil {
		return wgkey.Pair{}, fmt.Errorf("keep the key: %w", err)
	}
	return pair, nil
}

// write puts the file down whole beside itself and renames it over: a crash
// leaves no file or the whole one. It is created 0600, in a directory 0700.
func (k *keyStore) write(path string, f keyFile) error {
	b, _ := json.Marshal(f) // plain strings: cannot fail
	b = append(b, '\n')
	// A file parseKeyFile would refuse must never be stored: it could then
	// be neither read nor forgotten.
	if len(b) > maxKeyFileBytes {
		return fmt.Errorf("the key file would be %d bytes, the most it reads is %d: no key made", len(b), maxKeyFileBytes)
	}
	if err := os.MkdirAll(k.dir, 0o700); err != nil {
		return err
	}
	if err := k.check(k.dir); err != nil {
		return err
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp) // a leftover of a crash
	fh, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = fh.Write(b)
	if err == nil {
		err = fh.Sync()
	}
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err == nil {
		err = syncDir(k.dir)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// forget removes the keys held for server: owner's alone, or every owner's
// when owner is "". It says how many it removed. A directory with more than
// maxKeyFiles entries is an error, never a silent truncation that would leave
// keys of a revoked server behind (resolve stops making keys at that size, so
// forget can always read the directory). An unreadable key file is an error
// too, whatever server it was for. (A caller that is not an administrator
// revokes its own key alone: the other users' keys stay; see the README.)
func (k *keyStore) forget(server, owner string) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	// A plain file standing as the directory is an error, not "nothing held":
	// Windows lists it as "not found", which the check below would read as
	// an absent directory.
	if fi, serr := os.Stat(k.dir); serr == nil && !fi.IsDir() {
		return 0, fmt.Errorf("%s is not a directory: the keys it should hold were not judged", k.dir)
	}
	ents, err := os.ReadDir(k.dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if len(ents) > maxKeyFiles {
		return 0, fmt.Errorf("%s holds more than %d entries: refusing to judge them; remove the strays", k.dir, maxKeyFiles)
	}
	n := 0
	var errs []error
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".key") {
			continue
		}
		path := filepath.Join(k.dir, e.Name())
		f, _, err := k.readFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue // gone since the listing
		}
		if err != nil {
			// Whose it is cannot be told: it may be a revoked server's key, so
			// it is reported, never silently left.
			errs = append(errs, fmt.Errorf("key file %s is unreadable, so it was left: %w", e.Name(), err))
			continue
		}
		if f.Server != server || (owner != "" && f.Owner != owner) {
			continue // another server's or user's: not ours to remove
		}
		if err := os.Remove(path); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}
