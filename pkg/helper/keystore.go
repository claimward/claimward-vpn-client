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
	mu       sync.Mutex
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
	if err := k.check(path); err != nil {
		return keyFile{}, wgkey.Pair{}, err
	}
	fh, err := os.Open(path)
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

// resolve is the key held for (server, owner). With none held it adopts
// legacy (a base64 private key the app held before; "" for none) and else makes
// a new one, and keeps it. A key that is held but unreadable is an error, not
// a reason to make another: that would silently change the device's identity.
func (k *keyStore) resolve(server, owner, legacy string) (wgkey.Pair, error) {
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
	if legacy != "" {
		pair, err = wgkey.ParsePrivate(legacy)
		if err == nil && pair.Private == ([32]byte{}) {
			err = errors.New("all-zero key")
		}
		if err != nil {
			return wgkey.Pair{}, fmt.Errorf("private key: %w", err)
		}
	} else if pair, err = k.newPair(); err != nil {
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
	if err := os.MkdirAll(k.dir, 0o700); err != nil {
		return err
	}
	if err := k.check(k.dir); err != nil {
		return err
	}
	b, _ := json.Marshal(f) // plain strings: cannot fail
	tmp := path + ".tmp"
	_ = os.Remove(tmp) // a leftover of a crash
	fh, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = fh.Write(append(b, '\n'))
	if err == nil {
		err = fh.Sync()
	}
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// forget removes the keys held for server: owner's alone, or every owner's
// when owner is "". It says how many it removed.
func (k *keyStore) forget(server, owner string) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ents, err := os.ReadDir(k.dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if len(ents) > maxKeyFiles {
		ents = ents[:maxKeyFiles]
	}
	n := 0
	var errs []error
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".key") {
			continue
		}
		path := filepath.Join(k.dir, e.Name())
		f, _, err := k.readFile(path)
		if err != nil || f.Server != server || (owner != "" && f.Owner != owner) {
			continue // not ours to judge: left as it is
		}
		if err := os.Remove(path); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}
