package machinekey

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/go-macos/keychain"
)

// fakeKey stands in for a Secure Enclave key: the "blob" is the key's identity.
type fakeKey struct {
	blob   []byte
	closed int
}

func (k *fakeKey) Blob() []byte                  { return append([]byte(nil), k.blob...) }
func (k *fakeKey) PublicKey() []byte             { return append([]byte{0x04}, bytes.Repeat(k.blob[:1], 64)...) }
func (k *fakeKey) Sign(m []byte) ([]byte, error) { return append([]byte("sig:"), m...), nil }
func (k *fakeKey) Close()                        { k.closed++ }

type fakeBackend struct {
	newCalls, loadCalls int
	newErr, loadErr     error
	next                byte
	onNew               func(*fakeKey)
}

func (b *fakeBackend) Class() string { return protocol.ProtectionSecureEnclave }

func (b *fakeBackend) New() (hwKey, error) {
	b.newCalls++
	if b.newErr != nil {
		return nil, b.newErr
	}
	b.next++
	k := &fakeKey{blob: bytes.Repeat([]byte{b.next}, 200)}
	if b.onNew != nil {
		b.onNew(k)
	}
	return k, nil
}

func (b *fakeBackend) Load(blob []byte) (hwKey, error) {
	b.loadCalls++
	if b.loadErr != nil {
		return nil, b.loadErr
	}
	return &fakeKey{blob: blob}, nil
}

func keyPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "claimward", "machine-key.blob")
}

func TestOpenCreatesThenReloadsTheSameKey(t *testing.T) {
	p := keyPath(t)
	b := &fakeBackend{}
	k1, err := openBlobStore(p, b)
	if err != nil {
		t.Fatal(err)
	}
	if k1.Protection() != protocol.ProtectionSecureEnclave {
		t.Fatalf("protection %q", k1.Protection())
	}
	pub1, _ := k1.Public()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if strictModes && fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %o, want 600", fi.Mode().Perm())
	}
	di, _ := os.Stat(filepath.Dir(p))
	if strictModes && di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o, want 700", di.Mode().Perm())
	}
	if err := k1.Close(); err != nil {
		t.Fatal(err)
	}
	k2, err := openBlobStore(p, b)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _ := k2.Public()
	if !bytes.Equal(pub1, pub2) {
		t.Fatal("a second open returned a different key")
	}
	if b.newCalls != 1 || b.loadCalls != 1 {
		t.Fatalf("new=%d load=%d, want 1 and 1", b.newCalls, b.loadCalls)
	}
	if sig, err := k2.Sign([]byte("m")); err != nil || string(sig) != "sig:m" {
		t.Fatalf("sign: %q %v", sig, err)
	}
	// No temporary file is left behind.
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Fatalf("%d entries in the key directory, want 1", len(ents))
	}
}

func TestOpenNeverReplacesAKeyItCannotLoad(t *testing.T) {
	for name, loadErr := range map[string]error{
		"refused blob": errors.New("invalid representation"),
		"timeout":      errors.New("secureenclave-load-timeout"),
	} {
		t.Run(name, func(t *testing.T) {
			p := keyPath(t)
			b := &fakeBackend{}
			k, err := openBlobStore(p, b)
			if err != nil {
				t.Fatal(err)
			}
			k.Close()
			before, _ := os.ReadFile(p)
			b.loadErr = loadErr
			_, err = openBlobStore(p, b)
			if !errors.Is(err, ErrBlobUnusable) {
				t.Fatalf("err = %v, want ErrBlobUnusable", err)
			}
			if b.newCalls != 1 {
				t.Fatalf("a new key was created after a load failure (%d New calls)", b.newCalls)
			}
			after, _ := os.ReadFile(p)
			if !bytes.Equal(before, after) {
				t.Fatal("the key file changed")
			}
		})
	}
}

func TestOpenUnavailable(t *testing.T) {
	p := keyPath(t)
	b := &fakeBackend{newErr: ErrUnavailable}
	if _, err := openBlobStore(p, b); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("create: %v", err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a key file exists after a failed creation: %v", err)
	}
	// An existing file and a backend that turned unavailable: not a blob verdict.
	b = &fakeBackend{}
	if _, err := openBlobStore(p, b); err != nil {
		t.Fatal(err)
	}
	b.loadErr = ErrUnavailable
	if _, err := openBlobStore(p, b); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrBlobUnusable) {
		t.Fatalf("load: %v", err)
	}
}

func TestOpenRefusesUnsafeFiles(t *testing.T) {
	t.Run("group readable", func(t *testing.T) {
		if !strictModes {
			t.Skip("no Unix modes here")
		}
		p := keyPath(t)
		b := &fakeBackend{}
		k, err := openBlobStore(p, b)
		if err != nil {
			t.Fatal(err)
		}
		k.Close()
		if err := os.Chmod(p, 0o640); err != nil {
			t.Fatal(err)
		}
		if _, err := openBlobStore(p, b); err == nil || b.loadCalls != 0 || b.newCalls != 1 {
			t.Fatalf("err=%v load=%d new=%d", err, b.loadCalls, b.newCalls)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		p := keyPath(t)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(filepath.Dir(p), "elsewhere")
		if err := os.WriteFile(target, bytes.Repeat([]byte{1}, 100), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Skip("no symlinks:", err)
		}
		b := &fakeBackend{}
		if _, err := openBlobStore(p, b); err == nil || b.loadCalls != 0 || b.newCalls != 0 {
			t.Fatalf("err=%v load=%d new=%d", err, b.loadCalls, b.newCalls)
		}
	})
	for name, size := range map[string]int{"empty": 0, "oversize": maxBlobFile + 1} {
		t.Run(name, func(t *testing.T) {
			p := keyPath(t)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
				t.Fatal(err)
			}
			b := &fakeBackend{}
			if _, err := openBlobStore(p, b); !errors.Is(err, ErrBlobUnusable) || b.newCalls != 0 {
				t.Fatalf("err=%v new=%d", err, b.newCalls)
			}
		})
	}
}

func TestWriteBlobDoesNotOverwrite(t *testing.T) {
	p := keyPath(t)
	if err := writeBlob(p, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeBlob(p, []byte("second")); err == nil {
		t.Fatal("a second writeBlob replaced the key file")
	}
	got, _ := os.ReadFile(p)
	if string(got) != "first" {
		t.Fatalf("file holds %q", got)
	}
}

func TestMapSEErrorUnsupportedIsUnavailable(t *testing.T) {
	// The keychain package returns ErrUnsupported off darwin. Open itself is
	// not called: on a Mac it would make a real key.
	k, err := seResult(nil, "create", keychain.ErrUnsupported)
	if !errors.Is(err, ErrUnavailable) || k != nil {
		t.Fatalf("ErrUnsupported became %v, %v", k, err)
	}
	other := errors.New("secureenclave-create-timeout")
	k, err = seResult(nil, "create", other)
	if errors.Is(err, ErrUnavailable) || !errors.Is(err, other) || k != nil {
		t.Fatalf("a timeout became %v, %v", k, err)
	}
	// A Mac with no Secure Enclave answers creation with an *Error status;
	// a timeout is not that, and a load error never is.
	refused := &keychain.Error{Op: "set", Status: -4}
	if _, err = seResult(nil, "create", refused); !errors.Is(err, ErrUnavailable) || !errors.Is(err, refused) {
		t.Fatalf("a refused creation became %v", err)
	}
	timeout := &keychain.Error{Op: "secureenclave-create-timeout"}
	if _, err = seResult(nil, "create", timeout); errors.Is(err, ErrUnavailable) {
		t.Fatalf("a creation timeout became %v", err)
	}
	if _, err = seResult(nil, "load", refused); errors.Is(err, ErrUnavailable) {
		t.Fatalf("a load error became %v", err)
	}
	k, err = seResult(&keychain.SecureEnclaveKey{}, "load", nil)
	if err != nil || k == nil {
		t.Fatalf("success became %v, %v", k, err)
	}
}

func TestOpenFailsWhenTheFileCannotBeWritten(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop this user")
	}
	// The directory cannot be created: its parent is read-only.
	parent := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	var made *fakeKey
	b := &fakeBackend{onNew: func(k *fakeKey) { made = k }}
	_, err := openBlobStore(filepath.Join(parent, "d", "machine-key.blob"), b)
	var pe *fs.PathError
	if !errors.As(err, &pe) || pe.Op != "mkdir" {
		t.Fatalf("err = %v, want the mkdir failure", err)
	}
	if made == nil || made.closed != 1 {
		t.Fatal("the key created for a file that could not be written was not closed")
	}
	if err := writeBlob(filepath.Join(parent, "d", "k"), []byte("x")); err == nil {
		t.Fatal("writeBlob under a regular file succeeded")
	}
}

func TestWriteBlobCannotCreateTheTemporaryFile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a read-only directory does not stop this user")
	}
	dir := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	err := writeBlob(filepath.Join(dir, "k"), []byte("x"))
	var pe *fs.PathError
	if !errors.As(err, &pe) || pe.Op != "open" {
		t.Fatalf("writeBlob into a read-only directory: %v", err)
	}
}

func TestWriteBlobFailedFlushIsNotLinkedIntoPlace(t *testing.T) {
	p := keyPath(t)
	boom := errors.New("disk full")
	old := syncFile
	syncFile = func(*os.File) error { return boom }
	defer func() { syncFile = old }()
	if err := writeBlob(p, []byte("x")); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a key file exists after a failed flush: %v", err)
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 0 {
		t.Fatalf("%d files left in the key directory", len(ents))
	}
}

func TestOpenRefusesADirectoryInPlaceOfTheFile(t *testing.T) {
	p := keyPath(t)
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{}
	_, err := openBlobStore(p, b)
	if err == nil || !strings.Contains(err.Error(), "not a regular file") || b.newCalls+b.loadCalls != 0 {
		t.Fatalf("err=%v new=%d load=%d", err, b.newCalls, b.loadCalls)
	}
}

func TestOpenReportsAnUnreadablePath(t *testing.T) {
	// Lstat fails for a reason other than "does not exist": no key is created.
	parent := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{}
	if _, err := openBlobStore(filepath.Join(parent, "k"), b); err == nil || b.newCalls != 0 {
		t.Fatalf("err=%v new=%d", err, b.newCalls)
	}
}

func TestOpenRefusesAnUnsafeDirectory(t *testing.T) {
	if !strictModes {
		t.Skip("no Unix modes here")
	}
	t.Run("writable by others", func(t *testing.T) {
		p := keyPath(t)
		b := &fakeBackend{}
		k, err := openBlobStore(p, b)
		if err != nil {
			t.Fatal(err)
		}
		k.Close()
		if err := os.Chmod(filepath.Dir(p), 0o777); err != nil {
			t.Fatal(err)
		}
		if _, err := openBlobStore(p, b); err == nil || b.loadCalls != 0 || b.newCalls != 1 {
			t.Fatalf("err=%v load=%d new=%d", err, b.loadCalls, b.newCalls)
		}
	})
	t.Run("an existing loose directory is not adopted", func(t *testing.T) {
		p := keyPath(t)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Dir(p), 0o775); err != nil {
			t.Fatal(err)
		}
		made := &fakeBackend{}
		var key *fakeKey
		made.onNew = func(k *fakeKey) { key = k }
		_, err := openBlobStore(p, made)
		if err == nil {
			t.Fatal("a key was stored in a directory writable by others")
		}
		if _, serr := os.Lstat(p); serr == nil {
			t.Fatal("the key file was written")
		}
		_ = key
	})
	t.Run("a symlink is not a directory", func(t *testing.T) {
		root := t.TempDir()
		real := filepath.Join(root, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(root, "link")
		if err := os.Symlink(real, link); err != nil {
			t.Skip("no symlinks:", err)
		}
		b := &fakeBackend{}
		if _, err := openBlobStore(filepath.Join(link, "k"), b); err == nil || b.newCalls != 0 {
			t.Fatalf("err=%v new=%d", err, b.newCalls)
		}
	})
	t.Run("a file in place of the directory", func(t *testing.T) {
		root := t.TempDir()
		f := filepath.Join(root, "f")
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkDir(f); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestOpenRefusesFilesOfAnotherUser(t *testing.T) {
	if !strictModes {
		t.Skip("no Unix owners here")
	}
	p := keyPath(t)
	b := &fakeBackend{}
	k, err := openBlobStore(p, b)
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	old := callerUID
	callerUID = func() int { return old() + 1 }
	defer func() { callerUID = old }()
	if _, err := openBlobStore(p, b); err == nil || !strings.Contains(err.Error(), "another user") || b.loadCalls != 0 {
		t.Fatalf("err=%v load=%d", err, b.loadCalls)
	}
	// The file alone: the directory check passes when the directory is ours.
	callerUID = old
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	callerUID = func() int {
		calls++
		if calls == 1 { // checkDir
			return old()
		}
		return old() + 1
	}
	if _, err := readBlob(p); err == nil || !strings.Contains(err.Error(), p+" belongs to another user") {
		t.Fatalf("file owner: %v", err)
	}
}

func TestReadBlobRefusesAFileSwappedAfterTheCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		// os.Lstat on Windows reads the file identity lazily, by path, at the
		// time SameFile asks: it sees the swapped file and cannot tell. The
		// key file lives in a directory only its owner can write there.
		t.Skip("Windows resolves an Lstat identity lazily")
	}
	p := keyPath(t)
	b := &fakeBackend{}
	k, err := openBlobStore(p, b)
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	other := filepath.Join(filepath.Dir(p), "other")
	if err := os.WriteFile(other, bytes.Repeat([]byte{9}, 50), 0o600); err != nil {
		t.Fatal(err)
	}
	afterLstat = func() {
		os.Remove(p)
		os.Rename(other, p)
	}
	defer func() { afterLstat = func() {} }()
	if _, err := readBlob(p); err == nil || !strings.Contains(err.Error(), "changed while") {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteBlobReportsAFailedDirectoryFlush(t *testing.T) {
	p := keyPath(t)
	boom := errors.New("dir flush")
	old := syncDir
	var got string
	syncDir = func(d string) error { got = d; return boom }
	defer func() { syncDir = old }()
	if err := writeBlob(p, []byte("x")); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if got != filepath.Dir(p) {
		t.Fatalf("flushed %q, want the key directory", got)
	}
}

func TestSyncDirFlushesAnExistingDirectoryOnly(t *testing.T) {
	calls := 0
	old := flushDir
	flushDir = func(*os.File) error { calls++; return nil }
	defer func() { flushDir = old }()
	if err := syncDir(filepath.Join(t.TempDir(), "absent")); err == nil || calls != 0 {
		t.Fatalf("missing directory: err = %v, flushes = %d", err, calls)
	}
	if err := syncDir(t.TempDir()); err != nil || calls != 1 {
		t.Fatalf("directory: err = %v, flushes = %d", err, calls)
	}
	boom := errors.New("flush")
	flushDir = func(*os.File) error { return boom }
	if err := syncDir(t.TempDir()); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func TestSyncDirReallyFlushes(t *testing.T) {
	if err := syncDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestOpenReportsAWinnersFileThatCannotBeRead(t *testing.T) {
	p := keyPath(t)
	b := &fakeBackend{}
	b.onNew = func(*fakeKey) {
		if err := writeBlob(p, bytes.Repeat([]byte{7}, 200)); err != nil {
			t.Fatal(err)
		}
		afterLstat = func() { os.Remove(p) }
	}
	defer func() { afterLstat = func() {} }()
	if _, err := openBlobStore(p, b); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	if b.loadCalls != 0 {
		t.Fatal("a blob that could not be read was loaded")
	}
}

func TestOpenUsesTheKeyOfAHelperThatWonTheRace(t *testing.T) {
	p := keyPath(t)
	winner := bytes.Repeat([]byte{7}, 200)
	b := &fakeBackend{}
	var ours *fakeKey
	b.onNew = func(k *fakeKey) {
		ours = k
		// The other helper links its key while ours is being made.
		if err := writeBlob(p, winner); err != nil {
			t.Fatal(err)
		}
	}
	k, err := openBlobStore(p, b)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	pub, _ := k.Public()
	want := (&fakeKey{blob: winner}).PublicKey()
	if !bytes.Equal(pub, want) {
		t.Fatal("the loser kept its own key instead of the winner's")
	}
	if ours.closed != 1 || b.loadCalls != 1 {
		t.Fatalf("own key closed %d times, loads %d", ours.closed, b.loadCalls)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got, winner) {
		t.Fatal("the winner's file was replaced")
	}
}

func TestReadBlobModeAndSizeBoundaries(t *testing.T) {
	if !strictModes {
		t.Skip("no Unix modes here")
	}
	mk := func(dirMode, fileMode os.FileMode, size int) string {
		dir := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "k")
		if err := os.WriteFile(p, bytes.Repeat([]byte{1}, size), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, fileMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, dirMode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, m := range []os.FileMode{0o702, 0o720, 0o770, 0o707} {
		if _, err := readBlob(mk(m, 0o600, 10)); err == nil {
			t.Errorf("directory mode %o accepted", m)
		}
	}
	for _, m := range []os.FileMode{0o750, 0o705} {
		if _, err := readBlob(mk(m, 0o600, 10)); err != nil {
			t.Errorf("directory mode %o refused: %v", m, err)
		}
	}
	for _, m := range []os.FileMode{0o604, 0o640, 0o602, 0o660, 0o606, 0o620, 0o610, 0o601, 0o677, 0o607, 0o670} {
		if _, err := readBlob(mk(0o700, m, 10)); err == nil {
			t.Errorf("file mode %o accepted", m)
		}
	}
	if b, err := readBlob(mk(0o700, 0o600, maxBlobFile)); err != nil || len(b) != maxBlobFile {
		t.Errorf("a %d-byte blob: %d bytes, err = %v", maxBlobFile, len(b), err)
	}
	if _, err := readBlob(mk(0o700, 0o600, maxBlobFile+1)); !errors.Is(err, ErrBlobUnusable) {
		t.Errorf("an oversized blob: err = %v", err)
	}
}

func TestReadBlobAcceptsOwnerOnlyModes(t *testing.T) {
	if !strictModes {
		t.Skip("no Unix modes here")
	}
	for _, m := range []os.FileMode{0o400, 0o500, 0o600, 0o700} {
		dir := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "k")
		if err := os.WriteFile(p, []byte{1, 2, 3}, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
		if _, err := readBlob(p); err != nil {
			t.Errorf("owner-only file mode %o refused: %v", m, err)
		}
	}
}

func TestReadBlobNeverReturnsMoreThanTheBound(t *testing.T) {
	p := keyPath(t)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Repeat([]byte{1}, 10), 0o600); err != nil {
		t.Fatal(err)
	}
	old := afterLstat
	t.Cleanup(func() { afterLstat = old })
	afterLstat = func() {
		// The same file grows between the check and the read.
		if err := os.WriteFile(p, bytes.Repeat([]byte{2}, maxBlobFile+100), 0o600); err != nil {
			t.Error(err)
		}
	}
	b, err := readBlob(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != maxBlobFile {
		t.Fatalf("read %d bytes, want exactly %d", len(b), maxBlobFile)
	}
}

func TestMaxBlobFileIsPinned(t *testing.T) {
	if maxBlobFile != 4096 {
		t.Fatalf("maxBlobFile = %d: a real blob is a few hundred bytes, the bound must stay small", maxBlobFile)
	}
}

func TestReadBlobMissingFileIsNotExist(t *testing.T) {
	p := keyPath(t)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readBlob(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want not-exist", err)
	}
}

func TestReadBlobFileRemovedAfterTheCheck(t *testing.T) {
	p := keyPath(t)
	k, err := openBlobStore(p, &fakeBackend{})
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	afterLstat = func() { os.Remove(p) }
	defer func() { afterLstat = func() {} }()
	if _, err := readBlob(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want not-exist", err)
	}
}

func TestWriteBlobChecksTheDirectoryItWrites(t *testing.T) {
	if !strictModes {
		t.Skip("no Unix modes here")
	}
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "machine.key")
	if err := writeBlob(p, []byte("x")); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Lstat(p); err == nil {
		t.Fatal("a blob was written into an unsafe directory")
	}
}

func TestOpenKeepsTheLoadFailureCause(t *testing.T) {
	p := keyPath(t)
	b := &fakeBackend{}
	k, _ := openBlobStore(p, b)
	k.Close()
	cause := errors.New("secureenclave-load-timeout")
	b.loadErr = cause
	if _, err := openBlobStore(p, b); !errors.Is(err, ErrBlobUnusable) || !errors.Is(err, cause) {
		t.Fatalf("err = %v", err)
	}
}
