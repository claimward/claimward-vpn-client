package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

func keyJSON(t *testing.T, f keyFile) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseKeyFile(t *testing.T) {
	pair, _ := wgkey.Generate()
	good := keyFile{Version: 1, Server: "https://vpn.example", Owner: "uid:7", PrivateKey: pair.Private.String()}
	f, got, err := parseKeyFile(keyJSON(t, good))
	if err != nil || f != good || got.Public != pair.Public {
		t.Fatalf("a good file: %+v %v", f, err)
	}
	bad := map[string]keyFile{
		"version 0":  {Server: good.Server, Owner: good.Owner, PrivateKey: good.PrivateKey},
		"version 2":  {Version: 2, Server: good.Server, Owner: good.Owner, PrivateKey: good.PrivateKey},
		"no server":  {Version: 1, Owner: good.Owner, PrivateKey: good.PrivateKey},
		"no owner":   {Version: 1, Server: good.Server, PrivateKey: good.PrivateKey},
		"no key":     {Version: 1, Server: good.Server, Owner: good.Owner},
		"bad key":    {Version: 1, Server: good.Server, Owner: good.Owner, PrivateKey: "AAAA"},
		"zero key":   {Version: 1, Server: good.Server, Owner: good.Owner, PrivateKey: wgkey.Pair{}.Private.String()},
		"not base64": {Version: 1, Server: good.Server, Owner: good.Owner, PrivateKey: "!!!"},
	}
	for name, k := range bad {
		if _, _, err := parseKeyFile(keyJSON(t, k)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// An unparsable key is named as such, not as a zero one.
	for _, key := range []string{"AAAA", "!!!"} {
		_, _, err := parseKeyFile(keyJSON(t, keyFile{Version: 1, Server: good.Server, Owner: good.Owner, PrivateKey: key}))
		if err == nil || !strings.Contains(err.Error(), "bad private key") {
			t.Errorf("key %q: %v", key, err)
		}
	}
	// A wrongly typed member is an error even though the rest decodes to a
	// complete, valid file: encoding/json keeps decoding after a type error.
	full := keyJSON(t, good)
	mistyped := append(append([]byte(nil), full[:len(full)-1]...), []byte(`,"version":"x"}`)...)
	if _, _, err := parseKeyFile(mistyped); err == nil {
		t.Error("a file with a mistyped member accepted")
	}
	for name, b := range map[string][]byte{
		"empty":    nil,
		"not json": []byte("x"),
		"array":    []byte("[]"),
		"too big":  append(keyJSON(t, good), []byte(strings.Repeat(" ", maxKeyFileBytes))...),
	} {
		if _, _, err := parseKeyFile(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Exactly the limit is still read.
	pad := keyJSON(t, good)
	pad = append(pad, []byte(strings.Repeat(" ", maxKeyFileBytes-len(pad)))...)
	if len(pad) != maxKeyFileBytes {
		t.Fatal("test arithmetic")
	}
	if _, _, err := parseKeyFile(pad); err != nil {
		t.Errorf("a file of exactly the limit: %v", err)
	}
}

// The fuzzer (CI run 49602597918) found a key whose last base64 character has
// non-zero unused bits: the decoder accepts it and names the same key as the
// canonical text. A key file holds the canonical text only.
func TestParseKeyFileRefusesNonCanonicalBase64(t *testing.T) {
	good := keyFile{Version: 1, Server: "https://vpn.example", Owner: "uid:7", PrivateKey: "GEvGFA+vS/NYHD79vHPpNYLCVcLMIDHGexmBJcBjuk0="}
	if _, _, err := parseKeyFile(keyJSON(t, good)); err != nil {
		t.Fatalf("canonical key refused: %v", err)
	}
	for name, key := range map[string]string{
		"trailing bits": "GEvGFA+vS/NYHD79vHPpNYLCVcLMIDHGexmBJcBjuk1=",
		"newline":       "GEvGFA+vS/NYHD79vHPpNYLCV\ncLMIDHGexmBJcBjuk0=",
	} {
		bad := good
		bad.PrivateKey = key
		if _, _, err := parseKeyFile(keyJSON(t, bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func FuzzParseKeyFile(f *testing.F) {
	pair, _ := wgkey.Generate()
	good, _ := json.Marshal(keyFile{Version: 1, Server: "https://vpn.example", Owner: "uid:7", PrivateKey: pair.Private.String()})
	f.Add(good)
	f.Add([]byte(`{"version":1,"server":"s","owner":"o","private_key":""}`))
	f.Add([]byte(`{"version":2}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, b []byte) {
		kf, p, err := parseKeyFile(b)
		if err != nil {
			return
		}
		if kf.Version != keyFileVersion || kf.Server == "" || kf.Owner == "" || p.Private == ([32]byte{}) || len(b) > maxKeyFileBytes {
			t.Fatalf("accepted %q as %+v", b, kf)
		}
		if kf.PrivateKey != p.Private.String() {
			t.Fatalf("the parsed key is not the file's")
		}
	})
}

// The file name is a hash of server and owner: neither can reach outside the
// directory, and ("a","bc") is not ("ab","c").
func TestKeyFileNamesAreHashes(t *testing.T) {
	dir := filepath.FromSlash("/keys")
	k := &keyStore{dir: dir}
	p := k.path("../../etc/passwd", "../x")
	if filepath.Dir(p) != dir || !strings.HasSuffix(p, ".key") || strings.Contains(filepath.Base(p), "..") {
		t.Errorf("path %q", p)
	}
	if k.path("a", "bc") == k.path("ab", "c") || k.path("a", "b") == k.path("a", "c") || k.path("a", "b") != k.path("a", "b") {
		t.Error("names collide or are unstable")
	}
}

// A second store over the same directory, as after a restart, reads what the
// first kept.
func TestAHeldKeySurvivesARestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	a := &keyStore{dir: dir}
	first, err := a.resolve("https://s", "u")
	if err != nil {
		t.Fatal(err)
	}
	again, err := (&keyStore{dir: dir}).resolve("https://s", "u")
	if err != nil || again.Private != first.Private {
		t.Fatalf("after a restart: %v", err)
	}
	if other, _ := a.resolve("https://s", "v"); other.Private == first.Private {
		t.Error("two owners share a key")
	}
	if other, _ := a.resolve("https://t", "u"); other.Private == first.Private {
		t.Error("two servers share a key")
	}
}

// forget removes exactly the keys it names, and leaves what it cannot read.
func TestForgetNamesWhatItRemoves(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	if n, err := k.forget("https://s", ""); n != 0 || err != nil {
		t.Fatalf("no directory: %d %v", n, err)
	}
	for _, c := range [][2]string{{"https://s", "u"}, {"https://s", "v"}, {"https://t", "u"}} {
		if _, err := k.resolve(c[0], c[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(k.dir, "stray.key"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(k.dir, "dir.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The stray file cannot be judged, so it is left AND reported.
	if n, err := k.forget("https://s", "u"); n != 1 || err == nil || !strings.Contains(err.Error(), "stray.key") {
		t.Errorf("one owner: %d %v (the unreadable file must be reported)", n, err)
	}
	if n, _ := k.forget("https://s", "u"); n != 0 {
		t.Errorf("twice: %d", n)
	}
	if n, err := k.forget("https://s", ""); n != 1 || err == nil {
		t.Errorf("every owner: %d %v", n, err)
	}
	ents, _ := os.ReadDir(k.dir)
	if len(ents) != 3 { // the other server's key, the stray file, the directory
		t.Errorf("left: %v", ents)
	}
}

func TestForgetRefusesAnOverfullDirectory(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := k.resolve("https://s", "u"); err != nil {
		t.Fatal(err)
	}
	// the key plus maxKeyFiles other entries exceed the bound.
	for i := 0; i < maxKeyFiles; i++ {
		if err := os.WriteFile(filepath.Join(k.dir, fmt.Sprintf("!%05d.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := k.forget("https://s", "u"); err == nil || n != 0 {
		t.Errorf("beyond the bound: %d %v (must be an error, not a silent truncation)", n, err)
	}
	if _, _, err := k.readFile(k.path("https://s", "u")); err != nil {
		t.Errorf("the key was touched: %v", err)
	}
}

// resolve stops making keys at the size forget can still read, so a revoke can
// always judge every file; a key already held is still given.
func TestResolveStopsAtTheDirectoryBound(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	first, err := k.resolve("https://s", "u")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxKeyFiles-1; i++ { // the directory now holds maxKeyFiles entries
		if err := os.WriteFile(filepath.Join(k.dir, fmt.Sprintf("!%05d.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := k.resolve("https://s", "v"); err == nil {
		t.Error("a key was made in a full directory")
	}
	if _, _, err := k.readFile(k.path("https://s", "v")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused key was written: %v", err)
	}
	if again, err := k.resolve("https://s", "u"); err != nil || again.Private != first.Private {
		t.Errorf("a held key was refused in a full directory: %v", err)
	}
	if _, err := k.forget("https://s", "u"); err != nil {
		t.Errorf("forget cannot read a directory resolve filled: %v", err)
	}
}

// A key file parseKeyFile would refuse is never stored: resolve fails on the
// first call and leaves nothing, and the longest server that fits round-trips.
func TestResolveRefusesAFileItCouldNotReadBack(t *testing.T) {
	url := func(n int) string { return "https://s/" + strings.Repeat("a", n) }
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	lo, hi := 0, maxKeyFileBytes // lo fits, hi does not
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if _, err := k.resolve(url(mid), "u"); err != nil {
			hi = mid
		} else {
			lo = mid
		}
	}
	if lo < 3000 {
		t.Fatalf("only %d bytes of URL fit", lo)
	}
	held, err := k.resolve(url(lo), "u")
	if err != nil {
		t.Fatal(err)
	}
	if again, err := k.resolve(url(lo), "u"); err != nil || again.Private != held.Private {
		t.Errorf("the longest URL that fits does not round-trip: %v", err)
	}
	if _, err := k.resolve(url(hi), "u"); err == nil {
		t.Fatal("a key file over the read limit was stored")
	}
	if _, _, err := k.readFile(k.path(url(hi), "u")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused key was written: %v", err)
	}
	if _, err := k.forget(url(lo), "u"); err != nil {
		t.Errorf("forget: %v", err)
	}
}

// An absent key directory holds nothing; a plain file standing as the
// directory is an error that names it (Windows lists a file as "not found").
func TestForgetTellsAnAbsentDirectoryFromAFile(t *testing.T) {
	if n, err := (&keyStore{dir: filepath.Join(t.TempDir(), "none")}).forget("https://s", ""); n != 0 || err != nil {
		t.Errorf("an absent directory: %d %v", n, err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (&keyStore{dir: file}).forget("https://s", ""); err == nil || !strings.Contains(err.Error(), "not judged") {
		t.Errorf("a file standing as the directory: %v", err)
	}
}

// resolve makes no key for a server the helper no longer trusts, and says so;
// a key already held is not judged by it.
func TestResolveMakesNoKeyForAnUntrustedServer(t *testing.T) {
	trusted := true
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys"), trusted: func(string) bool { return trusted }}
	held, err := k.resolve("https://s", "u")
	if err != nil {
		t.Fatal(err)
	}
	trusted = false
	if _, err := k.resolve("https://s", "v"); err == nil {
		t.Error("a key was made for an untrusted server")
	}
	if _, _, err := k.readFile(k.path("https://s", "v")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused key was written: %v", err)
	}
	if again, err := k.resolve("https://s", "u"); err != nil || again.Private != held.Private {
		t.Errorf("the held key: %v", err)
	}
}

// resolve never takes a key from anywhere but its own generator, and refuses
// an empty server or owner.
func TestResolveRefusesAnEmptyOwnerOrServer(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	for _, c := range [][2]string{{"", "u"}, {"https://s", ""}, {"", ""}} {
		if _, err := k.resolve(c[0], c[1]); err == nil {
			t.Errorf("resolve(%q, %q) made a key", c[0], c[1])
		}
	}
	if _, err := os.Stat(k.dir); !os.IsNotExist(err) {
		t.Errorf("a refused call left the directory: %v", err)
	}
}

// Many callers at once end with one key: the one every caller was given.
func TestConcurrentResolveMakesOneKey(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	const n = 32
	got := make([]wgkey.Pair, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = k.resolve("https://s", "u")
		}()
	}
	wg.Wait()
	for i := range got {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if got[i].Private != got[0].Private {
			t.Fatalf("caller %d got another key", i)
		}
	}
	held, _, err := k.readFile(k.path("https://s", "u"))
	if err != nil || held.PrivateKey != got[0].Private.String() {
		t.Errorf("the file differs from what was handed out: %v", err)
	}
}

// A symbolic link in place of a key file is not followed.
func TestAKeyFileThatIsALinkIsRefused(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := k.resolve("https://s", "u"); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(k.dir, "real")
	p := k.path("https://s", "u")
	if err := os.Rename(p, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, p); err != nil {
		t.Skip("no symbolic links here")
	}
	if _, _, err := k.readFile(p); err == nil {
		t.Skip("this platform follows links on open") // windows
	}
	if _, err := k.resolve("https://s", "u"); err == nil {
		t.Error("a linked key file was used, or replaced")
	}
}

// The directory is checked as well as the file.
func TestTheKeyDirectoryIsVerifiedOnRead(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := k.resolve("https://s", "u"); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("not root's")
	k.verify = func(p string) error {
		if p == k.dir {
			return boom
		}
		return nil
	}
	if _, err := k.resolve("https://s", "u"); err == nil || !errors.Is(err, boom) {
		t.Errorf("an unverified directory: %v", err)
	}
}

// Each failure of the store is reported as what it is, and nothing is kept.
func TestTheKeyStoreNamesEachFailure(t *testing.T) {
	const server, owner = "https://s", "u"
	t.Run("a held key that is a directory", func(t *testing.T) {
		k := &keyStore{dir: t.TempDir()}
		if err := os.Mkdir(k.path(server, owner), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := k.resolve(server, owner)
		if err == nil || !strings.Contains(err.Error(), "not a regular file") || !strings.Contains(err.Error(), "held key") {
			t.Errorf("%v", err)
		}
	})
	t.Run("no random source", func(t *testing.T) {
		k := &keyStore{dir: filepath.Join(t.TempDir(), "keys"),
			generate: func() (wgkey.Pair, error) { return wgkey.Pair{}, fmt.Errorf("no entropy") }}
		_, err := k.resolve(server, owner)
		if err == nil || !strings.Contains(err.Error(), "make a key: no entropy") {
			t.Errorf("%v", err)
		}
		if _, err := os.Stat(k.dir); !os.IsNotExist(err) {
			t.Errorf("a failed key left the directory: %v", err)
		}
	})
	t.Run("a directory under a file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		k := &keyStore{dir: filepath.Join(file, "keys")}
		err := k.write(k.path(server, owner), keyFile{Version: 1, Server: server, Owner: owner})
		if err == nil || !strings.Contains(err.Error(), "mkdir") {
			t.Errorf("%v", err)
		}
	})
	t.Run("the temporary name is taken by a full directory", func(t *testing.T) {
		k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
		tmp := k.path(server, owner) + ".tmp"
		if err := os.MkdirAll(filepath.Join(tmp, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := k.resolve(server, owner)
		if err == nil || !strings.Contains(err.Error(), "keep the key: open "+tmp) {
			t.Errorf("%v", err)
		}
		if _, err := os.Stat(k.path(server, owner)); !os.IsNotExist(err) {
			t.Errorf("a key was kept: %v", err)
		}
	})
	t.Run("forget in something that is not a directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		n, err := (&keyStore{dir: file}).forget(server, "")
		if err == nil || n != 0 {
			t.Errorf("%d %v", n, err)
		}
	})
}

// The seams of the store, each asserted on its own: a verifier that is not
// there must not be called (a panic is a failure, not a pass).
func TestTheKeyStoreWithoutAVerifierAcceptsAnything(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("check called a missing verifier: %v", r)
		}
	}()
	if err := (&keyStore{}).check("p"); err != nil {
		t.Errorf("no verifier: %v", err)
	}
}

// A verifier that refuses the file (the directory being fine) stops a read; one
// that refuses the directory stops a write; a read that fails midway is an
// error, not an empty key.
func TestTheKeyStoreVerifiesTheFileTheDirectoryAndTheRead(t *testing.T) {
	boom := errors.New("not root's")
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := k.resolve("https://s", "u"); err != nil {
		t.Fatal(err)
	}
	path := k.path("https://s", "u")
	k.verify = func(p string) error {
		if p == path {
			return boom
		}
		return nil
	}
	if _, _, err := k.readFile(path); !errors.Is(err, boom) {
		t.Errorf("an unverified file: %v", err)
	}
	k.verify = func(p string) error {
		if p == k.dir {
			return boom
		}
		return nil
	}
	if err := k.write(path, keyFile{Version: 1, Server: "s", Owner: "u"}); !errors.Is(err, boom) {
		t.Errorf("a write into an unverified directory: %v", err)
	}
	k.verify = nil
	k.open = func(string) (io.ReadCloser, error) { return io.NopCloser(iotest.ErrReader(boom)), nil }
	if _, _, err := k.readFile(path); !errors.Is(err, boom) {
		t.Errorf("a read that fails: %v", err)
	}
}

func TestTheKeyStoreCheckAsksTheVerifierWhenThereIsOne(t *testing.T) {
	boom := fmt.Errorf("not root's")
	var asked string
	k := &keyStore{verify: func(p string) error { asked = p; return boom }}
	if err := k.check("p"); err != boom || asked != "p" {
		t.Errorf("verifier: %v asked %q", err, asked)
	}
	k.verify = func(string) error { return nil }
	if err := k.check("p"); err != nil {
		t.Errorf("accepting verifier: %v", err)
	}
}
