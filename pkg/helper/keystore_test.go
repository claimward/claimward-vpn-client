package helper

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	k := &keyStore{dir: "/keys"}
	p := k.path("../../etc/passwd", "../x")
	if filepath.Dir(p) != "/keys" || !strings.HasSuffix(p, ".key") || strings.Contains(filepath.Base(p), "..") {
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
	first, err := a.resolve("https://s", "u", "")
	if err != nil {
		t.Fatal(err)
	}
	again, err := (&keyStore{dir: dir}).resolve("https://s", "u", "")
	if err != nil || again.Private != first.Private {
		t.Fatalf("after a restart: %v", err)
	}
	if other, _ := a.resolve("https://s", "v", ""); other.Private == first.Private {
		t.Error("two owners share a key")
	}
	if other, _ := a.resolve("https://t", "u", ""); other.Private == first.Private {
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
		if _, err := k.resolve(c[0], c[1], ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(k.dir, "stray.key"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(k.dir, "dir.key"), 0o700); err != nil {
		t.Fatal(err)
	}
	if n, err := k.forget("https://s", "u"); n != 1 || err != nil {
		t.Errorf("one owner: %d %v", n, err)
	}
	if n, _ := k.forget("https://s", "u"); n != 0 {
		t.Errorf("twice: %d", n)
	}
	if n, err := k.forget("https://s", ""); n != 1 || err != nil {
		t.Errorf("every owner: %d %v", n, err)
	}
	ents, _ := os.ReadDir(k.dir)
	if len(ents) != 3 { // the other server's key, the stray file, the directory
		t.Errorf("left: %v", ents)
	}
}

func TestForgetReadsAtMostSoManyEntries(t *testing.T) {
	k := &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	if _, err := k.resolve("https://s", "u", ""); err != nil {
		t.Fatal(err)
	}
	// maxKeyFiles entries that sort before the key fill the bound.
	for i := 0; i < maxKeyFiles; i++ {
		if err := os.WriteFile(filepath.Join(k.dir, fmt.Sprintf("!%05d.txt", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := k.forget("https://s", "u"); err != nil || n != 0 {
		t.Errorf("beyond the bound: %d %v", n, err)
	}
	if _, _, err := k.readFile(k.path("https://s", "u")); err != nil {
		t.Errorf("the key beyond the bound was touched: %v", err)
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
		_, err := k.resolve(server, owner, "")
		if err == nil || !strings.Contains(err.Error(), "is a directory") || !strings.Contains(err.Error(), "held key") {
			t.Errorf("%v", err)
		}
	})
	t.Run("no random source", func(t *testing.T) {
		k := &keyStore{dir: filepath.Join(t.TempDir(), "keys"),
			generate: func() (wgkey.Pair, error) { return wgkey.Pair{}, fmt.Errorf("no entropy") }}
		_, err := k.resolve(server, owner, "")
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
		_, err := k.resolve(server, owner, "")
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

func TestTheKeyStoreCheckAsksTheVerifierWhenThereIsOne(t *testing.T) {
	boom := fmt.Errorf("not root's")
	if err := (&keyStore{}).check("p"); err != nil {
		t.Errorf("no verifier: %v", err)
	}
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
