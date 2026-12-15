package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/helperclient"
	"github.com/claimward/claimward-vpn-client/pkg/hproto"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

// asking is the discovery document of a server that asks for a device proof.
func asking(mode string, alg ...string) *protocol.Configuration {
	return &protocol.Configuration{Version: 2, ServerName: "Approving",
		DeviceApproval: &protocol.DeviceApproval{Mode: mode, Alg: alg}}
}

// approving is a helper allowed to reach one server that asks for a proof,
// with its key directory in the test's own.
func approving(t *testing.T) (*Server, *leaseServer) {
	t.Helper()
	v := newLeaseServer(t)
	s, _ := leasedHelper(t, v.URL)
	s.keys = &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	describe(s, map[string]*protocol.Configuration{v.URL: asking(protocol.DeviceApprovalRequired, protocol.DeviceProofAlg)})
	return s, v
}

func publicOf(t *testing.T, private string) string {
	t.Helper()
	p, err := wgkey.ParsePrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	return p.Public.String()
}

// held is the key file of (server, owner), read from disk.
func held(t *testing.T, s *Server, server, owner string) keyFile {
	t.Helper()
	f, _, err := s.keys.readFile(s.keys.path(server, owner))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// ⛔ The helper makes and keeps the key of a server that asks for a proof. The
// answer is the public half, and nothing in it carries the private one; the
// key is in a file root alone reads, per user, and stays the same.
func TestTheHelperHoldsTheKeyOfAServerThatAsksForAProof(t *testing.T) {
	s, v := approving(t)
	spec := &hproto.ConnectSpec{ServerURL: v.URL}
	a := s.publicKeyAs(alice, spec)
	if !a.OK || a.PublicKey == "" {
		t.Fatalf("public key: %+v", a)
	}
	f := held(t, s, v.URL, alice.ID)
	if publicOf(t, f.PrivateKey) != a.PublicKey {
		t.Error("the answer is not the public half of the held key")
	}
	raw, _ := json.Marshal(a)
	if strings.Contains(string(raw), f.PrivateKey) {
		t.Errorf("the response carries the private key: %s", raw)
	}
	if again := s.publicKeyAs(alice, spec); again.PublicKey != a.PublicKey {
		t.Errorf("the key changed: %q then %q", a.PublicKey, again.PublicKey)
	}
	if b := s.publicKeyAs(bob, spec); !b.OK || b.PublicKey == a.PublicKey {
		t.Errorf("a second user shares the key: %+v", b)
	}
	if bf := held(t, s, v.URL, bob.ID); bf.PrivateKey == f.PrivateKey || bf.Owner != bob.ID {
		t.Errorf("bob's file: %+v", bf)
	}
	// Windows has no permission bits: the directory's DACL protects the files.
	wantDir, wantFile := os.FileMode(0o700), os.FileMode(0o600)
	if runtime.GOOS == "windows" {
		wantDir, wantFile = 0o777, 0o666
	}
	if st, err := os.Stat(s.keys.dir); err != nil || st.Mode().Perm() != wantDir {
		t.Errorf("key directory: %v %v", st, err)
	}
	if st, err := os.Stat(s.keys.path(v.URL, alice.ID)); err != nil || st.Mode().Perm() != wantFile {
		t.Errorf("key file: %v %v", st, err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.keys.dir, "*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// ⛔ A key in the request is never the held key (design 7.6): the helper makes
// its own, and the one it made is kept whatever a later request carries.
func TestTheHelperNeverAdoptsAKeyFromTheRequest(t *testing.T) {
	s, v := approving(t)
	planted, plantedPub := connectSpec(t, v.URL)
	r := s.publicKeyAs(alice, planted)
	if !r.OK || r.PublicKey == "" || r.PublicKey == plantedPub {
		t.Fatalf("the request's key became the held one: %+v", r)
	}
	made := r.PublicKey
	other, _ := connectSpec(t, v.URL)
	if r := s.publicKeyAs(alice, other); r.PublicKey != made {
		t.Errorf("a later key replaced the held one: %+v", r)
	}
	if r := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: v.URL}); r.PublicKey != made {
		t.Errorf("no key: %+v", r)
	}
	// A key planted after a revoke is not adopted either.
	if _, err := s.keys.forget(v.URL, alice.ID); err != nil {
		t.Fatal(err)
	}
	if r := s.publicKeyAs(alice, planted); !r.OK || r.PublicKey == plantedPub || r.PublicKey == made {
		t.Errorf("after a revoke: %+v", r)
	}
}

// A request key, even a malformed one, is ignored for a proof-asking server.
func TestTheHelperIgnoresAMalformedRequestKey(t *testing.T) {
	s, v := approving(t)
	for _, bad := range []string{"not base64", wgkey.Pair{}.Private.String()} {
		if r := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: v.URL, PrivateKey: bad}); !r.OK || r.PublicKey == "" {
			t.Errorf("%q: %+v", bad, r)
		}
	}
}

// ⛔ A server that does not ask for a proof, asks in a way the client does not
// know, or is not trusted, gets no held key: a caller cannot make the helper
// keep keys for servers that do not need them.
func TestTheHelperHoldsNoKeyForOtherServers(t *testing.T) {
	s, v := approving(t)
	rogue := newLeaseServer(t)
	for name, doc := range map[string]*protocol.Configuration{
		"plain":      plain("Plain"),
		"no alg":     asking(protocol.DeviceApprovalRequired),
		"other alg":  asking(protocol.DeviceApprovalRequired, "RS256"),
		"other mode": asking("off", protocol.DeviceProofAlg),
	} {
		describe(s, map[string]*protocol.Configuration{v.URL: doc})
		if r := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: v.URL}); r.OK || r.ErrorCode != hproto.ErrKeyNotHeld {
			t.Errorf("%s: %+v", name, r)
		}
	}
	describe(s, map[string]*protocol.Configuration{v.URL: asking(protocol.DeviceApprovalReport, protocol.DeviceProofAlg), rogue.URL: asking(protocol.DeviceApprovalRequired, protocol.DeviceProofAlg)})
	if r := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: v.URL}); !r.OK {
		t.Errorf("report mode asks for a proof too: %+v", r)
	}
	if r := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: rogue.URL}); r.OK || r.ErrorCode == hproto.ErrKeyNotHeld {
		t.Errorf("a server nobody approved: %+v", r)
	}
	if r := s.publicKeyAs(alice, nil); r.OK {
		t.Error("no request")
	}
	if r := s.publicKeyAs(alice, &hproto.ConnectSpec{}); r.OK {
		t.Error("no server")
	}
	if ents, _ := os.ReadDir(s.keys.dir); len(ents) != 1 {
		t.Errorf("keys held: %d, want the one of the report-mode server", len(ents))
	}
}

// ⛔ A key that is held but cannot be read or trusted is an error, never a
// reason to make another: that would change the device's identity silently.
func TestAHeldKeyThatCannotBeTrustedIsNotReplaced(t *testing.T) {
	s, v := approving(t)
	spec := &hproto.ConnectSpec{ServerURL: v.URL}
	if r := s.publicKeyAs(alice, spec); !r.OK {
		t.Fatal(r.Error)
	}
	path := s.keys.path(v.URL, alice.ID)
	good, _ := os.ReadFile(path)

	for name, content := range map[string]string{
		"garbage":           "not json",
		"empty":             "",
		"other user's file": strings.Replace(string(good), alice.ID, bob.ID, 1),
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if r := s.publicKeyAs(alice, spec); r.OK {
			t.Errorf("%s: answered %+v", name, r)
		}
		if now, _ := os.ReadFile(path); string(now) != content {
			t.Errorf("%s: the file was rewritten", name)
		}
	}

	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	s.keys.verify = func(string) error { return errors.New("not root's") }
	if r := s.publicKeyAs(alice, spec); r.OK {
		t.Errorf("a file root does not own was used: %+v", r)
	}
	if now, _ := os.ReadFile(path); string(now) != string(good) {
		t.Error("an untrusted file was replaced")
	}
}

func TestADirectoryRootDoesNotOwnHoldsNoKey(t *testing.T) {
	s, v := approving(t)
	calls := 0
	s.keys.verify = func(path string) error {
		calls++
		if path == s.keys.dir {
			return errors.New("not root's")
		}
		return nil
	}
	if r := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: v.URL}); r.OK || !strings.Contains(r.Error, "not root's") {
		t.Errorf("answered %+v", r)
	}
	if calls == 0 {
		t.Error("the directory was never checked")
	}
	if _, err := os.Stat(s.keys.path(v.URL, alice.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key was kept in an untrusted directory: %v", err)
	}
}

// A connection to a server that asks for a proof enrolls with the held key,
// whatever the request carries, and the lease is renewed with it.
func TestConnectEnrollsWithTheHeldKey(t *testing.T) {
	s, v := approving(t)
	pub := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: v.URL}).PublicKey
	if pub == "" {
		t.Fatal("no key")
	}
	spec, _ := connectSpec(t, v.URL)
	spec.PrivateKey = ""
	if r := s.connectAs(alice, spec); !r.OK {
		t.Fatal(r.Error)
	}
	other, _ := connectSpec(t, v.URL) // a different key in the request: ignored
	if r := s.connectAs(alice, other); !r.OK {
		t.Fatal(r.Error)
	}
	eventually(t, "a renewal", func() bool { return v.count(func(v *leaseServer) int { return len(v.heartbeats) }) >= 1 })
	v.set(func(v *leaseServer) {
		for _, e := range v.enrolled {
			if e != pub {
				t.Errorf("enrolled %s, want the held %s", e, pub)
			}
		}
		if len(v.enrolled) < 1 || !strings.HasSuffix(v.heartbeats[0], " "+pub) {
			t.Errorf("enrolled %v, renewed %v", v.enrolled, v.heartbeats)
		}
	})
}

// A connection that brings a key to a server that asks for a proof, with none
// held, does not make it the held key: the helper makes its own. The same holds
// when the app believes no proof is needed and the helper holds a key (the two
// disagree): the held key is enrolled, the request's is ignored.
func TestConnectNeverAdoptsTheAppsKey(t *testing.T) {
	s, v := approving(t)
	spec, pub := connectSpec(t, v.URL)
	if r := s.connectAs(alice, spec); !r.OK {
		t.Fatal(r.Error)
	}
	got := publicOf(t, held(t, s, v.URL, alice.ID).PrivateKey)
	if got == pub {
		t.Fatal("the request's key became the held one")
	}
	other, otherPub := connectSpec(t, v.URL)
	if r := s.connectAs(alice, other); !r.OK {
		t.Fatal(r.Error)
	}
	if again := publicOf(t, held(t, s, v.URL, alice.ID).PrivateKey); again != got || again == otherPub {
		t.Errorf("held %s after a disagreeing request, want %s", again, got)
	}
}

// A server that does not ask for a proof keeps the old rule: the request
// carries the key, and without one the connection is refused.
func TestConnectToAPlainServerNeedsTheAppsKey(t *testing.T) {
	v := newLeaseServer(t)
	s, _ := leasedHelper(t, v.URL)
	s.keys = &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	describe(s, map[string]*protocol.Configuration{v.URL: plain("Plain")})
	spec, pub := connectSpec(t, v.URL)
	noKey := *spec
	noKey.PrivateKey = ""
	if r := s.connectAs(alice, &noKey); r.OK || !strings.Contains(r.Error, "private key: missing") {
		t.Errorf("no key: %+v", r)
	}
	if r := s.connectAs(alice, spec); !r.OK {
		t.Fatal(r.Error)
	}
	if e := v.count(func(v *leaseServer) int { return len(v.enrolled) }); e != 1 {
		t.Fatalf("enrolled %d", e)
	}
	v.set(func(v *leaseServer) {
		if v.enrolled[0] != pub {
			t.Errorf("enrolled %s, want %s", v.enrolled[0], pub)
		}
	})
	if _, err := os.Stat(s.keys.dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the helper kept a key for a plain server: %v", err)
	}
}

// ⛔ Revoking a server drops the keys held for it: the caller's own, or every
// user's when an administrator does, and no other server's.
func TestRevokeForgetsTheHeldKeys(t *testing.T) {
	for _, tc := range []struct {
		who  Peer
		left int // keys left of the three below
	}{{alice, 2}, {admin, 1}} {
		// No server is in the configuration: v is one a person approved.
		v, other := newLeaseServer(t), newLeaseServer(t)
		s, _ := leasedHelper(t)
		s.keys = &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
		s.keys.verify = nil
		for _, k := range []struct {
			server string
			p      Peer
		}{{v.URL, alice}, {v.URL, bob}, {other.URL, alice}} {
			if _, err := s.keys.resolve(k.server, k.p.ID); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(s.keys.dir, "stray.key"), []byte("junk"), 0o600); err != nil {
			t.Fatal(err)
		}
		s.approvals = &approvals{path: filepath.Join(t.TempDir(), "approved.json")}
		if err := s.approvals.add(approvedEntry{URL: v.URL, Identity: "x", Name: "n"}); err != nil {
			t.Fatal(err)
		}
		// The stray file cannot be judged: the revoke is done, and says that a
		// file was left rather than staying silent about it.
		if r := s.revokeAs(tc.who, &hproto.ConnectSpec{ServerURL: v.URL}); r.OK || !strings.Contains(r.Error, "stray.key") {
			t.Fatalf("%v: %+v", tc.who, r)
		}
		if _, ok, _ := s.approvals.lookup(v.URL); ok {
			t.Errorf("%v: the approval outlived the revocation", tc.who)
		}
		ents, _ := os.ReadDir(s.keys.dir)
		if len(ents) != tc.left+1 { // and the stray file
			t.Errorf("%v: %d files left, want %d keys and the stray one", tc.who, len(ents), tc.left)
		}
		if tc.who == alice {
			if _, _, err := s.keys.readFile(s.keys.path(v.URL, alice.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("alice's key outlived the revocation: %v", err)
			}
			held(t, s, v.URL, bob.ID)
		}
		held(t, s, other.URL, alice.ID)
	}
}

// ⛔ A key is not made for a server whose approval a revoke has just removed: a
// resolve that raced the revoke finds the approval gone (under the keys lock)
// and makes nothing, so no file outlives the revocation.
func TestNoKeyIsMadeAfterTheApprovalIsRevoked(t *testing.T) {
	v := newLeaseServer(t)
	s, _ := leasedHelper(t) // no server in the configuration: v is one a person approved
	s.keys = &keyStore{dir: filepath.Join(t.TempDir(), "keys")}
	s.keys.trusted = s.stillTrusted
	s.approvals = &approvals{path: filepath.Join(t.TempDir(), "approved.json")}
	if err := s.approvals.add(approvedEntry{URL: v.URL, Identity: "x", Name: "n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.keys.resolve(v.URL, alice.ID); err != nil {
		t.Fatal(err)
	}
	if r := s.revokeAs(alice, &hproto.ConnectSpec{ServerURL: v.URL}); !r.OK {
		t.Fatalf("revoke: %+v", r)
	}
	if _, err := s.keys.resolve(v.URL, alice.ID); err == nil {
		t.Error("a key was made after the revocation")
	}
	if ents, _ := os.ReadDir(s.keys.dir); len(ents) != 0 {
		t.Errorf("files outlived the revocation: %v", ents)
	}
}

// The app asks the helper over the socket and gets the public key, or the
// typed refusal when the server does not ask for a proof.
func TestTheAppAsksForThePublicKeyOverTheSocket(t *testing.T) {
	v := newVPNServer(t)
	c, s, _ := helperFor(t, v.URL)

	if _, err := c.PublicKey(v.URL); !errors.Is(err, helperclient.ErrKeyNotHeld) {
		t.Fatalf("a plain server: %v", err)
	}
	s.UseDiscovery(func(_ context.Context, server string) (*protocol.Configuration, error) {
		return asking(protocol.DeviceApprovalRequired, protocol.DeviceProofAlg), nil
	})
	pub, err := c.PublicKey(v.URL)
	if err != nil || pub == "" {
		t.Fatalf("public key: %q %v", pub, err)
	}
	if again, err := c.PublicKey(v.URL); err != nil || again != pub {
		t.Errorf("again: %q %v", again, err)
	}
}

func TestThePublicKeyOfNothingIsRefused(t *testing.T) {
	s, _ := approving(t)
	for name, spec := range map[string]*hproto.ConnectSpec{"nil": nil, "empty": {}} {
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("%s: panic %v", name, p)
				}
			}()
			if r := s.publicKeyAs(alice, spec); r.OK || r.Error != "missing server" || r.ErrorCode != "" {
				t.Errorf("%s: %+v", name, r)
			}
		}()
	}
}

// A held key that cannot be used stops the connection, with the key's error:
// the helper does not enroll with another one.
func TestConnectStopsWhenTheHeldKeyCannotBeUsed(t *testing.T) {
	s, v := approving(t)
	if r := s.publicKeyAs(alice, &hproto.ConnectSpec{ServerURL: v.URL}); !r.OK {
		t.Fatal(r.Error)
	}
	if err := os.WriteFile(s.keys.path(v.URL, alice.ID), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec, _ := connectSpec(t, v.URL)
	r := s.connectAs(alice, spec)
	if r.OK || !strings.HasPrefix(r.Error, "device key: ") {
		t.Errorf("connect: %+v", r)
	}
	if n := v.count(func(v *leaseServer) int { return len(v.enrolled) }); n != 0 {
		t.Errorf("enrolled %d times with no key", n)
	}
	// And a bad key in the request is refused before the server is asked.
	spec.PrivateKey = "not base64"
	if r := s.connectAs(alice, spec); r.OK || !strings.HasPrefix(r.Error, "private key: ") {
		t.Errorf("bad request key: %+v", r)
	}
}
