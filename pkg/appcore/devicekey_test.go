package appcore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/discovery"
	"github.com/claimward/claimward-vpn-client/pkg/hproto"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-client/pkg/tokenstore"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

// fakeHelper answers public_key requests as the test says, and records what it
// was asked.
type fakeHelper struct {
	mu     sync.Mutex
	asked  []hproto.Request
	answer hproto.Response
}

func (f *fakeHelper) requests() []hproto.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]hproto.Request(nil), f.asked...)
}

func startFakeHelper(t *testing.T, answer hproto.Response) (*fakeHelper, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "cwf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "h.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeHelper{answer: answer}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req hproto.Request
			_ = json.NewDecoder(conn).Decode(&req)
			f.mu.Lock()
			f.asked = append(f.asked, req)
			resp := f.answer
			f.mu.Unlock()
			_ = json.NewEncoder(conn).Encode(resp)
			conn.Close()
		}
	}()
	return f, sock
}

// coreAt is a Core that has read the discovery document doc of a server, with
// a helper on sock.
func coreAt(t *testing.T, doc protocol.Configuration, sock string) (*Core, ServerEntry) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	c := New(&Config{SocketPath: sock})
	d := discovery.New(nil)
	c.UseDiscovery(d)
	if _, err := d.Get(context.Background(), srv.URL); err != nil {
		t.Fatal(err)
	}
	return c, ServerEntry{URL: srv.URL}
}

// docOf is the discovery document of e that coreAt read: what a session's
// resolve hands to deviceKey.
func docOf(c *Core, e ServerEntry) *protocol.Configuration {
	doc, _ := c.discClient().Cached(e.URL)
	return doc
}

var oneProvider = []protocol.Provider{{ID: provID, Kind: protocol.KindOIDC, Name: "Uni", OIDCIssuer: "https://login.example.org", OIDCClientID: "claimward"}}

func asksForProof() protocol.Configuration {
	return protocol.Configuration{Version: 2, ServerName: "Approving", Providers: oneProvider,
		DeviceApproval: &protocol.DeviceApproval{Mode: protocol.DeviceApprovalRequired, Alg: []string{protocol.DeviceProofAlg}}}
}

// ⛔ A server that asks for a device proof has its WireGuard key made by the
// helper. The app hands over the key it held, once, and forgets it; what it
// keeps and uses afterwards is the public half the helper answers.
func TestTheAppHandsItsOldKeyToTheHelperOnce(t *testing.T) {
	held, _ := wgkey.Generate()
	fh, sock := startFakeHelper(t, hproto.Response{OK: true, PublicKey: held.Public.String()})
	c, e := coreAt(t, asksForProof(), sock)
	sess, _ := session(t)

	pub, changed, err := c.deviceKey(e, docOf(c, e), sess)
	if err != nil || pub != held.Public.String() || !changed {
		t.Fatalf("migration: %q changed %v err %v", pub, changed, err)
	}
	if sess.WGPrivateKey != "" {
		t.Error("the app kept the private key it held")
	}
	reqs := fh.requests()
	// ⛔ No private key is sent: the helper makes the key itself (design 7.6).
	if len(reqs) != 1 || reqs[0].Action != hproto.ActionPublicKey || reqs[0].Connect == nil ||
		reqs[0].Connect.ServerURL != e.URL || reqs[0].Connect.PrivateKey != "" {
		t.Fatalf("the helper was asked %+v", reqs)
	}

	// Afterwards nothing private is sent, and nothing needs saving.
	pub, changed, err = c.deviceKey(e, docOf(c, e), sess)
	if err != nil || pub != held.Public.String() || changed {
		t.Fatalf("second call: %q changed %v err %v", pub, changed, err)
	}
	if reqs := fh.requests(); len(reqs) != 2 || reqs[1].Connect.PrivateKey != "" {
		t.Errorf("the second request carried a key: %+v", reqs)
	}
}

// ⛔ A helper that cannot give the key (an old one, or one that fails) is an
// error: the app never falls back to a key of its own for a server that asks
// for a proof.
func TestTheAppMakesNoKeyOfItsOwnForAServerThatAsksForAProof(t *testing.T) {
	_, sock := startFakeHelper(t, hproto.Response{Error: "device key: held key unreadable"})
	c, e := coreAt(t, asksForProof(), sock)
	sess := &tokenstore.Session{Bearer: "x"}
	if _, _, err := c.deviceKey(e, docOf(c, e), sess); err == nil {
		t.Error("a helper failure was ignored")
	}
	if sess.WGPrivateKey != "" {
		t.Error("the app made a key of its own")
	}

	sess, old := session(t)
	if _, _, err := c.deviceKey(e, docOf(c, e), sess); err == nil || sess.WGPrivateKey != old.Private.String() {
		t.Errorf("a failed migration lost the old key: %v", err)
	}

	// No helper at all.
	c2, e2 := coreAt(t, asksForProof(), filepath.Join(t.TempDir(), "nothing.sock"))
	if _, _, err := c2.deviceKey(e2, docOf(c2, e2), &tokenstore.Session{}); err == nil {
		t.Error("no helper, and a key was made")
	}
}

// A server that does not ask for a proof keeps the app's own key, made when
// missing; the helper is not asked, and a helper that says it holds none for
// the server changes nothing.
func TestAPlainServerKeepsTheAppsKey(t *testing.T) {
	fh, sock := startFakeHelper(t, hproto.Response{ErrorCode: hproto.ErrKeyNotHeld, Error: "not held"})
	c, e := coreAt(t, protocol.Configuration{Version: 2, ServerName: "Plain", Providers: oneProvider}, sock)
	sess := &tokenstore.Session{Bearer: "x"}
	pub, changed, err := c.deviceKey(e, docOf(c, e), sess)
	if err != nil || !changed || sess.WGPrivateKey == "" {
		t.Fatalf("made %q changed %v err %v", pub, changed, err)
	}
	if p, _ := wgkey.ParsePrivate(sess.WGPrivateKey); p.Public.String() != pub {
		t.Error("the public key is not the session's")
	}
	if pub2, changed, _ := c.deviceKey(e, docOf(c, e), sess); pub2 != pub || changed {
		t.Errorf("the key changed: %q %v", pub2, changed)
	}
	if n := len(fh.requests()); n != 0 {
		t.Errorf("the helper was asked %d times about a server that asks for no proof", n)
	}

	// A server that asks, whose helper holds none (an older rule), also keeps
	// the app's key.
	c, e = coreAt(t, asksForProof(), sock)
	sess, old := session(t)
	pub, changed, err = c.deviceKey(e, docOf(c, e), sess)
	if err != nil || changed || sess.WGPrivateKey != old.Private.String() || pub != old.Public.String() {
		t.Errorf("not held: %q changed %v err %v", pub, changed, err)
	}
}

// deviceKey judges the document its caller's resolve returned, not whatever the
// cache holds at that moment.
func TestDeviceKeyUsesTheDocumentItIsGiven(t *testing.T) {
	held, _ := wgkey.Generate()
	fh, sock := startFakeHelper(t, hproto.Response{OK: true, PublicKey: held.Public.String()})
	c, e := coreAt(t, protocol.Configuration{Version: 2, ServerName: "Plain", Providers: oneProvider}, sock)
	proof := asksForProof()
	pub, _, err := c.deviceKey(e, &proof, &tokenstore.Session{Bearer: "x"})
	if err != nil || pub != held.Public.String() || len(fh.requests()) != 1 {
		t.Errorf("the given document was not used: %q %v %d", pub, err, len(fh.requests()))
	}
}

// A key the app cannot make is an error, and nothing is kept.
func TestTheAppReportsAKeyItCannotMake(t *testing.T) {
	c, e := coreAt(t, protocol.Configuration{Version: 2, ServerName: "Plain", Providers: oneProvider}, filepath.Join(t.TempDir(), "none.sock"))
	c.newKey = func() (wgkey.Pair, error) { return wgkey.Pair{}, errors.New("no entropy") }
	sess := &tokenstore.Session{Bearer: "x"}
	if pub, changed, err := c.deviceKey(e, docOf(c, e), sess); err == nil || err.Error() != "no entropy" || pub != "" || changed || sess.WGPrivateKey != "" {
		t.Errorf("%q %v %v %q", pub, changed, err, sess.WGPrivateKey)
	}
}

// session refuses to go on when the device key cannot be had.
func TestASessionStopsWhenTheHelperCannotGiveTheDeviceKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	_, sock := startFakeHelper(t, hproto.Response{Error: "device key: held key unreadable"})
	c, e := coreAt(t, asksForProof(), sock)
	c.cfg.Servers = []ServerEntry{{URL: e.URL, Provider: provID}}
	old, _ := wgkey.Generate()
	if err := tokenstore.Save(tokenstore.Key(e.URL, provID), &tokenstore.Session{Provider: provID, Bearer: "a.b.c", WGPrivateKey: old.Private.String()}); err != nil {
		t.Fatal(err)
	}
	_, sess, bearer, err := c.session(context.Background(), e.URL)
	if err == nil || !strings.Contains(err.Error(), "the helper's device key") || sess != nil || bearer != "" {
		t.Errorf("session: %v %v %q", err, sess, bearer)
	}
}
