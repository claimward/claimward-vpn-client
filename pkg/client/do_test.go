package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/deviceproof"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

func plainServer(t *testing.T, status int, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return New(srv.URL)
}

func TestDoRefusesWhatItCannotSendOrRead(t *testing.T) {
	ctx := context.Background()

	var reached bool
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	defer live.Close()
	if err := New(live.URL).do(ctx, "POST", "/x", "", make(chan int), nil); err == nil || reached {
		t.Errorf("an unmarshalable body was sent (reached=%v, err=%v)", reached, err)
	}
	if err := New("http://[::1").do(ctx, "GET", "/x", "", nil, nil); err == nil || !strings.Contains(err.Error(), "parse") {
		t.Errorf("a malformed base URL: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	var ue *url.Error
	if err := New(srv.URL).do(ctx, "GET", "/x", "", nil, nil); !errors.As(err, &ue) {
		t.Errorf("a refused connection: %v", err)
	}
	var out map[string]any
	if err := plainServer(t, 200, "not json").do(ctx, "GET", "/x", "", nil, &out); err == nil || !strings.Contains(err.Error(), "decode response") {
		t.Errorf("bad JSON on 200: %v", err)
	}
	if err := plainServer(t, 200, strings.Repeat("a", maxResponseBytes+1)).do(ctx, "GET", "/x", "", nil, nil); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversize 200: %v", err)
	}
	if err := plainServer(t, 200, "{}").do(ctx, "GET", "/x", "", nil, nil); err != nil {
		t.Errorf("200 with no destination: %v", err)
	}
}

func TestServerErrorBodies(t *testing.T) {
	ctx := context.Background()
	err := plainServer(t, 403, `{"error":"device_revoked","message":"gone"}`).do(ctx, "GET", "/x", "", nil, nil)
	var se *ServerError
	if !errors.As(err, &se) || se.Code != "device_revoked" || se.Message != "gone" {
		t.Fatalf("coded error: %v", err)
	}
	if got := se.Error(); got != "server 403: device_revoked: gone" {
		t.Errorf("Error() = %q", got)
	}
	err = plainServer(t, 502, " bad gateway \n").do(ctx, "GET", "/x", "", nil, nil)
	if !errors.As(err, &se) || se.Code != "" || se.Message != "bad gateway" {
		t.Fatalf("plain error: %v", err)
	}
	if got := se.Error(); got != "server 502: bad gateway" {
		t.Errorf("Error() = %q", got)
	}
}

func TestEveryCallReturnsTheServersRefusal(t *testing.T) {
	ctx := context.Background()
	c := plainServer(t, 500, `{"error":"boom","message":"x"}`)
	pair, err := wgkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Enroll(ctx, "t", pair.Public, protocol.DeviceInfo{}, ""); err == nil {
		t.Error("Enroll")
	}
	if _, err := c.Tenants(ctx, "t"); err == nil {
		t.Error("Tenants")
	}
	if _, err := c.Heartbeat(ctx, "t", pair.Public); err == nil {
		t.Error("Heartbeat")
	}
	if err := c.Deregister(ctx, "t", pair.Public); err == nil {
		t.Error("Deregister")
	}
	ok := plainServer(t, 200, `{}`)
	if _, err := ok.Heartbeat(ctx, "t", pair.Public); err != nil {
		t.Errorf("Heartbeat ok: %v", err)
	}
	if _, err := ok.Tenants(ctx, "t"); err == nil {
		t.Log("an object is not a tenant list; decoding it is allowed to fail")
	}
}

func TestTunnelConfigRefusesABadServerKey(t *testing.T) {
	pair, err := wgkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	_, err = TunnelConfig(&protocol.EnrollResponse{ServerPublicKey: "not a key"}, pair.Private)
	if err == nil || !strings.Contains(err.Error(), "parse server public key") {
		t.Fatalf("err = %v", err)
	}
}

type failingKey struct {
	*testKey
	pubErr, signErr error
}

func (k failingKey) Public() ([]byte, error) {
	if k.pubErr != nil {
		return nil, k.pubErr
	}
	return k.testKey.Public()
}

func (k failingKey) Sign(m []byte) ([]byte, error) {
	if k.signErr != nil {
		return nil, k.signErr
	}
	return k.testKey.Sign(m)
}

func TestEnrollWithProofSendsNothingWhenItCannotProve(t *testing.T) {
	pair, err := wgkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ps := newProofServer(t, func(_ int, _ *deviceproof.Proof, w http.ResponseWriter) { ok(w, "") })
	for name, k := range map[string]DeviceKey{
		"public": failingKey{newTestKey(t), errors.New("no public"), nil},
		"sign":   failingKey{newTestKey(t), nil, errors.New("no sign")},
	} {
		c := ps.client(k)
		if _, err := c.Enroll(context.Background(), "t", pair.Public, protocol.DeviceInfo{}, ""); err == nil {
			t.Errorf("%s: enrolled without a proof", name)
		}
	}
	// A plain-http base URL cannot be a proof's htu.
	c := New("http://example.invalid")
	c.Device = newTestKey(t)
	if _, err := c.Enroll(context.Background(), "t", pair.Public, protocol.DeviceInfo{}, ""); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("a proof for an http URL: %v", err)
	}
	if len(ps.proofs) != 0 {
		t.Fatalf("%d request(s) reached the server", len(ps.proofs))
	}
}
