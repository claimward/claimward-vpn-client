package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/deviceproof"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

type testKey struct{ k *ecdsa.PrivateKey }

func newTestKey(t *testing.T) *testKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testKey{k}
}

func (k *testKey) Public() ([]byte, error) {
	e, err := k.k.ECDH()
	if err != nil {
		return nil, err
	}
	return e.PublicKey().Bytes(), nil
}

func (k *testKey) Sign(m []byte) ([]byte, error) {
	d := sha256.Sum256(m)
	return ecdsa.SignASN1(rand.Reader, k.k, d[:])
}

func (k *testKey) Protection() string { return protocol.ProtectionSoftware }

// proofServer answers /api/v1/enroll. script is called with the request number
// (1-based) and the parsed proof (nil when it did not parse) and writes the
// answer.
type proofServer struct {
	*httptest.Server
	mu     sync.Mutex
	proofs []*deviceproof.Proof
	raw    []string
	bodies []string
}

func newProofServer(t *testing.T, script func(n int, p *deviceproof.Proof, w http.ResponseWriter)) *proofServer {
	t.Helper()
	ps := &proofServer{}
	ps.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.Header.Get(protocol.HeaderDeviceProof)
		p, _ := deviceproof.ParseBootstrap(raw)
		var b strings.Builder
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		b.Write(buf[:n])
		ps.mu.Lock()
		ps.proofs = append(ps.proofs, p)
		ps.raw = append(ps.raw, raw)
		ps.bodies = append(ps.bodies, b.String())
		n2 := len(ps.proofs)
		ps.mu.Unlock()
		script(n2, p, w)
	}))
	t.Cleanup(ps.Close)
	return ps
}

func (ps *proofServer) client(k DeviceKey) *Client {
	c := New(ps.URL)
	c.HTTP = ps.Client()
	c.Device = k
	return c
}

func answer(w http.ResponseWriter, status int, code, nonce string) {
	if nonce != "" {
		w.Header().Set(protocol.HeaderDeviceNonce, nonce)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(protocol.ErrorResponse{Error: code, Message: "m"})
}

func ok(w http.ResponseWriter, nonce string) {
	if nonce != "" {
		w.Header().Set(protocol.HeaderDeviceNonce, nonce)
	}
	_ = json.NewEncoder(w).Encode(protocol.EnrollResponse{AssignedIP: "10.0.0.2/32"})
}

func enroll(t *testing.T, c *Client) error {
	t.Helper()
	pair, err := wgkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = c.Enroll(ctx, "id-token", pair.Public, protocol.DeviceInfo{Name: "d"}, "")
	return err
}

func TestEnrollBootstrapsThenRetriesOnceWithTheServersNonce(t *testing.T) {
	ps := newProofServer(t, func(n int, p *deviceproof.Proof, w http.ResponseWriter) {
		if n == 1 {
			answer(w, 401, protocol.ErrUseDeviceNonce, "N-1")
			return
		}
		ok(w, "N-2")
	})
	c := ps.client(newTestKey(t))
	if err := enroll(t, c); err != nil {
		t.Fatal(err)
	}
	if len(ps.proofs) != 2 {
		t.Fatalf("requests = %d, want 2", len(ps.proofs))
	}
	if ps.proofs[0] == nil || ps.proofs[0].Claims.Nonce != "" {
		t.Fatalf("first proof must be a bootstrap proof with no nonce: %+v", ps.proofs[0])
	}
	if strings.Contains(strings.Split(ps.raw[0], ".")[1], "nonce") {
		t.Fatal("bootstrap proof payload names a nonce member")
	}
	if _, err := deviceproof.Parse(ps.raw[0]); err == nil {
		t.Fatal("a bootstrap proof parsed as an ordinary proof")
	}
	second, err := deviceproof.Parse(ps.raw[1])
	if err != nil {
		t.Fatalf("second proof: %v", err)
	}
	if second.Claims.Nonce != "N-1" {
		t.Fatalf("second nonce = %q, want N-1", second.Claims.Nonce)
	}
	if ps.bodies[0] != ps.bodies[1] {
		t.Fatalf("body changed on retry:\n%s\n%s", ps.bodies[0], ps.bodies[1])
	}
	c1, c2 := ps.proofs[0].Claims, second.Claims
	if c1.HTM != "POST" || c1.HTU != c2.HTU || c1.WG != c2.WG || c1.ATH != deviceproof.Ath("id-token") || c1.Prot != protocol.ProtectionSoftware {
		t.Fatalf("claims: %+v / %+v", c1, c2)
	}
	if want := strings.TrimPrefix(ps.URL, "https://"); !strings.HasSuffix(c1.HTU, want+protocol.PathEnroll) {
		t.Fatalf("htu = %q", c1.HTU)
	}
	if c.cachedNonce() != "N-2" {
		t.Fatalf("cached nonce = %q, want the latest, N-2", c.cachedNonce())
	}
}

func TestEnrollRefusesASecondUseDeviceNonce(t *testing.T) {
	ps := newProofServer(t, func(n int, _ *deviceproof.Proof, w http.ResponseWriter) {
		answer(w, 401, protocol.ErrUseDeviceNonce, "N-"+string(rune('0'+n)))
	})
	err := enroll(t, ps.client(newTestKey(t)))
	var se *ServerError
	if !errors.As(err, &se) || se.Status != 401 || se.Code != protocol.ErrUseDeviceNonce {
		t.Fatalf("err = %v, want the second 401 use_device_nonce", err)
	}
	if len(ps.proofs) != 2 {
		t.Fatalf("requests = %d, want exactly 2 (one retry)", len(ps.proofs))
	}
}

func TestEnrollDoesNotRetryWithoutANonceFromTheServer(t *testing.T) {
	for name, nonce := range map[string]string{
		"absent":   "",
		"space":    "a b",
		"overlong": strings.Repeat("x", maxNonceBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			ps := newProofServer(t, func(_ int, _ *deviceproof.Proof, w http.ResponseWriter) {
				answer(w, 401, protocol.ErrUseDeviceNonce, nonce)
			})
			err := enroll(t, ps.client(newTestKey(t)))
			if err == nil {
				t.Fatal("want an error")
			}
			if len(ps.proofs) != 1 {
				t.Fatalf("requests = %d, want 1: no nonce, no retry", len(ps.proofs))
			}
		})
	}
}

func TestUsableNonce(t *testing.T) {
	cases := map[string]bool{
		"abc-DEF_123=":                       true,
		"":                                   false,
		"a b":                                false,
		"a\x00b":                             false,
		"a\x7fb":                             false,
		"café":                               false,
		"<":                                  false,
		"a\"b":                               false,
		"a\\b":                               false,
		"a&b":                                false,
		strings.Repeat("<", maxNonceBytes):   false,
		strings.Repeat("x", maxNonceBytes):   true,
		strings.Repeat("x", maxNonceBytes+1): false,
	}
	for v, want := range cases {
		h := http.Header{protocol.HeaderDeviceNonce: {v}}
		if got := usableNonce(h) != ""; got != want {
			t.Errorf("usableNonce(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestEnrollUsesTheCachedNonceWithoutABootstrap(t *testing.T) {
	ps := newProofServer(t, func(n int, _ *deviceproof.Proof, w http.ResponseWriter) {
		switch n {
		case 1:
			answer(w, 401, protocol.ErrUseDeviceNonce, "N-1")
		case 2:
			answer(w, 403, protocol.ErrDeviceNotApproved, "N-2")
		default:
			ok(w, "N-3")
		}
	})
	c := ps.client(newTestKey(t))
	if err := enroll(t, c); err == nil {
		t.Fatal("second request should be device_not_approved")
	}
	if err := enroll(t, c); err != nil {
		t.Fatal(err)
	}
	if len(ps.proofs) != 3 {
		t.Fatalf("requests = %d, want 3", len(ps.proofs))
	}
	third, err := deviceproof.Parse(ps.raw[2])
	if err != nil || third.Claims.Nonce != "N-2" {
		t.Fatalf("third proof: %v %+v", err, third)
	}
}

func TestEnrollRetriesOnceWhenACachedNonceIsStale(t *testing.T) {
	ps := newProofServer(t, func(n int, _ *deviceproof.Proof, w http.ResponseWriter) {
		switch n {
		case 1:
			answer(w, 403, protocol.ErrDeviceNotApproved, "OLD")
		case 2:
			answer(w, 401, protocol.ErrUseDeviceNonce, "NEW")
		default:
			ok(w, "")
		}
	})
	c := ps.client(newTestKey(t))
	_ = enroll(t, c)
	if err := enroll(t, c); err != nil {
		t.Fatal(err)
	}
	last, err := deviceproof.Parse(ps.raw[2])
	if err != nil || last.Claims.Nonce != "NEW" {
		t.Fatalf("last proof: %v %+v", err, last)
	}
}

func TestEnrollWithoutADeviceKeySendsNoProof(t *testing.T) {
	ps := newProofServer(t, func(_ int, _ *deviceproof.Proof, w http.ResponseWriter) { ok(w, "") })
	c := ps.client(nil)
	pair, err := wgkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Enroll(context.Background(), "t", pair.Public, protocol.DeviceInfo{}, "")
	if err != nil || resp == nil || resp.AssignedIP != "10.0.0.2/32" {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
	if ps.raw[0] != "" {
		t.Fatalf("proof sent without a device key: %q", ps.raw[0])
	}
}

func TestEnrollOtherErrorsAreNotRetried(t *testing.T) {
	for _, code := range []string{
		protocol.ErrDeviceProofRequired, protocol.ErrDeviceNotApproved, protocol.ErrDeviceRevoked,
		protocol.ErrDeviceNotForIdentity, protocol.ErrDeviceProtMismatch,
	} {
		ps := newProofServer(t, func(_ int, _ *deviceproof.Proof, w http.ResponseWriter) {
			answer(w, 403, code, "N")
		})
		err := enroll(t, ps.client(newTestKey(t)))
		var se *ServerError
		if !errors.As(err, &se) || se.Code != code || len(ps.proofs) != 1 {
			t.Errorf("%s: err=%v requests=%d", code, err, len(ps.proofs))
		}
	}
	// A 401 with another code is not a nonce request either.
	ps := newProofServer(t, func(_ int, _ *deviceproof.Proof, w http.ResponseWriter) {
		answer(w, 401, "invalid_token", "N")
	})
	_ = enroll(t, ps.client(newTestKey(t)))
	if len(ps.proofs) != 1 {
		t.Fatalf("requests = %d, want 1", len(ps.proofs))
	}
}

func TestBackoff(t *testing.T) {
	cases := []struct {
		err  error
		want time.Duration
		ok   bool
	}{
		{&ServerError{Code: protocol.ErrDeviceNotApproved}, 30 * time.Second, true},
		{&ServerError{Code: protocol.ErrTooManyPending}, time.Minute, true},
		{&ServerError{Code: protocol.ErrDeviceListUnavailable}, 10 * time.Second, true},
		{&ServerError{Code: protocol.ErrTooManyPending, RetryAfter: 7 * time.Second}, 7 * time.Second, true},
		{&ServerError{Code: protocol.ErrTooManyDevices, RetryAfter: 7 * time.Second}, 0, false},
		{&ServerError{Code: protocol.ErrDeviceRevoked}, 0, false},
		{&ServerError{Code: protocol.ErrDeviceNotForIdentity}, 0, false},
		{&ServerError{Code: protocol.ErrDeviceProtMismatch}, 0, false},
		{errors.New("plain"), 0, false},
		{nil, 0, false},
	}
	for _, c := range cases {
		got, ok := Backoff(c.err)
		if got != c.want || ok != c.ok {
			t.Errorf("Backoff(%v) = %v,%v want %v,%v", c.err, got, ok, c.want, c.ok)
		}
	}
	wrapped := errors.Join(errors.New("x"), &ServerError{Code: protocol.ErrTooManyPending})
	if d, ok := Backoff(wrapped); !ok || d != time.Minute {
		t.Errorf("wrapped: %v %v", d, ok)
	}
}

func TestParseRetryAfter(t *testing.T) {
	cases := map[string]time.Duration{
		"":                       0,
		"0":                      0,
		"5":                      5 * time.Second,
		" 5 ":                    5 * time.Second,
		"-5":                     0,
		"1.5":                    0,
		"Wed, 21 Oct 2026 07:28": 0,
		"3600":                   time.Hour,
		"3601":                   MaxBackoff,
		"99999999999999":         MaxBackoff, // beyond uint32: still the cap, not the default
	}
	for in, want := range cases {
		if got := parseRetryAfter(in); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestServerErrorCarriesRetryAfter(t *testing.T) {
	ps := newProofServer(t, func(_ int, _ *deviceproof.Proof, w http.ResponseWriter) {
		w.Header().Set("Retry-After", "42")
		answer(w, 429, protocol.ErrTooManyPending, "")
	})
	err := enroll(t, ps.client(newTestKey(t)))
	if d, ok := Backoff(err); !ok || d != 42*time.Second {
		t.Fatalf("Backoff = %v %v, err %v", d, ok, err)
	}
}
