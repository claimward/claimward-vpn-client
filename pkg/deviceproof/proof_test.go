package deviceproof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
)

var updateCorpus = flag.Bool("update-corpus", false, "rewrite testdata/fuzz/FuzzParse")

type testKey struct{ priv *ecdsa.PrivateKey }

func newKey(t testing.TB) *testKey {
	t.Helper()
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testKey{p}
}

func (k *testKey) Public() ([]byte, error) { return k.priv.PublicKey.Bytes() }
func (k *testKey) Sign(m []byte) ([]byte, error) {
	d := sha256.Sum256(m)
	return ecdsa.SignASN1(rand.Reader, k.priv, d[:])
}

var now = time.Unix(1797250000, 0)

func goodClaims() Claims {
	return Claims{
		HTM: "POST", HTU: "https://vpn.example.org/api/v1/enroll", IAT: now.Unix(),
		Nonce: "bm9uY2U", WG: "wgpub=", ATH: Ath("bearer-token"), Prot: protocol.ProtectionSecureEnclave,
	}
}

func goodExpect() Expect {
	return Expect{Method: "POST", URL: "https://vpn.example.org/api/v1/enroll", WG: "wgpub=", Bearer: "bearer-token", Now: now}
}

func build(t testing.TB) (string, *testKey) {
	t.Helper()
	k := newKey(t)
	p, err := Build(k, goodClaims())
	if err != nil {
		t.Fatal(err)
	}
	return p, k
}

func TestRoundTrip(t *testing.T) {
	p, k := build(t)
	if len(p) > protocol.DeviceProofMaxBytes {
		t.Fatalf("proof is %d bytes", len(p))
	}
	got, err := Verify(p, goodExpect())
	if err != nil {
		t.Fatal(err)
	}
	pt, _ := k.Public()
	if string(got.Point) != string(pt) {
		t.Error("point differs from the signing key")
	}
	if got.Claims != goodClaims() {
		t.Errorf("claims %+v", got.Claims)
	}
	if f, _ := Fingerprint(pt); got.Fingerprint() != f {
		t.Error("fingerprint differs")
	}
}

func TestCheckRefusesEachMismatch(t *testing.T) {
	p, _ := build(t)
	cases := map[string]func(*Expect){
		"method": func(e *Expect) { e.Method = "GET" },
		"url":    func(e *Expect) { e.URL = "https://other.example.org/api/v1/enroll" },
		"wg":     func(e *Expect) { e.WG = "other=" },
		"bearer": func(e *Expect) { e.Bearer = "another-token" },
		"old":    func(e *Expect) { e.Now = now.Add(IATSkew + time.Second) },
		"future": func(e *Expect) { e.Now = now.Add(-IATSkew - time.Second) },
	}
	for name, mut := range cases {
		e := goodExpect()
		mut(&e)
		if _, err := Verify(p, e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, d := range []time.Duration{IATSkew, -IATSkew} {
		e := goodExpect()
		e.Now = now.Add(d)
		if _, err := Verify(p, e); err != nil {
			t.Errorf("edge of the window %v: %v", d, err)
		}
	}
}

func TestTamperedProofIsRefused(t *testing.T) {
	p, _ := build(t)
	// Flip each character of the proof to another base64url one: nothing may verify.
	flip := map[byte]byte{}
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
		flip[c] = 'A'
		if c == 'A' {
			flip[c] = 'B'
		}
	}
	for i := 0; i < len(p); i++ {
		if p[i] == '.' {
			continue
		}
		b := []byte(p)
		b[i] = flip[b[i]]
		if _, err := Parse(string(b)); err == nil {
			t.Fatalf("flipped byte %d accepted", i)
		}
	}
}

func TestSubstitutedClaimsKeepOldSignature(t *testing.T) {
	// Same header and signature, claims of another proof: the signature must not cover them.
	p1, _ := build(t)
	k2 := newKey(t)
	c := goodClaims()
	c.WG = "evil="
	p2, _ := Build(k2, c)
	a, b := strings.Split(p1, "."), strings.Split(p2, ".")
	for _, mix := range []string{a[0] + "." + b[1] + "." + a[2], b[0] + "." + a[1] + "." + a[2], a[0] + "." + a[1] + "." + b[2]} {
		if _, err := Parse(mix); err == nil {
			t.Errorf("mixed proof accepted: %.40s", mix)
		}
	}
}

func TestSignatureOfAnotherKeyIsRefused(t *testing.T) {
	// The header names key A, the signature is made by key B.
	a, b := newKey(t), newKey(t)
	pt, _ := a.Public()
	jwk, _ := NewJWK(pt)
	p := forge(t, b, header0(jwk), goodClaims())
	if _, err := Parse(p); err == nil {
		t.Fatal("accepted a signature by a key that is not the one in the header")
	}
}

func header0(jwk JWK) map[string]any {
	return map[string]any{"typ": protocol.DeviceProofType, "alg": protocol.DeviceProofAlg, "jwk": jwk}
}

// forge signs arbitrary header and payload objects with k, as a hostile client could.
func forge(t testing.TB, k *testKey, hdr map[string]any, payload any) string {
	t.Helper()
	h, _ := json.Marshal(hdr)
	c, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return forgeRaw(t, k, h, c)
}

func forgeRaw(t testing.TB, k *testKey, h, c []byte) string {
	t.Helper()
	signing := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	der, _ := k.Sign([]byte(signing))
	raw, err := rawSignature(der)
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + b64.EncodeToString(raw)
}

func TestForgedShapesAreRefused(t *testing.T) {
	k := newKey(t)
	pt, _ := k.Public()
	jwk, _ := NewJWK(pt)
	good := func() map[string]any { return header0(jwk) }
	claimMap := func() map[string]any {
		var m map[string]any
		b, _ := json.Marshal(goodClaims())
		_ = json.Unmarshal(b, &m)
		return m
	}
	// Sanity: the forging helper itself yields an accepted proof.
	if _, err := Parse(forge(t, k, good(), claimMap())); err != nil {
		t.Fatalf("control proof refused: %v", err)
	}
	type hdrCase struct {
		name string
		mut  func(map[string]any)
	}
	for _, c := range []hdrCase{
		{"typ JWT", func(h map[string]any) { h["typ"] = "JWT" }},
		{"typ missing", func(h map[string]any) { delete(h, "typ") }},
		{"alg none", func(h map[string]any) { h["alg"] = "none" }},
		{"alg ES384", func(h map[string]any) { h["alg"] = "ES384" }},
		{"alg HS256", func(h map[string]any) { h["alg"] = "HS256" }},
		{"unknown member", func(h map[string]any) { h["kid"] = "x" }},
		{"crit", func(h map[string]any) { h["crit"] = []string{"x"} }},
		{"jwk missing", func(h map[string]any) { delete(h, "jwk") }},
		{"jwk private d", func(h map[string]any) {
			h["jwk"] = map[string]any{"kty": "EC", "crv": "P-256", "x": jwk.X, "y": jwk.Y, "d": jwk.X}
		}},
		{"jwk wrong curve", func(h map[string]any) { h["jwk"] = map[string]any{"kty": "EC", "crv": "P-384", "x": jwk.X, "y": jwk.Y} }},
		{"jwk wrong kty", func(h map[string]any) {
			h["jwk"] = map[string]any{"kty": "OKP", "crv": "P-256", "x": jwk.X, "y": jwk.Y}
		}},
		{"jwk off curve", func(h map[string]any) { h["jwk"] = map[string]any{"kty": "EC", "crv": "P-256", "x": jwk.X, "y": jwk.X} }},
		{"jwk short x", func(h map[string]any) {
			h["jwk"] = map[string]any{"kty": "EC", "crv": "P-256", "x": jwk.X[:42], "y": jwk.Y}
		}},
		{"jwk padded x", func(h map[string]any) {
			h["jwk"] = map[string]any{"kty": "EC", "crv": "P-256", "x": jwk.X + "=", "y": jwk.Y}
		}},
	} {
		h := good()
		c.mut(h)
		if _, err := Parse(forge(t, k, h, claimMap())); err == nil {
			t.Errorf("header %s: accepted", c.name)
		}
	}
	for _, c := range []hdrCase{
		{"att present", func(m map[string]any) { m["att"] = "x" }},
		{"unknown claim", func(m map[string]any) { m["jti"] = "x" }},
		{"missing nonce", func(m map[string]any) { delete(m, "nonce") }},
		{"missing wg", func(m map[string]any) { delete(m, "wg") }},
		{"missing ath", func(m map[string]any) { delete(m, "ath") }},
		{"missing prot", func(m map[string]any) { delete(m, "prot") }},
		{"empty htu", func(m map[string]any) { m["htu"] = "" }},
		{"iat zero", func(m map[string]any) { m["iat"] = 0 }},
		{"iat negative", func(m map[string]any) { m["iat"] = -1 }},
		{"iat string", func(m map[string]any) { m["iat"] = "1797250000" }},
		{"iat fraction", func(m map[string]any) { m["iat"] = 1.5 }},
		{"bad prot", func(m map[string]any) { m["prot"] = "tee" }},
		{"nonce number", func(m map[string]any) { m["nonce"] = 7 }},
	} {
		m := claimMap()
		c.mut(m)
		if _, err := Parse(forge(t, k, good(), m)); err == nil {
			t.Errorf("claims %s: accepted", c.name)
		}
	}
}

func TestDuplicateAndCaseVariantMembersAreRefused(t *testing.T) {
	k := newKey(t)
	pt, _ := k.Public()
	jwk, _ := NewJWK(pt)
	jj, _ := json.Marshal(jwk)
	hdr := `{"typ":"` + protocol.DeviceProofType + `","alg":"ES256","jwk":` + string(jj) + `}`
	cb, _ := json.Marshal(goodClaims())
	claims := string(cb)
	if _, err := Parse(forgeRaw(t, k, []byte(hdr), []byte(claims))); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, p := range map[string]string{
		"duplicate typ":   forgeRaw(t, k, []byte(`{"typ":"JWT",`+hdr[1:]), []byte(claims)),
		"duplicate alg":   forgeRaw(t, k, []byte(strings.Replace(hdr, `"alg":"ES256"`, `"alg":"ES256","alg":"ES256"`, 1)), []byte(claims)),
		"duplicate claim": forgeRaw(t, k, []byte(hdr), []byte(strings.Replace(claims, `"htm":"POST"`, `"htm":"GET","htm":"POST"`, 1))),
		"case variant":    forgeRaw(t, k, []byte(hdr), []byte(strings.Replace(claims, `"htm"`, `"HTM"`, 1))),
		"trailing":        forgeRaw(t, k, []byte(hdr), []byte(claims+" {}")),
		"array":           forgeRaw(t, k, []byte(hdr), []byte("["+claims+"]")),
		"jwk duplicate":   forgeRaw(t, k, []byte(strings.Replace(hdr, `"kty":"EC"`, `"kty":"EC","kty":"EC"`, 1)), []byte(claims)),
	} {
		if _, err := Parse(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStructureLimits(t *testing.T) {
	p, _ := build(t)
	for name, s := range map[string]string{
		"empty":          "",
		"two segments":   p[:strings.LastIndex(p, ".")],
		"four segments":  p + ".AA",
		"dots only":      "..",
		"padded":         p + "=",
		"oversize":       strings.Repeat("A", protocol.DeviceProofMaxBytes+1),
		"standard b64":   "+" + p[1:],
		"standard slash": "/" + p[1:],
		"newline":        p + "\n",
		"space":          " " + p,
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A short signature, a long one.
	a := strings.Split(p, ".")
	for _, n := range []int{0, 63, 65, 72} {
		if _, err := Parse(a[0] + "." + a[1] + "." + b64.EncodeToString(make([]byte, n))); err == nil {
			t.Errorf("signature of %d bytes accepted", n)
		}
	}
	// r = 0 or s = 0 or r,s >= n must not verify.
	n := elliptic.P256().Params().N
	big32 := func(v *big.Int) []byte { return v.FillBytes(make([]byte, 32)) }
	zero, one := big32(big.NewInt(0)), big32(big.NewInt(1))
	for name, sig := range map[string][]byte{
		"zero r,s": append(append([]byte{}, zero...), zero...),
		"r=n":      append(append([]byte{}, big32(n)...), one...),
		"s=n":      append(append([]byte{}, one...), big32(n)...),
	} {
		if _, err := Parse(a[0] + "." + a[1] + "." + b64.EncodeToString(sig)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestBuildRefusesIncompleteClaims(t *testing.T) {
	k := newKey(t)
	for name, mut := range map[string]func(*Claims){
		"htm": func(c *Claims) { c.HTM = "" }, "htu": func(c *Claims) { c.HTU = "" },
		"nonce": func(c *Claims) { c.Nonce = "" }, "wg": func(c *Claims) { c.WG = "" },
		"ath": func(c *Claims) { c.ATH = "" }, "iat": func(c *Claims) { c.IAT = 0 },
		"prot": func(c *Claims) { c.Prot = "" }, "prot unknown": func(c *Claims) { c.Prot = "x" },
	} {
		c := goodClaims()
		mut(&c)
		if _, err := Build(k, c); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

type badSigner struct {
	*testKey
	sign func([]byte) ([]byte, error)
}

func (b badSigner) Sign(m []byte) ([]byte, error) { return b.sign(m) }

func TestBuildCatchesAFaultyBackend(t *testing.T) {
	k := newKey(t)
	other := newKey(t)
	for name, f := range map[string]func([]byte) ([]byte, error){
		"error":         func([]byte) ([]byte, error) { return nil, fmt.Errorf("enclave locked") },
		"garbage":       func([]byte) ([]byte, error) { return []byte{1, 2, 3}, nil },
		"another key":   other.Sign,
		"signs nothing": func([]byte) ([]byte, error) { return other.Sign(nil) },
	} {
		if _, err := Build(badSigner{k, f}, goodClaims()); err == nil {
			t.Errorf("%s: built a proof", name)
		}
	}
}

func TestPublicKeyErrorsAreRefused(t *testing.T) {
	if _, err := Build(pubErr{}, goodClaims()); err == nil {
		t.Fatal("built with no public key")
	}
	if _, err := Build(shortPub{}, goodClaims()); err == nil {
		t.Fatal("built with a short public key")
	}
}

type pubErr struct{}

func (pubErr) Public() ([]byte, error)     { return nil, fmt.Errorf("no key") }
func (pubErr) Sign([]byte) ([]byte, error) { return nil, nil }

type shortPub struct{}

func (shortPub) Public() ([]byte, error)     { return []byte{4, 1}, nil }
func (shortPub) Sign([]byte) ([]byte, error) { return nil, nil }

func TestAth(t *testing.T) {
	// base64url(SHA-256("abc")) without padding, RFC 4648 §5.
	if got, want := Ath("abc"), "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"; got != want {
		t.Errorf("Ath(abc) = %s, want %s", got, want)
	}
}

// TestFuzzCorpusIsCurrent keeps testdata/fuzz/FuzzParse alive: -update-corpus
// rewrites it with one valid proof and the forged shapes of the tests above.
func TestFuzzCorpusIsCurrent(t *testing.T) {
	dir := filepath.Join("testdata", "fuzz", "FuzzParse")
	if *updateCorpus {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		valid, _ := build(t)
		a := strings.Split(valid, ".")
		seeds := map[string]string{
			"valid":          valid,
			"empty":          "",
			"dots":           "..",
			"two":            a[0] + "." + a[1],
			"four":           valid + ".x",
			"bad-sig":        a[0] + "." + a[1] + "." + b64.EncodeToString(make([]byte, 64)),
			"short-sig":      a[0] + "." + a[1] + ".AA",
			"alg-none":       b64.EncodeToString([]byte(`{"typ":"claimward-device-proof+jwt","alg":"none"}`)) + "." + a[1] + "." + a[2],
			"header-array":   b64.EncodeToString([]byte(`[]`)) + "." + a[1] + "." + a[2],
			"header-dup":     b64.EncodeToString([]byte(`{"typ":"a","typ":"b"}`)) + "." + a[1] + "." + a[2],
			"claims-null":    a[0] + "." + b64.EncodeToString([]byte(`null`)) + "." + a[2],
			"padded-segment": a[0] + "=." + a[1] + "." + a[2],
		}
		for name, s := range seeds {
			body := fmt.Sprintf("go test fuzz v1\nstring(%q)\n", s)
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("the committed corpus is missing: %v (run with -update-corpus)", err)
	}
	if len(ents) < 10 {
		t.Errorf("corpus holds %d files, want at least 10", len(ents))
	}
}

func FuzzParse(f *testing.F) {
	valid, _ := build(f)
	f.Add(valid)
	f.Add("")
	f.Add("..")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := Parse(s)
		if err != nil {
			return
		}
		// Whatever is accepted must be a well-formed machine key and full claims.
		if _, err := ParsePoint(p.Point); err != nil {
			t.Fatalf("accepted a bad point: %v", err)
		}
		if p.Claims.complete(false) != nil {
			t.Fatal("accepted incomplete claims")
		}
		if len(s) > protocol.DeviceProofMaxBytes {
			t.Fatal("accepted an oversize proof")
		}
	})
}
