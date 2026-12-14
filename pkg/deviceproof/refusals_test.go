package deviceproof

import (
	"bytes"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
)

// These tests assert WHICH refusal fires, by its message or its cause, not
// only that some error comes back: a guard that is deleted must change the
// answer, not merely the path to the same "refused".

var errBoom = errors.New("boom")

func wantErr(t *testing.T, name string, err error, sub string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want an error containing %q", name, sub)
		return
	}
	if !strings.Contains(err.Error(), sub) {
		t.Errorf("%s: error %q does not contain %q", name, err, sub)
	}
}

func enc(s string) string { return b64.EncodeToString([]byte(s)) }

// goodParts returns the three segments of a valid proof, its header JSON and
// its claims JSON.
func goodParts(t *testing.T) (parts []string, hdr, claims string) {
	t.Helper()
	p, _ := build(t)
	parts = strings.Split(p, ".")
	h, _ := b64.DecodeString(parts[0])
	c, _ := b64.DecodeString(parts[1])
	return parts, string(h), string(c)
}

func TestParseNamesItsRefusals(t *testing.T) {
	parts, hdr, claims := goodParts(t)
	h, c, s := parts[0], parts[1], parts[2]
	jwk := hdr[strings.Index(hdr, `"jwk":`)+len(`"jwk":`) : len(hdr)-1]
	typAlg := `"typ":"` + protocol.DeviceProofType + `","alg":"ES256"`
	sig64 := b64.EncodeToString(make([]byte, 64))
	other, _ := build(t)
	otherSig := strings.Split(other, ".")[2]

	for _, tc := range []struct{ name, in, want string }{
		{"too large", strings.Repeat("A", protocol.DeviceProofMaxBytes+1), "too large"},
		{"two segments", "a.b", "three segments"},
		{"empty header", "." + c + "." + s, "header: empty"},
		{"bad header encoding", "!!!." + c + "." + s, "header: illegal base64"},
		{"empty claims", h + ".." + s, "claims: empty"},
		{"bad claims encoding", h + ".!!!." + s, "claims: illegal base64"},
		{"empty signature", h + "." + c + ".", "signature: empty"},
		{"bad signature encoding", h + "." + c + ".!!!", "signature: illegal base64"},
		{"short signature", h + "." + c + "." + b64.EncodeToString(make([]byte, 63)), "64 bytes"},
		{"unknown header member", enc(`{`+typAlg+`,"jwk":`+jwk+`,"kid":"x"}`) + "." + c + "." + sig64, "header: unknown member"},
		{"no jwk", enc(`{`+typAlg+`}`) + "." + c + "." + sig64, "jwk: empty object"},
		{"unknown jwk member", enc(`{`+typAlg+`,"jwk":{"kty":"EC","d":"x"}}`) + "." + c + "." + sig64, "jwk: unknown member"},
		{"rsa key", enc(`{`+typAlg+`,"jwk":{"kty":"RSA"}}`) + "." + c + "." + sig64, "not EC P-256"},
		{"unknown claim", h + "." + enc(`{"htm":"POST","zzz":1}`) + "." + sig64, "claims: unknown member"},
		{"incomplete claims", h + "." + enc(strings.Replace(claims, `"nonce":"bm9uY2U",`, ``, 1)) + "." + sig64, "claims incomplete"},
		{"unknown protection", h + "." + enc(strings.Replace(claims, protocol.ProtectionSecureEnclave, "magic", 1)) + "." + sig64, "unknown protection"},
		{"signature of another proof", h + "." + c + "." + otherSig, "does not verify"},
	} {
		_, err := Parse(tc.in)
		wantErr(t, tc.name, err, tc.want)
	}
}

func TestVerifyNamesItsRefusals(t *testing.T) {
	p, _ := build(t)
	_, err := Verify("garbage", goodExpect())
	wantErr(t, "unparsable", err, "three segments")
	e := goodExpect()
	e.WG = "other"
	_, err = Verify(p, e)
	wantErr(t, "wrong wg", err, "wg differs")
	if got, err := Verify(p, goodExpect()); err != nil || got.Claims.HTM != "POST" {
		t.Fatalf("control: %v", err)
	}
}

func TestStrictObjectNamesItsRefusals(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"empty", "", "empty object"},
		{"blank", " ", "EOF"},
		{"array", `[1]`, "not an object"},
		{"scalar", `1`, "not an object"},
		{"bad member name", `{x:1}`, "invalid character"},
		{"missing value", `{"htm":}`, "looking for beginning of value"},
		{"trailing", `{"htm":"POST"} {}`, "trailing data"},
		{"long unknown member", `{"` + strings.Repeat("k", 40) + `":1}`, strings.Repeat("k", 24) + `..."`},
		{"duplicate", `{"htm":"a","htm":"b"}`, "twice"},
	} {
		var c Claims
		wantErr(t, tc.name, strictObject([]byte(tc.in), claimMembers, &c), tc.want)
	}
	// A name of exactly 24 bytes is quoted whole, without an ellipsis.
	var c Claims
	err := strictObject([]byte(`{"`+strings.Repeat("k", 24)+`":1}`), claimMembers, &c)
	if err == nil || strings.Contains(err.Error(), "...") || !strings.Contains(err.Error(), strings.Repeat("k", 24)) {
		t.Errorf("24-byte name: %v", err)
	}
	// A document cut inside the object ends in io.EOF at the closing brace.
	// A mismatched closing token is refused at the closing brace, by the
	// tokenizer's own message, not as trailing data.
	err = strictObject([]byte(`{"htm":"POST"]`), claimMembers, &c)
	wantErr(t, "wrong closer", err, "invalid character ']'")
	if err != nil && strings.Contains(err.Error(), "trailing") {
		t.Errorf("wrong closer reported as trailing data: %v", err)
	}
	wantErr(t, "bad member value", strictObject([]byte(`{"htm":[1,}`), claimMembers, &c), "invalid character '}'")
	wantErr(t, "value cut off", strictObject([]byte(`{"htm":"PO`), claimMembers, &c), "unexpected EOF")
	wantErr(t, "truncated object", strictObject([]byte(`{"htm":"POST"`), claimMembers, &c), "unexpected end")
}

func TestRawSignatureNamesItsRefusals(t *testing.T) {
	der := func(r, s *big.Int) []byte {
		b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one := big.NewInt(1)
	big257 := new(big.Int).Lsh(one, 256) // 257 bits
	good := der(one, one)
	if _, err := rawSignature(good); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, tc := range []struct {
		name string
		in   []byte
		want string
	}{
		{"garbage", []byte{1, 2, 3}, "not a DER"},
		{"trailing data", append(bytes.Clone(good), 0), "not a DER"},
		{"r zero", der(big.NewInt(0), one), "out of range"},
		{"s zero", der(one, big.NewInt(0)), "out of range"},
		{"r negative", der(big.NewInt(-1), one), "out of range"},
		{"s negative", der(one, big.NewInt(-1)), "out of range"},
		{"r too wide", der(big257, one), "out of range"},
		{"s too wide", der(one, big257), "out of range"},
	} {
		_, err := rawSignature(tc.in)
		wantErr(t, tc.name, err, tc.want)
	}
}

// failingMarshal makes the nth call of marshal fail.
func failingMarshal(t *testing.T, n int) {
	t.Helper()
	old := marshal
	t.Cleanup(func() { marshal = old })
	calls := 0
	marshal = func(v any) ([]byte, error) {
		calls++
		if calls == n {
			return nil, errBoom
		}
		return json.Marshal(v)
	}
}

func TestBuildReportsAMarshalFailure(t *testing.T) {
	for n := 1; n <= 3; n++ {
		failingMarshal(t, n)
		_, err := Build(newKey(t), goodClaims())
		if !errors.Is(err, errBoom) {
			t.Errorf("marshal call %d failing: %v", n, err)
		}
	}
}

type fnSigner struct {
	pub  func() ([]byte, error)
	sign func([]byte) ([]byte, error)
}

func (f fnSigner) Public() ([]byte, error)       { return f.pub() }
func (f fnSigner) Sign(m []byte) ([]byte, error) { return f.sign(m) }

func TestBuildNamesItsRefusals(t *testing.T) {
	k := newKey(t)
	other := newKey(t)
	pt, _ := k.Public()
	good := func() ([]byte, error) { return pt, nil }
	long := goodClaims()
	long.Nonce = strings.Repeat("n", protocol.DeviceProofMaxBytes)
	bad := goodClaims()
	bad.Prot = "magic"

	_, err := Build(k, Claims{})
	wantErr(t, "incomplete", err, "claims incomplete")
	// Incomplete claims are refused BEFORE the backend is asked anything.
	asked := false
	spy := fnSigner{
		pub:  func() ([]byte, error) { asked = true; return nil, errBoom },
		sign: func([]byte) ([]byte, error) { asked = true; return nil, errBoom },
	}
	_, err = Build(spy, Claims{})
	if asked || errors.Is(err, errBoom) {
		t.Errorf("incomplete claims reached the backend: asked=%v err=%v", asked, err)
	}
	_, err = Build(k, bad)
	wantErr(t, "protection", err, "unknown protection")
	_, err = Build(k, long)
	wantErr(t, "too long", err, "larger than the limit")

	_, err = Build(fnSigner{pub: func() ([]byte, error) { return nil, errBoom }, sign: k.Sign}, goodClaims())
	if !errors.Is(err, errBoom) {
		t.Errorf("public key failure: %v", err)
	}
	_, err = Build(fnSigner{pub: func() ([]byte, error) { return []byte{4, 1}, nil }, sign: k.Sign}, goodClaims())
	wantErr(t, "short point", err, "not an uncompressed")
	_, err = Build(fnSigner{pub: good, sign: func([]byte) ([]byte, error) { return nil, errBoom }}, goodClaims())
	if !errors.Is(err, errBoom) {
		t.Errorf("sign failure: %v", err)
	}
	_, err = Build(fnSigner{pub: good, sign: func([]byte) ([]byte, error) { return []byte{1}, nil }}, goodClaims())
	wantErr(t, "not DER", err, "not a DER")
	_, err = Build(fnSigner{pub: good, sign: other.Sign}, goodClaims())
	wantErr(t, "another key signs", err, "does not verify")
}

func TestJWKNamesItsRefusals(t *testing.T) {
	k := newKey(t)
	pt, _ := k.Public()
	jwk, err := NewJWK(pt)
	if err != nil {
		t.Fatal(err)
	}
	withX := func(x string) JWK { j := jwk; j.X = x; return j }
	withY := func(y string) JWK { j := jwk; j.Y = y; return j }
	offCurve := b64.EncodeToString(bytes.Repeat([]byte{1}, 32))
	for _, tc := range []struct {
		name string
		j    JWK
		want string
	}{
		{"x short", withX("AAAA"), "x: want 43"},
		{"y short", withY("AAAA"), "y: want 43"},
		{"x too long", withX(jwk.X + "A"), "x: want 43"},
		{"x bad alphabet", withX(strings.Repeat("!", 43)), "x: illegal base64"},
		{"y bad alphabet", withY(strings.Repeat("!", 43)), "y: illegal base64"},
		{"x with a newline", withX(strings.Repeat("A", 42) + "\n"), "x: not canonical"},
		{"off the curve", JWK{Kty: "EC", Crv: "P-256", X: offCurve, Y: offCurve}, "not on the P-256 curve"},
		{"wrong curve", func() JWK { j := jwk; j.Crv = "P-384"; return j }(), "not EC P-256"},
	} {
		_, err := tc.j.Point()
		wantErr(t, tc.name, err, tc.want)
	}
	if _, err := NewJWK(pt[:64]); err == nil {
		t.Error("NewJWK accepted a short point")
	}
}

func TestParsePointNamesItsRefusals(t *testing.T) {
	k := newKey(t)
	pt, _ := k.Public()
	prefix := bytes.Clone(pt)
	prefix[0] = 2
	offCurve := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)
	_, err := ParsePoint(pt[:64])
	wantErr(t, "short", err, "not an uncompressed")
	_, err = ParsePoint(prefix)
	wantErr(t, "compressed prefix", err, "not an uncompressed")
	_, err = ParsePoint(offCurve)
	wantErr(t, "off curve", err, "not on the P-256 curve")
}

func TestFingerprintFormsRefuseAShortPoint(t *testing.T) {
	k := newKey(t)
	pt, _ := k.Public()
	if _, err := FingerprintHex(pt[:64]); err == nil {
		t.Error("FingerprintHex accepted a short point")
	}
	if _, err := ShortFingerprint(pt[:64]); err == nil {
		t.Error("ShortFingerprint accepted a short point")
	}
	if _, err := Fingerprint(pt[:64]); err == nil {
		t.Error("Fingerprint accepted a short point")
	}
	wrongPrefix := bytes.Clone(pt)
	wrongPrefix[0] = 3
	if _, err := Fingerprint(wrongPrefix); err == nil {
		t.Error("Fingerprint accepted a compressed prefix")
	}
	fp, short, err := Identity(pt)
	if err != nil {
		t.Fatal(err)
	}
	wantHex, _ := FingerprintHex(pt)
	wantShort, _ := ShortFingerprint(pt)
	if fp != wantHex || short != wantShort {
		t.Errorf("Identity = %s %s, want %s %s", fp, short, wantHex, wantShort)
	}
	sum := sha256.Sum256(pt)
	if fp != strings.ToLower(fp) || len(fp) != 64 || fp[:2] != strings.ToLower(hexByte(sum[0])) {
		t.Errorf("fingerprint form: %s", fp)
	}
	offCurve := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)
	if _, _, err := Identity(offCurve); err == nil {
		t.Error("Identity accepted an off-curve point")
	}
}

func hexByte(b byte) string {
	const d = "0123456789abcdef"
	return string([]byte{d[b>>4], d[b&15]})
}
