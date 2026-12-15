// Package deviceproof builds and verifies the proof of possession of a machine
// key that a client sends, in the Claimward-Device-Proof header, when it
// enrolls with a server that only admits approved machines.
//
// The proof is a compact JWS (RFC 7515) signed with ES256 by a P-256 key that
// never leaves the machine's key hardware. Its shape follows DPoP (RFC 9449
// §4.2), adapted and not conformant: a "wg" claim binds the WireGuard key, a
// server nonce replaces the "jti" cache. The full design is
// docs/design/device-approval.md in claimward-vpn-server.
//
// Verify is a parser of attacker-controlled input: it bounds the size before
// anything else, accepts one exact shape, refuses unknown, duplicated or
// differently-cased members, and does its signature work last.
package deviceproof

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
)

// IATSkew is how far from the verifier's clock a proof's "iat" may be.
const IATSkew = 60 * time.Second

// Signer is the machine key as the proof needs it: the 65-byte uncompressed
// public point, and an ECDSA signature over SHA-256(message) in ASN.1 DER.
// pkg/machinekey.Key satisfies it.
type Signer interface {
	Public() ([]byte, error)
	Sign(message []byte) ([]byte, error)
}

// Claims are the claims of a proof. Every one is required; "att" is reserved
// for a future attestation statement and must be absent in this version.
type Claims struct {
	// HTM and HTU are the HTTP method and the target URI without query.
	HTM string `json:"htm"`
	HTU string `json:"htu"`
	// IAT is the creation time, Unix seconds.
	IAT int64 `json:"iat"`
	// Nonce is the server nonce, as the server sent it. It is empty only in a
	// bootstrap proof (BuildBootstrap), which then carries no "nonce" member.
	Nonce string `json:"nonce,omitempty"`
	// WG is the WireGuard public key of the enrollment, as in the body.
	WG string `json:"wg"`
	// ATH is base64url(SHA-256(bearer token)); see Ath.
	ATH string `json:"ath"`
	// Prot is protocol.ProtectionSecureEnclave, ProtectionTPM or ProtectionSoftware.
	Prot string `json:"prot"`
}

var (
	headerMembers = []string{"typ", "alg", "jwk"}
	claimMembers  = []string{"htm", "htu", "iat", "nonce", "wg", "ath", "prot"}
)

type header struct {
	Typ string          `json:"typ"`
	Alg string          `json:"alg"`
	JWK json.RawMessage `json:"jwk"`
}

// marshal is json.Marshal; a variable so a test can force its failure path.
var marshal = json.Marshal

// Ath is the "ath" claim for a bearer token.
func Ath(bearer string) string {
	h := sha256.Sum256([]byte(bearer))
	return b64.EncodeToString(h[:])
}

// ValidProtection reports whether p is a protection class a proof may declare.
func ValidProtection(p string) bool {
	switch p {
	case protocol.ProtectionSecureEnclave, protocol.ProtectionTPM, protocol.ProtectionSoftware:
		return true
	}
	return false
}

// Build signs claims with the machine key s and returns the compact JWS to put
// in HeaderDeviceProof. It refuses incomplete claims and verifies its own
// signature before returning, so a faulty key backend cannot emit a proof the
// server would only reject.
func Build(s Signer, c Claims) (string, error) {
	return buildProof(s, c, false)
}

// BuildBootstrap is Build for the one request that has no server nonce yet
// (design 6.3): c.Nonce must be empty and the proof carries no "nonce" member.
// The server answers it 401 use_device_nonce with a fresh nonce, and the caller
// retries ONCE with Build. It is never a placeholder nonce: a caller that holds
// a nonce must use Build, and a second 401 must not be answered with another
// bootstrap proof.
func BuildBootstrap(s Signer, c Claims) (string, error) {
	if c.Nonce != "" {
		return "", errors.New("deviceproof: a bootstrap proof carries no nonce")
	}
	return buildProof(s, c, true)
}

func buildProof(s Signer, c Claims, bootstrap bool) (string, error) {
	if err := c.complete(bootstrap); err != nil {
		return "", err
	}
	point, err := s.Public()
	if err != nil {
		return "", fmt.Errorf("deviceproof: public key: %w", err)
	}
	jwk, err := NewJWK(point)
	if err != nil {
		return "", err
	}
	jwkJSON, err := marshal(jwk)
	if err != nil {
		return "", err
	}
	hdr, err := marshal(header{Typ: protocol.DeviceProofType, Alg: protocol.DeviceProofAlg, JWK: jwkJSON})
	if err != nil {
		return "", err
	}
	body, err := marshal(c)
	if err != nil {
		return "", err
	}
	signing := b64.EncodeToString(hdr) + "." + b64.EncodeToString(body)
	der, err := s.Sign([]byte(signing))
	if err != nil {
		return "", fmt.Errorf("deviceproof: sign: %w", err)
	}
	sig, err := rawSignature(der)
	if err != nil {
		return "", err
	}
	out := signing + "." + b64.EncodeToString(sig)
	if len(out) > protocol.DeviceProofMaxBytes {
		return "", errors.New("deviceproof: proof larger than the limit")
	}
	if _, err := parse(out, bootstrap); err != nil {
		return "", fmt.Errorf("deviceproof: the key's signature does not verify: %w", err)
	}
	return out, nil
}

// complete reports a missing claim. A bootstrap proof is the only one allowed
// to lack the nonce.
func (c Claims) complete(bootstrap bool) error {
	switch {
	case c.HTM == "", c.HTU == "", c.Nonce == "" && !bootstrap, c.WG == "", c.ATH == "", c.IAT <= 0:
		return errors.New("deviceproof: claims incomplete")
	case !ValidProtection(c.Prot):
		return errors.New("deviceproof: unknown protection class")
	}
	return nil
}

// Proof is a proof whose structure and signature were verified. Its claims have
// NOT been compared with a request: call Check.
type Proof struct {
	// Point is the machine public key, 65 bytes, on the curve.
	Point []byte
	// Claims as signed.
	Claims Claims
}

// Fingerprint is the machine key's fingerprint.
func (p *Proof) Fingerprint() [32]byte {
	f, _ := Fingerprint(p.Point)
	return f
}

// Parse verifies the structure and the signature of a compact JWS. The
// signature is checked against the key the proof itself carries: that proves
// possession, not approval, so the caller must look the fingerprint up in its
// list, and Check the claims against the request.
func Parse(compact string) (*Proof, error) {
	return parse(compact, false)
}

// ParseBootstrap is Parse for a proof that may carry no nonce (see
// BuildBootstrap): a server uses it to recognise the first request of a client
// and answer 401 use_device_nonce. The caller must test Claims.Nonce == "" and
// never admit such a proof as an enrollment.
func ParseBootstrap(compact string) (*Proof, error) {
	return parse(compact, true)
}

func parse(compact string, bootstrap bool) (*Proof, error) {
	if len(compact) > protocol.DeviceProofMaxBytes {
		return nil, errors.New("deviceproof: proof too large")
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, errors.New("deviceproof: want three segments")
	}
	hdrJSON, err := segment(parts[0])
	if err != nil {
		return nil, fmt.Errorf("deviceproof: header: %w", err)
	}
	claimJSON, err := segment(parts[1])
	if err != nil {
		return nil, fmt.Errorf("deviceproof: claims: %w", err)
	}
	sig, err := segment(parts[2])
	if err != nil {
		return nil, fmt.Errorf("deviceproof: signature: %w", err)
	}
	if len(sig) != 64 {
		return nil, errors.New("deviceproof: signature is not 64 bytes")
	}

	var h header
	if err := strictObject(hdrJSON, headerMembers, &h); err != nil {
		return nil, fmt.Errorf("deviceproof: header: %w", err)
	}
	if h.Typ != protocol.DeviceProofType {
		return nil, errors.New("deviceproof: wrong typ")
	}
	if h.Alg != protocol.DeviceProofAlg {
		return nil, errors.New("deviceproof: wrong alg")
	}
	var jwk JWK
	if err := strictObject(h.JWK, jwkMembers, &jwk); err != nil {
		return nil, fmt.Errorf("deviceproof: jwk: %w", err)
	}
	point, pub, err := jwk.key()
	if err != nil {
		return nil, err
	}
	var c Claims
	if err := strictObject(claimJSON, claimMembers, &c); err != nil {
		return nil, fmt.Errorf("deviceproof: claims: %w", err)
	}
	if err := c.complete(bootstrap); err != nil {
		return nil, err
	}

	// Signature work last.
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, errors.New("deviceproof: signature does not verify")
	}
	return &Proof{Point: point, Claims: c}, nil
}

// Expect is what the verifier knows of the request a proof must belong to.
type Expect struct {
	// Method and URL are the request's method and its URL without query, as the
	// server composes it from its own configured origin.
	Method, URL string
	// WG is the WireGuard public key of the request body.
	WG string
	// Bearer is the bearer token presented with the request.
	Bearer string
	// Now is the verifier's clock.
	Now time.Time
}

// Check compares the claims with the request: method, URL, WireGuard key,
// bearer hash and time. The nonce and the protection class are the caller's
// (the nonce is its own HMAC, the class is the list entry's).
func (p *Proof) Check(e Expect) error {
	c := p.Claims
	// Both sides are compared in normalised form (design 4.2): a client may
	// send its configured URL as is.
	claimed, err := NormalizeHTU(c.HTU)
	if err != nil {
		return err
	}
	want, err := NormalizeHTU(e.URL)
	if err != nil {
		return err
	}
	switch {
	case c.HTM != e.Method:
		return errors.New("deviceproof: htm differs from the request")
	case claimed != want:
		return errors.New("deviceproof: htu differs from the request")
	case c.WG != e.WG:
		return errors.New("deviceproof: wg differs from the request body")
	case subtle.ConstantTimeCompare([]byte(c.ATH), []byte(Ath(e.Bearer))) != 1:
		return errors.New("deviceproof: ath differs from the bearer token")
	}
	d := e.Now.Sub(time.Unix(c.IAT, 0))
	if d > IATSkew || d < -IATSkew {
		return errors.New("deviceproof: iat is out of the accepted window")
	}
	return nil
}

// Verify is Parse then Check.
func Verify(compact string, e Expect) (*Proof, error) {
	p, err := Parse(compact)
	if err != nil {
		return nil, err
	}
	if err := p.Check(e); err != nil {
		return nil, err
	}
	return p, nil
}

// segment decodes one canonical unpadded base64url segment of a compact JWS.
func segment(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	b, err := b64.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if b64.EncodeToString(b) != s {
		return nil, errors.New("not canonical base64url")
	}
	return b, nil
}

// strictObject decodes b, which must be ONE JSON object whose members are
// exactly among allowed (byte-for-byte: no case folding), each at most once,
// into dst, with no trailing data. A member of allowed may be absent; the
// caller checks that it is not required.
func strictObject(b []byte, allowed []string, dst any) error {
	if len(b) == 0 {
		return errors.New("empty object")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("not an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		// The decoder yields only strings in a member-name position; a
		// non-string would be "" here and is refused as an unknown member.
		key, _ := kt.(string)
		if !contains(allowed, key) {
			return fmt.Errorf("unknown member %q", truncate(key))
		}
		if seen[key] {
			return fmt.Errorf("member %q twice", key)
		}
		seen[key] = true
		// Skip the value without interpreting it (a nested object is the
		// caller's: it is decoded again by its own strictObject).
		// Decoding into RawMessage fails only on a syntax or read error, and
		// the decoder keeps that error: More() then reports false and the
		// closing-token read below returns it.
		var skip json.RawMessage
		_ = dec.Decode(&skip)
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func truncate(s string) string {
	if len(s) > 24 {
		return s[:24] + "..."
	}
	return s
}

// rawSignature converts an ASN.1 DER ECDSA signature to the 64-byte r||s of
// JWS ES256 (RFC 7518 §3.4). It refuses trailing data and values out of range.
func rawSignature(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("deviceproof: signature is not a DER ECDSA signature")
	}
	if sig.R == nil || sig.S == nil || sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
		return nil, errors.New("deviceproof: signature value out of range")
	}
	out := make([]byte, 64)
	sig.R.FillBytes(out[:32])
	sig.S.FillBytes(out[32:])
	return out, nil
}
