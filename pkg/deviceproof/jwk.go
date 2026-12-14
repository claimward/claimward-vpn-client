package deviceproof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
)

// JWK is a P-256 public key as a JSON Web Key (RFC 7517), with the members a
// device proof and an approved list allow: kty, crv, x and y, nothing else.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

var jwkMembers = []string{"kty", "crv", "x", "y"}

var b64 = base64.RawURLEncoding

// NewJWK is the JWK of a 65-byte uncompressed point. The point is validated.
func NewJWK(point []byte) (JWK, error) {
	if _, err := ParsePoint(point); err != nil {
		return JWK{}, err
	}
	return JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(point[1:33]), Y: b64.EncodeToString(point[33:])}, nil
}

// Point returns the 65-byte uncompressed point of j. It refuses another key
// type or curve, a coordinate that is not exactly 32 bytes of canonical
// unpadded base64url, and a point that is not on the curve.
func (j JWK) Point() ([]byte, error) {
	point, _, err := j.key()
	return point, err
}

// key is Point plus the parsed public key, so a caller that verifies a
// signature parses the point once.
func (j JWK) key() ([]byte, *ecdsa.PublicKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return nil, nil, errors.New("deviceproof: key is not EC P-256")
	}
	x, err := coordinate(j.X)
	if err != nil {
		return nil, nil, fmt.Errorf("deviceproof: x: %w", err)
	}
	y, err := coordinate(j.Y)
	if err != nil {
		return nil, nil, fmt.Errorf("deviceproof: y: %w", err)
	}
	point := make([]byte, 0, PointSize)
	point = append(point, 0x04)
	point = append(point, x...)
	point = append(point, y...)
	pub, err := ParsePoint(point)
	if err != nil {
		return nil, nil, err
	}
	return point, pub, nil
}

// coordinate decodes 32 bytes of canonical unpadded base64url: re-encoding must
// give the input back, so a key has exactly one spelling.
func coordinate(s string) ([]byte, error) {
	if len(s) != 43 {
		return nil, errors.New("want 43 base64url characters")
	}
	b, err := b64.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 || b64.EncodeToString(b) != s {
		return nil, errors.New("not canonical base64url")
	}
	return b, nil
}

// ParsePoint validates a 65-byte uncompressed point: it must be on the P-256
// curve and not the point at infinity.
func ParsePoint(point []byte) (*ecdsa.PublicKey, error) {
	if len(point) != PointSize || point[0] != 0x04 {
		return nil, errors.New("deviceproof: not an uncompressed P-256 point")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, errors.New("deviceproof: point is not on the P-256 curve")
	}
	return pub, nil
}
