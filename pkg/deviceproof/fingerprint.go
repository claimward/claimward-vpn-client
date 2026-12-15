package deviceproof

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"
)

// PointSize is the size of an uncompressed P-256 point: 0x04 || X || Y.
const PointSize = 65

// shortPrefix and the group layout of the short form.
const (
	shortPrefix = "CW-"
	shortGroups = 4
	shortGroup  = 5
)

// Fingerprint is SHA-256 of the 65-byte uncompressed point: the identity of a
// machine key in the approved list. It returns an error when point is not
// PointSize bytes starting with 0x04; it does not check that the point is on
// the curve (ParsePoint does).
func Fingerprint(point []byte) ([32]byte, error) {
	if len(point) != PointSize || point[0] != 0x04 {
		return [32]byte{}, errors.New("deviceproof: not an uncompressed P-256 point")
	}
	return sha256.Sum256(point), nil
}

// FingerprintHex is Fingerprint in 64 lower-case hex digits, the form lists and
// logs carry.
func FingerprintHex(point []byte) (string, error) {
	f, err := Fingerprint(point)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(f[:]), nil
}

// ShortFingerprint is the form humans compare: the first 100 bits of the
// fingerprint in base32 (RFC 4648 alphabet, upper case), in four groups of
// five characters, prefixed, e.g. "CW-K7QF2-XM4TB-3HLAZ-P6RDQ". Forging a key
// that matches a given short form costs about 2^100 key generations.
func ShortFingerprint(point []byte) (string, error) {
	f, err := Fingerprint(point)
	if err != nil {
		return "", err
	}
	return shortOf(f), nil
}

// shortOf is the short form of a fingerprint.
func shortOf(f [32]byte) string {
	// 13 bytes = 104 bits give 21 characters; 20 of them are the first 100 bits.
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(f[:13])[:shortGroups*shortGroup]
	var b strings.Builder
	b.WriteString("CW")
	for i := 0; i < shortGroups; i++ {
		b.WriteByte('-')
		b.WriteString(s[i*shortGroup : (i+1)*shortGroup])
	}
	return b.String()
}

// Identity validates point (on the curve, uncompressed) and returns its
// fingerprint in hex and in the short form, in one step.
func Identity(point []byte) (fingerprint, short string, err error) {
	if _, err := ParsePoint(point); err != nil {
		return "", "", err
	}
	f := sha256.Sum256(point)
	return hex.EncodeToString(f[:]), shortOf(f), nil
}

// NormalizeShort returns the canonical short form of what a person typed: any
// case, with or without the "CW" prefix, with or without dashes and spaces. It
// refuses anything that is not 20 characters of the base32 alphabet.
func NormalizeShort(s string) (string, error) {
	t := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
	if len(t) == shortGroups*shortGroup+2 && strings.HasPrefix(t, "CW") {
		t = t[2:]
	}
	if len(t) != shortGroups*shortGroup {
		return "", errors.New("deviceproof: a short fingerprint is 20 characters")
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
			return "", errors.New("deviceproof: a short fingerprint uses A-Z and 2-7 only")
		}
	}
	var b strings.Builder
	b.WriteString("CW")
	for i := 0; i < shortGroups; i++ {
		b.WriteByte('-')
		b.WriteString(t[i*shortGroup : (i+1)*shortGroup])
	}
	return b.String(), nil
}
