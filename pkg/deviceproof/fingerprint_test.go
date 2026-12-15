package deviceproof

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

// The P-256 base point (FIPS 186-4 D.1.2.3), a known uncompressed point.
const generatorHex = "04" +
	"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
	"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"

func generator(t testing.TB) []byte {
	t.Helper()
	b, err := hex.DecodeString(generatorHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFingerprintOfTheGenerator(t *testing.T) {
	g := generator(t)
	want := sha256.Sum256(g)
	got, err := FingerprintHex(g)
	if err != nil {
		t.Fatal(err)
	}
	if got != hex.EncodeToString(want[:]) {
		t.Errorf("fingerprint %s", got)
	}
	if len(got) != 64 || got != strings.ToLower(got) {
		t.Errorf("not 64 lower-case hex: %s", got)
	}
}

// TestShortFormBitByBit derives the short form a second way: the fingerprint as
// a 256-bit integer, its top 100 bits cut into twenty 5-bit values, each looked
// up in the RFC 4648 alphabet.
func TestShortFormBitByBit(t *testing.T) {
	g := generator(t)
	f := sha256.Sum256(g)
	n := new(big.Int).SetBytes(f[:])
	top := new(big.Int).Rsh(n, 256-100)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	chars := make([]byte, 20)
	for i := 19; i >= 0; i-- {
		chars[i] = alphabet[new(big.Int).And(top, big.NewInt(31)).Int64()]
		top.Rsh(top, 5)
	}
	want := "CW-" + string(chars[0:5]) + "-" + string(chars[5:10]) + "-" + string(chars[10:15]) + "-" + string(chars[15:20])
	got, err := ShortFingerprint(g)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("short form %s, want %s", got, want)
	}
	if len(got) != 3+20+3 {
		t.Errorf("length %d", len(got))
	}
}

func TestNormalizeShort(t *testing.T) {
	g := generator(t)
	short, _ := ShortFingerprint(g)
	body := strings.ReplaceAll(strings.TrimPrefix(short, "CW-"), "-", "")
	for _, in := range []string{
		short, strings.ToLower(short), body, strings.ToLower(body),
		"CW" + body, strings.ReplaceAll(short, "-", " "), " " + short + " ",
	} {
		got, err := NormalizeShort(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
		} else if got != short {
			t.Errorf("%q -> %q, want %q", in, got, short)
		}
	}
	for _, in := range []string{"", "CW-", short[:len(short)-1], short + "A", "CW-AAAAA-AAAAA-AAAAA-AAAA1", "CW-AAAAA-AAAAA-AAAAA-AAAA0", "CW-AAAAA-AAAAA-AAAAA-AAAA8", "CW-AAAAA-AAAAA-AAAAA-AAAAÉ"} {
		if _, err := NormalizeShort(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	// A body that itself starts with "CW" and has no prefix is not truncated.
	if got, err := NormalizeShort("CWAAAAAAAAAAAAAAAAAA"); err != nil || got != "CW-CWAAA-AAAAA-AAAAA-AAAAA" {
		t.Errorf("CW-led body: %q %v", got, err)
	}
}

func TestFingerprintRefusesBadPoints(t *testing.T) {
	g := generator(t)
	for name, p := range map[string][]byte{
		"nil": nil, "short": g[:64], "long": append(append([]byte{}, g...), 0), "compressed tag": append([]byte{2}, g[1:]...),
	} {
		if _, err := Fingerprint(p); err == nil {
			t.Errorf("%s: fingerprint of a bad point", name)
		}
		if _, err := ShortFingerprint(p); err == nil {
			t.Errorf("%s: short fingerprint of a bad point", name)
		}
	}
}

func TestParsePoint(t *testing.T) {
	g := generator(t)
	if _, err := ParsePoint(g); err != nil {
		t.Fatalf("generator: %v", err)
	}
	off := append([]byte{}, g...)
	off[64] ^= 1
	if _, err := ParsePoint(off); err == nil {
		t.Error("off-curve point accepted")
	}
	inf := make([]byte, PointSize)
	inf[0] = 4
	if _, err := ParsePoint(inf); err == nil {
		t.Error("(0,0) accepted")
	}
}

func TestJWKRoundTrip(t *testing.T) {
	g := generator(t)
	j, err := NewJWK(g)
	if err != nil {
		t.Fatal(err)
	}
	if j.Kty != "EC" || j.Crv != "P-256" {
		t.Errorf("%+v", j)
	}
	back, err := j.Point()
	if err != nil || string(back) != string(g) {
		t.Errorf("round trip: %x %v", back, err)
	}
	if _, err := NewJWK(g[:10]); err == nil {
		t.Error("NewJWK of a short point")
	}
}
