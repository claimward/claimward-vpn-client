package deviceproof

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/protocol"
)

func bootstrapClaims() Claims {
	c := goodClaims()
	c.Nonce = ""
	return c
}

func TestBootstrapProofCarriesNoNonceMember(t *testing.T) {
	k := newKey(t)
	p, err := BuildBootstrap(k, bootstrapClaims())
	if err != nil {
		t.Fatal(err)
	}
	body, err := segment(strings.Split(p, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["nonce"]; ok {
		t.Fatalf("a bootstrap proof has a nonce member: %s", body)
	}
	got, err := ParseBootstrap(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Claims.Nonce != "" {
		t.Fatalf("nonce %q", got.Claims.Nonce)
	}
	if err := got.Check(goodExpect()); err != nil {
		t.Fatalf("a bootstrap proof still binds the request: %v", err)
	}
}

func TestBootstrapProofIsNotAnOrdinaryProof(t *testing.T) {
	p, err := BuildBootstrap(newKey(t), bootstrapClaims())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(p); err == nil {
		t.Fatal("Parse admitted a proof without a nonce")
	}
	if _, err := Verify(p, goodExpect()); err == nil {
		t.Fatal("Verify admitted a proof without a nonce")
	}
}

func TestBuildBootstrapRefusesANonce(t *testing.T) {
	if _, err := BuildBootstrap(newKey(t), goodClaims()); err == nil {
		t.Fatal("a bootstrap proof was built with a nonce")
	}
}

func TestBuildBootstrapStillRefusesOtherIncompleteClaims(t *testing.T) {
	k := newKey(t)
	for name, mut := range map[string]func(*Claims){
		"htm": func(c *Claims) { c.HTM = "" }, "htu": func(c *Claims) { c.HTU = "" },
		"wg": func(c *Claims) { c.WG = "" }, "ath": func(c *Claims) { c.ATH = "" },
		"iat": func(c *Claims) { c.IAT = 0 }, "prot": func(c *Claims) { c.Prot = "" },
	} {
		c := bootstrapClaims()
		mut(&c)
		if _, err := BuildBootstrap(k, c); err == nil {
			t.Errorf("%s: built", name)
		}
	}
}

func TestParseBootstrapAcceptsAnEmptyNonceAndANonce(t *testing.T) {
	k := newKey(t)
	empty := forge(t, k, header0(mustJWK(t, k)), map[string]any{
		"htm": "POST", "htu": goodClaims().HTU, "iat": now.Unix(), "nonce": "",
		"wg": "wgpub=", "ath": Ath("bearer-token"), "prot": goodClaims().Prot,
	})
	if _, err := ParseBootstrap(empty); err != nil {
		t.Errorf("empty nonce member: %v", err)
	}
	if _, err := Parse(empty); err == nil {
		t.Error("Parse admitted an empty nonce member")
	}
	full, _ := build(t)
	if _, err := ParseBootstrap(full); err != nil {
		t.Errorf("ParseBootstrap refused an ordinary proof: %v", err)
	}
}

func FuzzParseBootstrap(f *testing.F) {
	k := newKey(f)
	boot, err := BuildBootstrap(k, bootstrapClaims())
	if err != nil {
		f.Fatal(err)
	}
	valid, _ := build(f)
	f.Add(boot)
	f.Add(valid)
	f.Add("")
	f.Add("..")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParseBootstrap(s)
		if err != nil {
			return
		}
		if _, err := ParsePoint(p.Point); err != nil {
			t.Fatalf("accepted a bad point: %v", err)
		}
		if len(s) > protocol.DeviceProofMaxBytes {
			t.Fatal("accepted an oversize proof")
		}
		// Parse and ParseBootstrap agree except on an empty nonce.
		_, ordinary := Parse(s)
		if (p.Claims.Nonce == "") == (ordinary == nil) {
			t.Fatalf("Parse and ParseBootstrap disagree on nonce %q (ordinary err %v)", p.Claims.Nonce, ordinary)
		}
	})
}

func mustJWK(t *testing.T, k *testKey) JWK {
	t.Helper()
	pt, _ := k.Public()
	j, err := NewJWK(pt)
	if err != nil {
		t.Fatal(err)
	}
	return j
}
