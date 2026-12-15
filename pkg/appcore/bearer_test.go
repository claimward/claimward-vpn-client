package appcore

import (
	"context"
	"errors"
	"testing"

	"github.com/claimward/claimward-vpn-client/pkg/auth"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-client/pkg/tokenstore"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

// plain is a provider that keeps no keys: GitHub or OIDC.
type plain struct{}

func (plain) Name() string { return "plain" }
func (plain) Login(context.Context, func(auth.DevicePrompt)) (*auth.Token, error) {
	return nil, nil
}

// registrar is a go-authn provider as the app sees one.
type registrar struct {
	plain
	got *auth.Token
	pub string
	err error
}

func (r *registrar) RegisterKey(_ context.Context, tok *auth.Token, pub, device string) (*auth.Token, error) {
	r.got, r.pub = tok, pub
	if r.err != nil {
		return nil, r.err
	}
	return &auth.Token{Value: "token-for-the-server", Refresh: "rotated"}, nil
}

func session(t *testing.T) (*tokenstore.Session, wgkey.Pair) {
	t.Helper()
	pair, err := wgkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return &tokenstore.Session{Bearer: "registry-token", RefreshToken: "first", WGPrivateKey: pair.Private.String()}, pair
}

func TestAPlainProviderEnrollsWithTheSessionsToken(t *testing.T) {
	sess, pair := session(t)
	bearer, changed, err := bearerFor(context.Background(), plain{}, sess, pair.Public.String(), "laptop")
	if err != nil || bearer != "registry-token" || changed {
		t.Errorf("bearer %q, changed %v, err %v", bearer, changed, err)
	}
}

// With go-authn, the device's PUBLIC key is registered first, the server is
// shown the token that returns, and the rotated refresh token is kept.
func TestGoAuthnRegistersThePublicKeyFirst(t *testing.T) {
	sess, pair := session(t)
	r := &registrar{}
	bearer, changed, err := bearerFor(context.Background(), r, sess, pair.Public.String(), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "token-for-the-server" || !changed || sess.RefreshToken != "rotated" {
		t.Errorf("bearer %q, changed %v, refresh %q", bearer, changed, sess.RefreshToken)
	}
	if r.pub != pair.Public.String() || r.pub == sess.WGPrivateKey {
		t.Errorf("registered %q, want the public key %q", r.pub, pair.Public)
	}
	if r.got.Value != "registry-token" || r.got.Refresh != "first" {
		t.Errorf("registered with %+v", r.got)
	}

	// A refusal stops the connection, and the session is left as it was.
	sess2, pair2 := session(t)
	if _, changed, err := bearerFor(context.Background(), &registrar{err: errors.New("this key is registered to somebody else")}, sess2, pair2.Public.String(), "laptop"); err == nil || changed || sess2.RefreshToken != "first" {
		t.Errorf("a refusal: changed %v, err %v, refresh %q", changed, err, sess2.RefreshToken)
	}
	// A session whose device key is not one is refused before anything is
	// registered (deviceKey, which is what hands bearerFor the public key).
	bad := &tokenstore.Session{Bearer: "x", WGPrivateKey: "not a key"}
	c := &Core{}
	if _, _, err := c.deviceKey(ServerEntry{URL: "https://vpn.example"}, nil, bad); err == nil {
		t.Error("a broken device key was accepted")
	}
}

// The server's document gives a provider's parameters; go-authn needs both
// an issuer and a client id.
func TestGoAuthnIsBuiltFromTheServersDocument(t *testing.T) {
	p := protocol.Provider{ID: "lab", Kind: protocol.KindGoAuthn, Name: "Lab", OIDCIssuer: "https://login.example.org"}
	if _, err := auth.New(authConfig(p)); err == nil {
		t.Error("go-authn without a client id was built")
	}
	p.OIDCClientID = "claimward"
	if _, err := auth.New(authConfig(p)); err != nil {
		t.Error(err)
	}
}
