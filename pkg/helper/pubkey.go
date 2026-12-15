package helper

import (
	"context"

	"github.com/claimward/claimward-vpn-client/pkg/hproto"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

// publicKeyAs is ActionPublicKey: the public half of the WireGuard key the
// helper holds for the server and p, made (or adopted from the request's
// PrivateKey, the app's old key) if there is none.
//
// ⛔ The private key never leaves the helper: nothing in the response carries
// it. The helper holds a key only for a server it trusts and whose discovery
// asks for a device proof; the answer for any other is ErrKeyNotHeld, so a
// caller cannot make the helper keep keys for servers that do not need them. A
// key is per (server, caller): the caller is read from the kernel, so one user
// cannot ask for, replace or learn another's.
func (s *Server) publicKeyAs(p Peer, spec *hproto.ConnectSpec) hproto.Response {
	if spec == nil || spec.ServerURL == "" {
		return hproto.Response{Error: "missing server"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.enrollTimeout)
	defer cancel()
	server, doc, fail := s.trust(ctx, spec.ServerURL, trustFresh)
	if fail != nil {
		return *fail
	}
	if doc == nil || !doc.DeviceApproval.AsksForProof() {
		return hproto.Response{ErrorCode: hproto.ErrKeyNotHeld,
			Error: "this server does not ask for a device proof: its WireGuard key stays with the app"}
	}
	if spec.PrivateKey != "" {
		if _, err := wgkey.ParsePrivate(spec.PrivateKey); err != nil {
			return hproto.Response{Error: "private key: " + err.Error()}
		}
	}
	pair, err := s.keys.resolve(server, p.ID, spec.PrivateKey)
	if err != nil {
		s.log.Error("device key", "server", server, "err", err)
		return hproto.Response{Error: "device key: " + err.Error()}
	}
	s.log.Info("device key held", "server", server, "public", pair.Public.String())
	return hproto.Response{OK: true, PublicKey: pair.Public.String()}
}
