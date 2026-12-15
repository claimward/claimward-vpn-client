// Package client is the high-level claimward client API shared by the CLI and
// the platform apps. It speaks the protocol package against claimward-vpn-server
// and converts an EnrollResponse into a ready-to-use wgtun.Config.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/deviceproof"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
	"github.com/claimward/claimward-vpn-client/pkg/wgtun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Client talks to a claimward-vpn-server instance.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	// Provider is the id of the identity provider that issued the bearer; it
	// travels in protocol.HeaderProvider on every authenticated request. A
	// server that lists several providers refuses a request without it.
	Provider string
	// Device, when set, is the machine key: Enroll then carries a proof of
	// possession of it (protocol.HeaderDeviceProof). Nil sends no proof, which
	// a server that does not enforce device approval accepts.
	Device DeviceKey

	mu    sync.Mutex
	nonce string // the last HeaderDeviceNonce the server sent
}

// DeviceKey is the machine key as the client needs it: it signs proofs and
// declares its protection class. pkg/machinekey.Key satisfies it.
type DeviceKey interface {
	deviceproof.Signer
	Protection() string
}

// WithProvider returns c naming provider (a protocol.Provider.ID) on its
// requests.
func (c *Client) WithProvider(provider string) *Client {
	c.Provider = provider
	return c
}

// New returns a Client for the given server base URL (e.g. https://vpn.acme.com).
func New(baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

// Enroll registers the device's public key and returns the tunnel parameters.
// idToken is the OIDC ID token obtained from the oidc package.
func (c *Client) Enroll(ctx context.Context, idToken string, pub wgtypes.Key, dev protocol.DeviceInfo, tenant string) (*protocol.EnrollResponse, error) {
	req := protocol.EnrollRequest{PublicKey: pub.String(), Device: dev, Tenant: tenant}
	var resp protocol.EnrollResponse
	if c.Device == nil {
		if err := c.do(ctx, http.MethodPost, protocol.PathEnroll, idToken, req, &resp); err != nil {
			return nil, err
		}
		return &resp, nil
	}
	if err := c.enrollWithProof(ctx, idToken, pub, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// enrollWithProof sends the enrollment with a device proof. A client that
// holds no nonce yet sends a bootstrap proof (no "nonce" claim); the server
// answers 401 use_device_nonce with a fresh HeaderDeviceNonce, and the request
// is sent ONCE more with a proof over that nonce. A second refusal, or a 401
// without a usable nonce, is returned as it is: there is no placeholder nonce
// and no loop.
func (c *Client) enrollWithProof(ctx context.Context, idToken string, pub wgtypes.Key, req protocol.EnrollRequest, out *protocol.EnrollResponse) error {
	htu, err := deviceproof.NormalizeHTU(c.BaseURL + protocol.PathEnroll)
	if err != nil {
		return err
	}
	send := func(nonce string) (http.Header, error) {
		claims := deviceproof.Claims{
			HTM:   http.MethodPost,
			HTU:   htu,
			IAT:   time.Now().Unix(),
			Nonce: nonce,
			WG:    pub.String(),
			ATH:   deviceproof.Ath(idToken),
			Prot:  c.Device.Protection(),
		}
		var proof string
		var err error
		if nonce == "" {
			proof, err = deviceproof.BuildBootstrap(c.Device, claims)
		} else {
			proof, err = deviceproof.Build(c.Device, claims)
		}
		if err != nil {
			return nil, err
		}
		h := http.Header{}
		h.Set(protocol.HeaderDeviceProof, proof)
		got, err := c.doHeaders(ctx, http.MethodPost, protocol.PathEnroll, idToken, h, req, out)
		c.remember(got)
		return got, err
	}
	got, err := send(c.cachedNonce())
	var se *ServerError
	if !errors.As(err, &se) || se.Status != http.StatusUnauthorized || se.Code != protocol.ErrUseDeviceNonce {
		return err
	}
	fresh := usableNonce(got)
	if fresh == "" {
		return err
	}
	_, err = send(fresh)
	return err
}

// maxNonceBytes bounds a nonce the server sends.
const maxNonceBytes = 256

// usableNonce returns h's HeaderDeviceNonce if it is a short run of visible
// ASCII, "" otherwise.
func usableNonce(h http.Header) string {
	n := h.Get(protocol.HeaderDeviceNonce)
	if n == "" || len(n) > maxNonceBytes {
		return ""
	}
	for i := 0; i < len(n); i++ {
		if !nonceByte(n[i]) {
			return ""
		}
	}
	return n
}

// nonceByte reports whether b is in the alphabet a nonce may use: base64url,
// base64 and the unreserved URI marks. Nothing here is escaped by JSON, so a
// nonce of maxNonceBytes always fits the proof size limit.
func nonceByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	switch b {
	case '-', '_', '.', '~', '+', '/', '=', ':':
		return true
	}
	return false
}

func (c *Client) cachedNonce() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nonce
}

// remember keeps the nonce an answer carries for the next request.
func (c *Client) remember(h http.Header) {
	if n := usableNonce(h); n != "" {
		c.mu.Lock()
		c.nonce = n
		c.mu.Unlock()
	}
}

// Tenants returns the tenants the authenticated user may connect to.
func (c *Client) Tenants(ctx context.Context, idToken string) ([]protocol.TenantInfo, error) {
	var resp []protocol.TenantInfo
	if err := c.do(ctx, http.MethodGet, protocol.PathTenants, idToken, nil, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// Heartbeat renews the lease for an enrolled peer.
func (c *Client) Heartbeat(ctx context.Context, idToken string, pub wgtypes.Key) (*protocol.HeartbeatResponse, error) {
	req := protocol.HeartbeatRequest{PublicKey: pub.String()}
	var resp protocol.HeartbeatResponse
	if err := c.do(ctx, http.MethodPost, protocol.PathHeartbeat, idToken, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Deregister removes the peer from the gateway.
func (c *Client) Deregister(ctx context.Context, idToken string, pub wgtypes.Key) error {
	req := protocol.DeregisterRequest{PublicKey: pub.String()}
	return c.do(ctx, http.MethodPost, protocol.PathDeregister, idToken, req, nil)
}

// ServerError is a non-2xx answer from the server: its HTTP status and, when
// the body is a protocol.ErrorResponse, its code ("not_enrolled",
// "tenant_required", ...).
type ServerError struct {
	Status  int
	Code    string
	Message string
	// RetryAfter is the answer's Retry-After in seconds, capped at
	// MaxBackoff; 0 when absent or not a number of seconds.
	RetryAfter time.Duration
}

func (e *ServerError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("server %d: %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("server %d: %s", e.Status, e.Message)
}

// TunnelConfig converts an EnrollResponse plus the device private key into a
// wgtun.Config ready to hand to wgtun.Up.
func TunnelConfig(resp *protocol.EnrollResponse, priv wgtypes.Key) (wgtun.Config, error) {
	serverPub, err := wgkey.ParsePublic(resp.ServerPublicKey)
	if err != nil {
		return wgtun.Config{}, fmt.Errorf("parse server public key: %w", err)
	}
	return wgtun.Config{
		PrivateKey:      priv,
		ServerPublicKey: serverPub,
		Endpoint:        resp.Endpoint,
		AllowedIPs:      resp.AllowedIPs,
		Address:         resp.AssignedIP,
		DNS:             resp.DNS,
		MTU:             resp.MTU,
		Keepalive:       resp.PersistentKeepalive,
	}, nil
}

// maxResponseBytes bounds what one answer from the server is read to.
const maxResponseBytes = 1 << 20

func (c *Client) do(ctx context.Context, method, path, bearer string, body, out any) error {
	_, err := c.doHeaders(ctx, method, path, bearer, nil, body, out)
	return err
}

// doHeaders is do with extra request headers; it returns the response headers
// (nil when no answer arrived).
func (c *Client) doHeaders(ctx context.Context, method, path, bearer string, extra http.Header, body, out any) (http.Header, error) {
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
		if c.Provider != "" {
			req.Header.Set(protocol.HeaderProvider, c.Provider)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if len(data) > maxResponseBytes {
		if resp.StatusCode/100 != 2 {
			data = data[:maxResponseBytes]
		} else {
			return resp.Header, fmt.Errorf("response larger than %d bytes", maxResponseBytes)
		}
	}
	if resp.StatusCode/100 != 2 {
		se := &ServerError{Status: resp.StatusCode, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
		var e protocol.ErrorResponse
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			se.Code, se.Message = e.Error, e.Message
		} else {
			se.Message = strings.TrimSpace(string(data))
		}
		return resp.Header, se
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.Header, fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.Header, nil
}

// parseRetryAfter reads a Retry-After given in seconds; anything else is 0.
func parseRetryAfter(v string) time.Duration {
	// ParseUint returns 0 for a malformed value and the largest uint32 for
	// one beyond range, so its error adds no information here: both cases
	// are answered by the value, and the tests pin each.
	secs, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
	if secs > uint64(MaxBackoff/time.Second) {
		return MaxBackoff
	}
	return time.Duration(secs) * time.Second
}

// MaxBackoff caps any wait Backoff advises.
const MaxBackoff = time.Hour

// Backoff says whether err is an answer worth retrying later and how long to
// wait: the server's Retry-After when it sent one (at most MaxBackoff), else a
// default per code. device_not_approved waits for an administrator;
// too_many_pending and device_list_unavailable are transient. Everything else,
// too_many_devices and device_revoked included, is final: false.
func Backoff(err error) (time.Duration, bool) {
	var se *ServerError
	if !errors.As(err, &se) {
		return 0, false
	}
	var d time.Duration
	switch se.Code {
	case protocol.ErrDeviceNotApproved:
		d = 30 * time.Second
	case protocol.ErrTooManyPending:
		d = time.Minute
	case protocol.ErrDeviceListUnavailable:
		d = 10 * time.Second
	default:
		return 0, false
	}
	if se.RetryAfter > 0 {
		d = se.RetryAfter
	}
	return d, true
}
