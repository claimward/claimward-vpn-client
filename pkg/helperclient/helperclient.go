// Package helperclient is the app's side of the privileged helper's socket.
package helperclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/exclusive"
	"github.com/claimward/claimward-vpn-client/pkg/hproto"
)

// Client talks to the helper over its socket.
type Client struct {
	SocketPath string
	// ElevatedSocketPath is the approval socket (Windows); empty = default.
	ElevatedSocketPath string
}

// New returns a Client for the given socket path (empty = default).
func New(socketPath string) *Client {
	if socketPath == "" {
		socketPath = hproto.DefaultSocketPath
	}
	return &Client{SocketPath: socketPath}
}

// Connect asks the helper to enroll, bring the server's tunnel up and watch
// routes. A refusal because a server is exclusive is an *exclusive.Error
// (errors.As), naming the server in the way.
func (c *Client) Connect(spec hproto.ConnectSpec) (*hproto.Response, error) {
	return c.call(60*time.Second, hproto.Request{Action: hproto.ActionConnect, Connect: &spec}, spec.ServerURL)
}

// ErrKeyNotHeld says the server does not ask for a device proof, so the helper
// holds no WireGuard key for it: the app keeps its own (PublicKey).
var ErrKeyNotHeld = errors.New("the helper holds no WireGuard key for this server")

// PublicKey is the public half (base64) of the WireGuard key the helper holds
// for the server and this user, made if there is none. legacyPrivateKey is the
// key the app held before, "" if it has none: the helper adopts it when it holds
// no key yet (the migration), so the server keeps seeing the same public key.
// The helper never returns a private key. A server that does not ask for a
// device proof gives an error for which errors.Is(err, ErrKeyNotHeld) holds.
func (c *Client) PublicKey(serverURL, legacyPrivateKey string) (string, error) {
	resp, err := c.call(30*time.Second, hproto.Request{Action: hproto.ActionPublicKey,
		Connect: &hproto.ConnectSpec{ServerURL: serverURL, PrivateKey: legacyPrivateKey}}, serverURL)
	if err != nil {
		var r *RefusalError
		if errors.As(err, &r) && r.Code == hproto.ErrKeyNotHeld {
			return "", fmt.Errorf("%w: %s", ErrKeyNotHeld, r.Message)
		}
		return "", err
	}
	if resp.PublicKey == "" {
		return "", errors.New("helper: no public key in the answer")
	}
	return resp.PublicKey, nil
}

// Tenants asks the helper which tenants the bearer may connect to at the
// server, signed in with the provider.
func (c *Client) Tenants(serverURL, provider, bearer string) (*hproto.Response, error) {
	return c.call(30*time.Second, hproto.Request{Action: hproto.ActionTenants,
		Connect: &hproto.ConnectSpec{ServerURL: serverURL, Provider: provider, Bearer: bearer}}, serverURL)
}

// Renew hands the helper a fresh bearer for the tunnel it holds to the
// server, and has it renew that lease with it now.
func (c *Client) Renew(serverURL, provider, bearer string) (*hproto.Response, error) {
	return c.call(45*time.Second, hproto.Request{Action: hproto.ActionRenew,
		Connect: &hproto.ConnectSpec{ServerURL: serverURL, Provider: provider, Bearer: bearer}}, serverURL)
}

// Down tears the server's tunnel down.
func (c *Client) Down(serverURL string) (*hproto.Response, error) {
	return c.call(15*time.Second, hproto.Request{Action: hproto.ActionDown,
		Connect: &hproto.ConnectSpec{ServerURL: serverURL}}, serverURL)
}

// DownAll tears every tunnel down.
func (c *Client) DownAll() (*hproto.Response, error) {
	return c.call(30*time.Second, hproto.Request{Action: hproto.ActionDown}, "")
}

// Status queries the helper's state, briefly: the UI asks it periodically. It
// answers for every server.
func (c *Client) Status() (*hproto.Response, error) {
	return c.call(3*time.Second, hproto.Request{Action: hproto.ActionStatus}, "")
}

// NotApprovedError is a refusal because the helper does not trust the server
// yet (Changed false) or no longer (Changed true: the server's discovery
// identity is not the one that was approved). The app answers it with
// Approve and tries again.
type NotApprovedError struct {
	Server  string
	Changed bool
	Message string
}

func (e *NotApprovedError) Error() string { return "helper: " + e.Message }

// ErrApprovalDenied is Approve's refusal: the system's consent was not given.
var ErrApprovalDenied = errors.New("approval denied")

// RefusalError is a refusal by the helper that the client has no more specific
// type for: the helper answered, and said no. Code is the helper's stable
// hproto error_code ("" when it gave none, as an older helper does), so callers
// tell refusals apart with errors.As and Code, never by matching Message, which
// is for people and may be reworded.
type RefusalError struct {
	Code    string
	Message string
	cause   error
}

func (e *RefusalError) Error() string {
	if e.cause != nil {
		return e.cause.Error() + ": " + e.Message
	}
	return "helper: " + e.Message
}

// Unwrap lets errors.Is(err, ErrApprovalDenied) keep answering.
func (e *RefusalError) Unwrap() error { return e.cause }

// CodeOf is the helper's error_code behind err, of whatever type the client
// gave the refusal (RefusalError, NotApprovedError, exclusive.Error), or "" for
// an error that is not a helper refusal (no socket, a timeout) or that carried
// no code.
func CodeOf(err error) string {
	var r *RefusalError
	if errors.As(err, &r) {
		return r.Code
	}
	var n *NotApprovedError
	if errors.As(err, &n) {
		if n.Changed {
			return hproto.ErrIdentityChanged
		}
		return hproto.ErrNotApproved
	}
	var x *exclusive.Error
	if errors.As(err, &x) {
		return hproto.ErrExclusive
	}
	return ""
}

// approveTimeout covers the person's answer to the system's prompt.
const approveTimeout = 4 * time.Minute

// Approve asks the helper to trust the server. The helper obtains the
// system's consent itself; authorization is only what the platform's
// mechanism needs from the app (macOS: the external form from
// macauth.Obtain; elsewhere nil -- Linux is asked through polkit, and
// Windows through ApproveElevated).
func (c *Client) Approve(serverURL string, authorization []byte) (*hproto.Response, error) {
	return c.callOn(c.SocketPath, approveTimeout, hproto.Request{Action: hproto.ActionApprove,
		Connect: &hproto.ConnectSpec{ServerURL: serverURL, Authorization: authorization}}, serverURL)
}

// ApproveElevated is Approve on the helper's elevated socket (Windows), which
// only an elevated process may open.
func (c *Client) ApproveElevated(serverURL string) (*hproto.Response, error) {
	path := c.ElevatedSocketPath
	if path == "" {
		path = hproto.DefaultElevatedSocketPath
	}
	if path == "" {
		return nil, errors.New("this platform has no elevated socket")
	}
	return c.callOn(path, approveTimeout, hproto.Request{Action: hproto.ActionApprove,
		Connect: &hproto.ConnectSpec{ServerURL: serverURL}}, serverURL)
}

// Revoke makes the helper forget an approved server and take its tunnel down.
func (c *Client) Revoke(serverURL string) (*hproto.Response, error) {
	return c.call(15*time.Second, hproto.Request{Action: hproto.ActionRevoke,
		Connect: &hproto.ConnectSpec{ServerURL: serverURL}}, serverURL)
}

// Approved lists the servers the helper trusts (resp.Approved).
func (c *Client) Approved() (*hproto.Response, error) {
	return c.call(5*time.Second, hproto.Request{Action: hproto.ActionApproved}, "")
}

// Available reports whether the helper's socket answers.
func (c *Client) Available() bool {
	conn, err := net.DialTimeout("unix", c.SocketPath, 2*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (c *Client) call(timeout time.Duration, req hproto.Request, server string) (*hproto.Response, error) {
	return c.callOn(c.SocketPath, timeout, req, server)
}

func (c *Client) callOn(path string, timeout time.Duration, req hproto.Request, server string) (*hproto.Response, error) {
	conn, err := net.DialTimeout("unix", path, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("helper not reachable at %s (is it installed and running?): %w", path, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	var resp hproto.Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if !resp.OK && resp.Error != "" {
		if resp.ErrorCode == hproto.ErrExclusive {
			return &resp, &exclusive.Error{
				Server:  exclusive.Member{URL: server},
				Blocker: exclusive.Member{Name: resp.BlockedBy},
				Reason:  "helper: " + resp.Error,
			}
		}
		switch resp.ErrorCode {
		case hproto.ErrNotApproved, hproto.ErrIdentityChanged:
			return &resp, &NotApprovedError{Server: server, Changed: resp.ErrorCode == hproto.ErrIdentityChanged, Message: resp.Error}
		case hproto.ErrApprovalDenied:
			return &resp, &RefusalError{Code: resp.ErrorCode, Message: resp.Error, cause: ErrApprovalDenied}
		}
		return &resp, &RefusalError{Code: resp.ErrorCode, Message: resp.Error}
	}
	return &resp, nil
}
