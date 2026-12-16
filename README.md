# claimward-vpn-client


The shared Go **client library** for the Claimward VPN: sign-in, the enrollment
wire protocol, the userspace WireGuard tunnel, and the live route-push client.

This module ships **no binary**. It is imported by:

- [`claimward-vpn-server`](https://github.com/claimward/claimward-vpn-server) — for the shared wire types (`pkg/protocol`) and gRPC route stubs (`pkg/routespb`);
- the platform apps — [`claimward-vpn-app-osx`](https://github.com/claimward/claimward-vpn-app-osx) (`cmd/claimward-app` + the privileged `cmd/claimward-helper`), and the `-linux` / `-windows` apps — which own the actual runnable binaries.

Looking for something to run? Build one of the app repos above; this repo is the
library they share.

## Packages

| Package | Purpose |
|---------|---------|
| `pkg/protocol` | Wire contract (`/enroll`, `/heartbeat`, `/deregister`, `/tenants`, and the public discovery document `/.well-known/claimward-configuration`) — the single source of truth shared with the server |
| `pkg/auth` | Interactive sign-in behind a pluggable `Provider`: **GitHub** device-authorization flow (default), **OIDC** Authorization Code + PKCE, or **go-authn** device flow, whose provider also registers the device's WireGuard key (`KeyRegistrar`). Returns the bearer `Token` sent to the server |
| `pkg/oidc` | The OIDC Authorization Code + PKCE flow (issuer discovery, loopback redirect capture) used by the `oidc` auth provider |
| `pkg/browser` | Opens a URL in the user's default browser using absolute opener paths, so it works from GUI apps launched by LaunchServices |
| `pkg/client` | High-level client: `Enroll`/`Heartbeat`/`Deregister`/`Tenants` against the server, plus `TunnelConfig` to turn an `EnrollResponse` into a `wgtun.Config` |
| `pkg/wgkey` | WireGuard key generation / parsing |
| `pkg/wgtun` | Userspace WireGuard tunnel via `wireguard-go` (+ interface, route and DNS setup: darwin and Linux with their tools, Windows on a Wintun adapter through `winipcfg`); needs elevated privileges. The tunnel MTU is the server's `mtu` (1420 if absent), lowered to the MTU of the local link that reaches the endpoint minus 60 (IPv4) or 80 (IPv6), never above the server's value and never below 1280 — an MTU that does not fit the path loses GSO-coalesced segments and stalls TCP on 200 ms timeouts |
| `pkg/pathmtu` | Fits a tunnel MTU to the path (`Fit`, `Effective`, `LinkMTU`): standard library only, shared with the server |
| `pkg/routeclient` | Watches the server's RouteService (gRPC) and reports live route updates without re-enrolling |
| `pkg/routespb` | Generated gRPC/protobuf stubs for the RouteService (shared with the server) |
| `pkg/appcore` | The app's business logic, shared by the macOS, Linux and Windows apps: sign-in, the **tenant chosen for the session**, connect/disconnect through the helper, status for the UI |
| `pkg/appvm` | The apps' view model over `pkg/appcore`, shared by the Linux, Windows and macOS apps and free of any UI toolkit: one `State` snapshot (screen, status lines, sign-in prompt, tenant choice, log, which commands may run) published to subscribers, and the commands (sign in, connect, choose a tenant, settings, ...). The browser is injected (`Options.Open`). Tested headless, under the race detector, at 100 % coverage |
| `pkg/helper` | The privileged helper (root / SYSTEM), shared by the three apps: enrolls, owns the tunnel, keeps the server's lease, watches route pushes. Each app's helper binary is a `main` that loads its configuration and listens |
| `pkg/hproto`, `pkg/helperclient` | The helper's socket protocol (`connect`, `tenants`, `renew`, `down`, `status`) and the app's client for it |
| `pkg/deviceproof` | Device-approval proof (design: claimward-vpn-server `docs/design/device-approval.md`): builds and strictly parses the `Claimward-Device-Proof` ES256 compact JWS (bound to method, URL, WireGuard key and the bearer hash), the machine-key fingerprint (full SHA-256, hex, and the short `CW-XXXXX-XXXXX-XXXXX-XXXXX` form an administrator compares) and the JWK. Shared with the server; fuzzed |
| `pkg/machinekey` | The machine key behind the proof: a `Key` interface (public key, protection class, sign); `Open` gives the Secure Enclave key on macOS, with no software backend. A machine with no hardware-backed key (Secure Enclave, TPM) has none and is refused; `machinekeytest` is a test-only software key that no production package may import (enforced by a test) |
| `pkg/tokenstore` | session store in the platform secret store (Keychain, DPAPI, Secret Service; auth tokens, device key, chosen tenant), used by `pkg/appcore` in all three apps |

## Architecture (end to end)

```
app     --auth Provider-->  IdP          (GitHub device flow / OIDC PKCE / go-authn device flow → bearer token)
app     --connect (bearer, device key, tenant) over the helper socket-->  helper (root / SYSTEM)
helper  --POST /enroll (Bearer token, wg pubkey, tenant)-->  server  (only a server named in helper.json)
server  --wgctrl-->  wg0 kernel iface     (adds peer, allocates IP)
helper  <--assigned IP, server pubkey, endpoint, the tenant's routes + DNS--  server
helper  --wireguard-go-->  utunN / utun / Wintun "Claimward"   (tunnel up)
helper  --gRPC RouteService.Watch (TLS)-->  server (optional: live route updates)
```

## Library usage

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/claimward/claimward-vpn-client/pkg/auth"
	"github.com/claimward/claimward-vpn-client/pkg/client"
	"github.com/claimward/claimward-vpn-client/pkg/protocol"
	"github.com/claimward/claimward-vpn-client/pkg/routeclient"
	"github.com/claimward/claimward-vpn-client/pkg/wgkey"
)

func main() {
	ctx := context.Background()

	// 1. Interactive sign-in. Default provider is GitHub (device flow); set
	//    Provider "oidc" with OIDCIssuer/OIDCClientID for an OIDC issuer.
	provider, err := auth.New(auth.Config{
		Provider:       "github",
		GitHubClientID: "Iv1.0123456789abcdef",
	})
	if err != nil {
		log.Fatal(err)
	}
	tok, err := provider.Login(ctx, func(p auth.DevicePrompt) {
		fmt.Printf("visit %s and enter code %s\n", p.VerificationURI, p.UserCode)
	})
	if err != nil {
		log.Fatal(err)
	}

	// 2. Generate a WireGuard keypair and enroll with the server.
	keys, err := wgkey.Generate()
	if err != nil {
		log.Fatal(err)
	}
	// With go-authn, the PUBLIC key is registered at the provider first, and
	// the token for the server is the one RegisterKey returns. Keep its
	// Refresh: the provider rotates refresh tokens.
	if reg, ok := provider.(auth.KeyRegistrar); ok {
		if tok, err = reg.RegisterKey(ctx, tok, keys.Public.String(), "laptop"); err != nil {
			log.Fatal(err)
		}
	}
	c := client.New("https://vpn.example.com")
	resp, err := c.Enroll(ctx, tok.Value, keys.Public,
		protocol.DeviceInfo{Name: "laptop", OS: "darwin", Platform: "cli"}, "")
	if err != nil {
		log.Fatal(err)
	}

	// 3. Turn the enrollment response into a tunnel config. Bring it up with
	//    pkg/wgtun (wgtun.Up), which needs elevated privileges.
	tun, err := client.TunnelConfig(resp, keys.Private)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("tunnel address:", tun.Address)

	// 4. Optionally watch the server for live route changes over gRPC.
	if resp.GRPCEndpoint != "" {
		go routeclient.Watch(ctx, resp.GRPCEndpoint, tok.Value, keys.Public.String(),
			func(u routeclient.Update) {
				fmt.Println("routes updated:", u.AllowedIPs)
			})
	}
}
```

## With go-authn

`Provider: "go-authn"`, with `OIDCIssuer` and `OIDCClientID`, signs in at a
[go-authn](https://github.com/go-authn/bridge) provider: an OpenID Connect
provider in front of a SAML federation such as RENATER or eduGAIN, which also
keeps **whose each WireGuard key is**. claimward-vpn-server then enrolls a key
only if its owner registered it there (`AUTH_PROVIDER=go-authn` on the
server). The flow is:

1. `Login`: the device flow, scope `openid wireguard`. The token opens the
   provider's key registry and nothing else; a go-authn provider addresses
   such a token to itself alone;
2. `RegisterKey` (the `KeyRegistrar` interface):
   - registers the device's **public** key (`POST /wireguard/key`), renewing it
     when it is already the person's;
   - then refreshes asking for `openid` alone (RFC 6749 §6), which gives the
     token for claimward-vpn-server;
   - when the sign-in token has lapsed, it first refreshes with no scope, which
     asks for everything granted;
   - it returns the rotated refresh token, which replaces the old one, since
     the old one is spent;
3. `Enroll` with that token.

The private key never leaves the device. The provider's client needs
`wireguard_keys = true` and a `refresh_lifetime`.

## The privileged helper

The helper runs as root (or SYSTEM). Any process that can reach its socket can
make it act, so what it does is bounded by **its own** configuration, never by
the request:

- **It enrolls only with a server that is trusted** — named in its
  configuration, or approved (see [Server approval](#server-approval)). A
  helper that took the server from the request would let any local process
  point it at a server of its own, answering with routes for `0.0.0.0/0`:
  every packet of the machine, sent where that process chose.
- **It takes no tunnel configuration from a request.** The tunnel is what that
  server answered. The earlier `up` and `update-routes` actions, which took
  one, are gone.
- **Its socket is `0660`**, owned by root and one group (`admin` on macOS,
  `claimward` on Linux), in a directory only root can write. The earlier
  helper's socket was `0666`.
- **Its configuration must be root's**, and writable by root alone, or the
  helper does not start.

On **Windows** the same rules are ACLs, which the helper sets and reads back
itself rather than trusting an installer to have done it:

- the socket's directory, `C:\ProgramData\Claimward`, gets a **protected**
  DACL (nothing inherited from ProgramData, which lets every user create files
  there): SYSTEM and Administrators in full control, the socket's group allowed
  to list and traverse it and nothing more. It is created already carrying
  that DACL, and a directory that is a junction or a link is refused;
- the socket gets its own DACL: SYSTEM and Administrators, and the group
  allowed to connect (read/write);
- the group is the local group **`Claimward Users`** (the app's installer
  creates it and adds the person). If it does not exist the socket is opened
  to **INTERACTIVE** — everybody logged on at the machine, console or Remote
  Desktop — and the helper logs that it did;
- `helper.json` must be **owned by SYSTEM or Administrators, and writable by
  nobody else**: the helper reads the file's owner and DACL and refuses any
  allow entry that grants write, append, delete, `WRITE_DAC`, `WRITE_OWNER`
  or generic write/all to another SID, and a null DACL.

The rules themselves (`pkg/helper/acl.go`) are pure functions, tested on every
platform; the Windows CI job applies them to real files and reads them back.

```json
{
  "servers": ["https://vpn.example.org"],
  "group": "claimward"
}
```

### Server approval

`servers` is now optional: it is the administrator's **pre-approval**. Any
other server is refused (`server_not_approved`, a `*helperclient.NotApprovedError`)
until it is **approved**, and the helper obtains the consent itself — an app
flag is never accepted as consent:

| Platform | Consent the helper asks the system for |
|---|---|
| macOS | Authorization Services right `com.claimward.helper.approve-server`, rule `authenticate-admin-nonshared` (an administrator's name and password, every time). The app calls `macauth.Obtain(prompt)` and sends the 32-byte external form in `Approve`; the helper verifies it with `authd` and destroys it, so one token buys one approval |
| Linux | polkit action `com.claimward.helper.approve-server` (`auth_admin`), asked of the system bus for the process behind the socket (`SO_PEERCRED` pid plus its start time). Install `packaging/polkit/com.claimward.helper.approve-server.policy` into `/usr/share/polkit-1/actions/` |
| Windows | An elevated-only socket (`approve.sock`, DACL SYSTEM and Administrators): a standard user cannot connect without UAC elevation. The helper main serves it with `helper.ListenElevated` and `Server.ServeElevated` |

Approved servers are kept in a root-owned file (`approvals` in `helper.json`;
`/var/db/claimward/approved-servers.json` on macOS, `/var/lib/claimward/approved-servers.json`
on Linux, `C:\ProgramData\Claimward\approved-servers.json` on Windows): the
canonical URL and the SHA-256 of the server's discovery identity (name and
identity providers). A server whose identity changes is refused
(`server_identity_changed`) until it is approved again; deleting the file, or
`Revoke`, forgets it at once. Without an `Authorizer` the helper refuses every
approval.

App API (`pkg/helperclient`): `Approve(url, authorization)`, `ApproveElevated(url)`,
`Revoke(url)`, `Approved()`.

Refusals are typed, on every call: a helper refusal that has no more specific
type is a `*helperclient.RefusalError` carrying the helper's `error_code`
(`errors.As`, then `Code`), and `helperclient.CodeOf(err)` gives the code of any
refusal (`tunnel_not_owned`, `caller_not_identified`, `server_not_approved`,
and so on; empty when the helper gave none). Never match the message: it is for
people and may be reworded. The message text is unchanged (`helper: <text>`).

A route watch (`pkg/routeclient`) carries the bearer token, so it runs over
**TLS** except to a loopback address. Against a server whose gRPC is not TLS,
the handshake fails before the token is sent, and the tunnel stays up
without live route updates.

### The lease

The server removes a peer whose lease ends (`LEASE_TTL`, 24 h by default).
While the tunnel is up the helper renews it (`POST /api/v1/heartbeat`) at half
of what the lease has left, between 30 s and 10 minutes (the longest a device
stays cut off after the server restarts), and acts on the answer:

| The server answers | The helper |
|---|---|
| a renewed lease | renews again at half of it |
| `404 not_enrolled`: it forgot the device (restarted, or the lease ran out) | enrolls again, with the same key and tenant, and brings the tunnel up from that answer; if that fails too, takes the tunnel down |
| `403` (`not_a_member`, `key_not_registered`): access withdrawn | takes the tunnel down |
| `401`, a `5xx`, nothing | retries within a minute, sooner than the lease ends |

It renews with the last bearer it was given. That is enough for a GitHub
token, but not for a go-authn access token, which expires in minutes and
which only the app can refresh. So while it runs, `pkg/appcore` brings the
helper a fresh bearer (the `renew` action) at 40% of what the lease has left,
before the helper's own renewal is due. An app restarted under a running
tunnel starts doing so at its first `Status`. `renew` names no server, key or
tenant: it renews the enrollment the helper made itself.

Disconnecting (`down`) **deregisters** the peer, giving its address back,
rather than leave it held until the lease ends. A helper that is stopping
does not, so one restarted by its service manager finds the lease still
there. The helper's `status` reports the lease (`lease_expires_at`) and why it
last failed to keep the tunnel (`last_error`).

Each tunnel in `status` also carries its live facts, read-only and with no
key among them: the peer's `endpoint`, the `allowed_ips` routed into it, the
`dns` servers, the `mtu`, the `rx_bytes` and `tx_bytes` the device counts and
the `last_handshake` (absent until there has been one). They come from the
device itself (the WireGuard UAPI `get`), so a roaming endpoint or a route push
shows at once; they reach `appcore.ServerStatus` and `appvm.State.Tunnel` (and
each `ServerRow.Tunnel`), which a detail panel can poll every second.

**Whose tunnels.** A tunnel belongs to the user that connected it, as the
operating system identifies the connection (Linux `SO_PEERCRED`, macOS/FreeBSD
`LOCAL_PEERCRED`: the uid; Windows: the SID of the caller's process token),
never as the request says. `status` lists only the caller's tunnels (and their
`last_errors`); `down`, `renew`, `revoke` and a `connect` that would replace a
tunnel another user holds are refused with `error_code` `tunnel_not_owned`.
root (on Windows SYSTEM, an elevated Administrator, or any caller of the
elevated socket) sees and does all. The wire format is unchanged. Where the
system cannot say who is calling (a Windows without
`SIO_AF_UNIX_GETPEERPID`, a platform with no peer-credential call) the request
is refused, whatever its action, with `error_code` `caller_not_identified`
(since v0.12.2; v0.12.1 pooled such callers). The helper fails closed.

## Device approval

A server whose discovery document carries `"device_approval": {"mode": "required", "alg": ["ES256"]}`
enrolls only administrator-approved machines; mode `report` (roll-out) asks for the
same proof but refuses nobody. `protocol.DeviceApproval.AsksForProof()` is true for
both and tells the client to send the proof; a server that does not ask never receives one.
This release has no software key backend: a machine without key hardware is refused
(the design's opt-in software key, 3.3, is not implemented).
The proof is signed by a non-exportable machine key and sent at enrollment only (the
heartbeat is unchanged). The wire format, error codes (`use_device_nonce`,
`device_not_approved`, `device_revoked`, ...) and the `Claimward-Device-Nonce` retry are
in `pkg/protocol` and `pkg/deviceproof`.

On macOS the machine key is a Secure Enclave P-256 key (`machinekey.Open(path)`,
through `github.com/go-macos/keychain` v0.4.1). The root helper keeps its opaque
representation in `/var/db/claimward/machine-key.blob` (file 0600 in a 0700
directory, created without replacing an existing file, so one machine has one key).
If that file exists but the Secure Enclave refuses it or does not answer, `Open`
returns `ErrBlobUnusable` and never makes a new key: a new key is a new machine
identity that an administrator would have to approve again, and a timeout is not a
verdict on the old one. A Mac without a Secure Enclave gets `ErrUnavailable`, and so
does a Mac whose Security framework refuses to create a key (the two are not told
apart; nothing is created or stored, and the next start tries again).
The key directory must be a real directory owned by the helper's user and not
writable by group or others, and the file must be owned by it too: whoever can write there could
plant a key blob or delete the real one (which would silently become a new identity), so
`Open` refuses it. The file is opened once and checked against what was inspected. The
file and its directory entry are flushed before `Open` returns, and a helper that loses
a race on the first start uses the winner's key.
The unit tests use a fake enclave; the real one is not exercised in CI.

For such a server the WireGuard private key is made and held by the root helper, not
by the app (design 7.6): malware running as the person cannot copy a key that lives in
root's memory and in a root-only file. The app asks the helper for the public half
(`public_key` action, `helperclient.PublicKey`); no response carries the private key, and
`ConnectSpec.PrivateKey` is empty for these servers. The key is per server and per user
(one user cannot ask for or replace another's) and is kept in `keys` (default: a `keys`
directory beside the approvals file, root-only; a held key that is unreadable or not
root's is an error, never a reason to make another). The helper always makes the key
itself and never adopts one from a request (a `PrivateKey` sent for such a server is
ignored; the app sends none). Migration: the helper writes its fresh key first, then the
app erases its old key and saves, and the new public key is registered at the next
connection; if the app dies before it saves, the next call finds the held key and erases
again. **The migration changes the device's WireGuard public key**; the next enrollment
binds the new one, and no new approval is needed, because the server ties a device's
approval to the machine key (the Secure Enclave fingerprint), not to the WireGuard key,
which is free to rotate (server design 7.3). The device needs approving again only after
a full OS reinstall (7.4), a machine-key rotation, or a lost key blob (above); an app or
macOS update does not change the machine key. Revoking a server drops its
keys (a caller that is not an administrator drops its own key only; other users' keys
stay), and says so in its answer when a key file could not be removed or read. The
helper makes no key for a server whose approval a revoke just removed, and keeps at most
4096 entries in `keys` (it refuses to make more).
A server that does not ask for a proof keeps the old rule (the app's own key); the
helper answers `wg_key_not_held` for it. Needs a helper with the `public_key` action: an
older helper makes a connection to a proof-asking server fail, and the app never falls
back to a key of its own there. On Windows the key file's protection is the
inherited, protected DACL of the directory; it is not read. This release does not yet
make the helper send the device proof when it enrolls.

`client.Client.Device` (a `client.DeviceKey`, which `machinekey.Key` satisfies) makes
`Enroll` carry the proof. A client that holds no nonce yet sends a bootstrap proof
(`deviceproof.BuildBootstrap`: no `nonce` claim, signed like any other) on that first
request only; the server answers `401 use_device_nonce` with a fresh
`Claimward-Device-Nonce`, and `Enroll` sends the request exactly once more with a proof
over that nonce. A second `401`, or a `401` without a usable nonce, is returned as the
`*client.ServerError` it is: there is no placeholder nonce and no loop. The latest nonce
the server sent is kept for the next call. `ParseBootstrap` is the server's counterpart;
a proof it accepts with an empty nonce must never be admitted as an enrollment.
`client.Backoff(err)` says whether a refusal is worth retrying and after how long
(`device_not_approved` 30 s, `too_many_pending` 1 min, `device_list_unavailable` 10 s;
a `Retry-After` in seconds wins, capped at one hour). `too_many_devices`,
`device_revoked`, `device_not_for_identity` and `device_protection_mismatch` are final.

## Tenants

A person may belong to several tenants and chooses one per session.
`appcore.Core`:
- **`Tenants`** asks the server, through the helper, which tenants the person
  may join;
- **`SetTenant`** records the choice in the session; a new sign-in forgets it;
- **`Connect`** enrolls into that tenant. A person in several who has not
  chosen gets `ErrTenantRequired`, with the tenants in `Status()`.

## App configuration

`pkg/appcore` reads `config.json` under `os.UserConfigDir()/Claimward/`
(`~/Library/Application Support` on macOS, `~/.config` on Linux, `%AppData%`
on Windows). From **v0.10.0** the client is multi-server: the person types
only a server URL, and everything else (name, sign-in providers, exclusivity,
logo) is read at run time from the server's
`/.well-known/claimward-configuration` (https only, size-capped, cached for its
`max-age`; an unknown version is refused). The file is

```json
{
  "version": 2,
  "servers": [
    {"url": "https://vpn.example.org", "provider": "uni"},
    {"url": "https://lab.example.org"}
  ],
  "socket_path": "/var/db/claimward-helper/helper.sock"
}
```

| Key | Notes |
|---|---|
| `version` | `2`. A v0.9 file (`server_url`, `provider`, `github_client_id`, `oidc_*`) is migrated once on first load, and its session is adopted by the matching server |
| `servers[].url` | `https://` only (`http://` is accepted for a loopback address, for development); must also be listed in the helper's `servers`, which follow the same rule |
| `servers[].provider` | optional: the provider id chosen from the server's document; asked for when the server offers several |
| `groups[]` | optional failover groups: `{"name": "campus", "servers": ["https://a.example", "https://b.example"]}`, members being URLs of `servers`, in priority order (see below) |
| `socket_path` | optional; default `/var/db/claimward-helper/helper.sock` on macOS, `/var/run/claimward-helper.sock` on Linux and the BSDs, `C:\ProgramData\Claimward\helper.sock` on Windows. Override: `CLAIMWARD_HELPER_SOCKET` |

**macOS note (v0.17.0).** A stock Mac's `/var/run` is `root:daemon drwxrwxr-x`
without the sticky bit, so a member of group `daemon` could swap the socket (and
steal the app's bearer token); the helper refuses to listen in a directory
somebody other than root can write, and v0.16.0 therefore could not start on
any stock Mac. The macOS default is now `/var/db/claimward-helper/helper.sock`
(`/var/db` is `root:wheel 0755`, so nobody but root can swap a directory made in
it). The helper creates the directory itself (0755, root:wheel) and refuses, with
a message naming it, one that is a symlink, not a directory, not owned by root or
writable by group or others. An overridden path (`socket_path`,
`CLAIMWARD_HELPER_SOCKET`) is never created for you, only checked: its directory
must be root's alone. App and helper must be the same version, since they
share the default.

`CLAIMWARD_HELPER_SOCKET` is the only environment override; the v0.9 variables
(`CLAIMWARD_SERVER`, `CLAIMWARD_AUTH_PROVIDER`, `CLAIMWARD_GITHUB_CLIENT_ID`,
`CLAIMWARD_OIDC_*`) are gone.

Several servers may be connected at once, one tunnel each on every platform,
on one deterministic interface per server (`wgtun.InterfaceName(url)`): macOS
`utunN` (the kernel numbers it), Linux `cw-` and ten hex digits of the URL's
SHA-256 (13 bytes, within the 15 of `IFNAMSIZ`), Windows the Wintun adapter
`Claimward <host> <6 hex>`. Reconnecting a server replaces its interface, a
leftover of that name is removed before it is created, and a TUN device goes
with its process, so a crashed helper leaves nothing on Linux. A server that announces `exclusive` is refused
while any other is connected, and any other is refused while an exclusive one
is: `appcore` and the helper both return `*exclusive.Error`, which names the
blocking server. Sessions are stored per server (canonical URL + provider id),
and requests carry `Claimward-Provider`.

### Failover groups (v0.16.0)

A group is an ordered list of at least two mutually independent, equivalent
servers (a server is in at most one group). Connecting any member (`Connect`,
or `ConnectGroup(name)`) keeps **one** tunnel, through the first member that
answers; when it stops answering, the client enrolls on the next.

- **Never two tunnels.** A server connected on its own cannot join a group
  (`AddGroup` refuses: disconnect it first). A tunnel a member already holds
  when the group is connected (the app restarted under it) is adopted: the
  first held member in priority order carries the group, the others come down.
  Removing a server always takes down the tunnel it holds.

- **Approval is per member.** Each member goes through the same helper check
  as a server connected alone (pre-approved or approved by the OS); a member
  that is not approved is skipped with its error and is never asked to
  enroll. Membership approves nothing.
- **Detection.** Every 5 s the active member is checked: the helper still
  holds its tunnel and its discovery document answers within 5 s. Three
  consecutive failures (about 15 s, up to about 30 s when each check waits for
  its 5 s probe to time out) trigger the failover; one healthy check
  resets the count. A failed renewal alone (an expired session, a 5xx) does
  not.
- **Sticky.** A primary that comes back is not returned to while the current
  member is healthy; disconnect and connect the group to start again from the
  top. The member that just failed is tried last.
- **Nobody answers.** Passes repeat with a backoff of about 2 s (the first wait
  after a failover can be longer) doubling to 60 s,
  until the group is disconnected, unless every failure needs the person (not
  approved, not signed in, tenant or provider to choose, exclusive): then the
  group stops and says why.
- **Consequences.** The servers have their own address pools: a failover
  changes the tunnel address and breaks the TCP sessions that ran through the
  old tunnel. Every member needs its own sign-in (`LoginGroup` signs in at
  each member that answers): a session is never copied from one member to
  another, because an identity provider may rotate refresh tokens and two
  copies of one would invalidate each other. A member not signed in is
  skipped with `ErrNotSignedIn`.
- **Limits.** A member whose data plane died while its discovery document
  still answers is not detected. Removing a standby member with
  `RemoveServer` keeps the active member's tunnel up. A member that is connected on
  its own when its group is created is not adopted: disconnect it first.
- The switch is `appcore`'s, not the helper's: `appcore` holds the sessions
  and bearers, the helper stays unaware of groups. `Status.Groups` and
  `ServerStatus.Group/Standby` (and `appvm.ServerRow`) show the active member.
- The file stays version 2; a client older than v0.16.0 ignores `groups` and
  drops it when it rewrites the file.

The helper's own `helper.json` takes `servers` (optional pre-approval), `approvals` (the approved-servers file), `keys` (the directory of held WireGuard keys), `group` (default
`admin` on macOS, `claimward` on Linux, `Claimward Users` on Windows) and
`socket`.

## Notes

- The session store (`pkg/tokenstore`) never holds the tokens or the device
  key in clear. macOS: the session is sealed with AES-256-GCM and the key sits
  in the login Keychain (item `claimward` / `session-key`). Windows: the
  session is a DPAPI blob (`session.dpapi`) only that user can open. Linux:
  as macOS, with the key in the Secret Service (`secret-tool`, from
  libsecret). Files live under the config dir (`os.UserConfigDir()`/claimward).
  A `session.json` written by an earlier version is moved into the store on
  first load and deleted; that is one attempt, and if the store refuses it the
  file is deleted anyway (sign in again), never kept and never read twice.
  **There is no plaintext fallback.** With no usable secret store (no Secret
  Service on a headless Linux machine, a locked or unavailable Keychain, a DPAPI
  failure) signing in fails with `ErrNoSecretStore`, whose message says what to
  install or unlock (on Linux: a Secret Service provider such as gnome-keyring
  or KeePassXC, and `secret-tool`); the session is not kept even in memory, and
  no session file is written. `CLAIMWARD_ALLOW_PLAINTEXT_SESSION`, which v0.4.0
  honoured, is ignored from v0.5.0 (breaking for setups that relied on it).
  Tests of other packages use `tokenstore.UseMemory()`, a store held in memory.
- Creating the tun device and changing routes (`pkg/wgtun`) require elevated
  privileges; each app delegates this to its privileged helper (`pkg/helper`).
- `pkg/wgtun` implements macOS, Linux and Windows. On Windows the device is a
  **Wintun** adapter named `Claimward`: `wintun.dll` (https://www.wintun.net,
  signed by WireGuard LLC) must sit beside the executable that calls
  `wgtun.Up`, which the Windows app's packaging takes care of. Address,
  routes, DNS and MTU are set through `winipcfg` (the IP Helper API, pure Go,
  `CGO_ENABLED=0`), as WireGuard for Windows does.
- DNS push from the server is applied on Windows; on macOS and Linux it is
  carried in the protocol but not yet applied by `wgtun` — TODO.

## License

BSD 3-Clause — see [LICENSE](LICENSE).
