package appcore

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/helperclient"
	"github.com/claimward/claimward-vpn-client/pkg/hproto"
)

// fast is a pace for tests: failing over takes a few tens of milliseconds.
var fast = groupTiming{poll: 20 * time.Millisecond, probe: time.Second, threshold: 3,
	backoffMin: 10 * time.Millisecond, backoffMax: 40 * time.Millisecond}

// groupWorld is servers in a group (priority order), tenants chosen.
func groupWorld(t *testing.T, c *Core, servers ...*vpnServer) {
	t.Helper()
	ctx := context.Background()
	var urls []string
	for _, v := range servers {
		// An unapproved server cannot be asked its tenants by the helper.
		_, _ = c.Tenants(ctx, v.URL)
		_ = c.SetTenant(v.URL, "hpc")
		urls = append(urls, v.URL)
	}
	if _, err := c.AddGroup("campus", urls...); err != nil {
		t.Fatal(err)
	}
	c.gt = fast
	old := stopWait
	stopWait = time.Second
	t.Cleanup(func() { stopWait = old })
	t.Cleanup(func() { c.DisconnectAll(context.Background()) })
}

func groupOf(t *testing.T, c *Core) GroupStatus {
	t.Helper()
	gs := c.Status().Groups
	if len(gs) != 1 {
		t.Fatalf("groups: %+v", gs)
	}
	return gs[0]
}

// eventually waits for cond, up to five seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("never: %s", what)
}

func wasAsked(asked *[]string, want string) bool {
	worldMu.Lock()
	defer worldMu.Unlock()
	for _, a := range *asked {
		if a == want {
			return true
		}
	}
	return false
}

// The primary does not answer when the group is connected: the secondary
// carries it, and the primary is not asked to enroll.
func TestPrimaryDownConnectsTheSecondary(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	a.down.Store(true)
	if err := c.ConnectGroup(context.Background(), "campus"); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); g.Active != b.URL || g.State != "connected" || !strings.Contains(g.Members[0].Error, "not answering") {
		t.Fatalf("%+v", g)
	}
	if only(t, c, a.URL).Connected || !only(t, c, b.URL).Connected || only(t, c, b.URL).Group != "campus" {
		t.Fatalf("%+v", c.Status().Servers)
	}
	if wasAsked(&asked, "Campus enroll hpc") {
		t.Error("the server that does not answer was asked to enroll")
	}
}

// The active member stops answering while connected: after the threshold the
// group enrolls on the next, once; the primary coming back is NOT returned to
// (sticky) until the group is disconnected and connected again.
func TestFailoverThenStickyThenBackToThePrimaryOnReconnect(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); g.Active != a.URL {
		t.Fatalf("not the primary first: %+v", g)
	}
	a.down.Store(true)
	eventually(t, "failover to the secondary", func() bool { return groupOf(t, c).Active == b.URL })
	if g := groupOf(t, c); g.Failovers != 1 || g.LastFailover == nil {
		t.Fatalf("%+v", g)
	}
	if only(t, c, a.URL).Connected || !only(t, c, b.URL).Connected {
		t.Fatalf("exactly one tunnel: %+v", c.Status().Servers)
	}
	if !only(t, c, a.URL).Standby || only(t, c, b.URL).Standby {
		t.Fatalf("standby flags: %+v", c.Status().Servers)
	}
	// The primary is back: the group stays where it is.
	a.down.Store(false)
	time.Sleep(20 * fast.poll)
	if g := groupOf(t, c); g.Active != b.URL || g.Failovers != 1 {
		t.Fatalf("the group went back to the primary: %+v", g)
	}
	// Disconnect and connect again: from the top.
	if err := c.DisconnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); g.State != "disconnected" || g.Active != "" {
		t.Fatalf("%+v", g)
	}
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); g.Active != a.URL {
		t.Fatalf("a new connection starts at the primary: %+v", g)
	}
}

// One failed check does not make a failover: the member answers again before
// the threshold.
func TestAHiccupIsNotAFailover(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	// Deterministic: the member is down for exactly one check, because the
	// check's own hook brings it back before the next one. Five such hiccups
	// would reach the threshold of 3 if a passing check did not reset the count.
	checks := make(chan int, 64)
	c.gt.afterCheck = func(fails int) {
		if fails == 1 {
			a.down.Store(false)
		}
		select {
		case checks <- fails:
		default:
		}
	}
	if err := c.ConnectGroup(context.Background(), "campus"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		a.down.Store(true)
		// Skip passing checks made before the member went down, see the one
		// failed check, then the passing one that follows it.
		for _, want := range []int{1, 0} {
			for got := -1; got != want; {
				select {
				case got = <-checks:
					if got > 1 {
						t.Fatalf("hiccup %d: %d consecutive fails", i, got)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("hiccup %d: no check reported %d fails", i, want)
				}
			}
		}
	}
	if g := groupOf(t, c); g.Active != a.URL || g.Failovers != 0 {
		t.Fatalf("flapped: %+v", g)
	}
}

// No member answers: the connection fails, the group keeps searching with a
// backoff, and connects through the first that comes back.
func TestBothDownRetriesWithBackoff(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	a.down.Store(true)
	b.down.Store(true)
	if err := c.ConnectGroup(context.Background(), "campus"); err == nil {
		t.Fatal("connected to nothing")
	}
	if g := groupOf(t, c); g.State != "searching" || g.Active != "" {
		t.Fatalf("%+v", g)
	}
	for end := time.Now().Add(400 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if g := groupOf(t, c); g.State != "searching" {
			t.Fatalf("gave up: %+v", g)
		}
	}
	b.down.Store(false)
	eventually(t, "connected through the one that came back", func() bool { return groupOf(t, c).Active == b.URL })
	if g := groupOf(t, c); g.State != "connected" {
		t.Fatalf("%+v", g)
	}
}

// The backoff doubles up to its cap.
func TestBackoffIsExponentialAndCapped(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	c.gt.backoffMin, c.gt.backoffMax = 20*time.Millisecond, 80*time.Millisecond
	a.down.Store(true)
	b.down.Store(true)
	_ = c.ConnectGroup(context.Background(), "campus")
	time.Sleep(time.Second)
	// 20+40+80+80+… : well under the 50 passes a constant 20 ms would make,
	// well over the 3 of a wait that never ends.
	l := logOf(c)
	n := strings.Count(l, "trying again in 80ms")
	if n < 3 || n > 14 || !strings.Contains(l, "trying again in 40ms") {
		t.Fatalf("%d capped waits:\n%s", n, l)
	}
}

// A member the helper's system has not approved is skipped with an error; the
// group never asks it to enroll. Group membership approves nothing.
func TestAnUnapprovedMemberIsSkipped(t *testing.T) {
	var asked []string
	a, b, d := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked), newVPNServer(t, "Annex", false, &asked)
	c := worldApproving(t, []*vpnServer{a, d}, a, b, d)
	groupWorld(t, c, a, b, d)
	a.down.Store(true)
	if err := c.ConnectGroup(context.Background(), "campus"); err != nil {
		t.Fatalf("the third member is approved: %v", err)
	}
	g := groupOf(t, c)
	if g.Active != d.URL {
		t.Fatalf("%+v", g)
	}
	if g.Members[1].Error == "" || !strings.Contains(g.Members[1].Error, "approved") {
		t.Errorf("the skipped member's error: %q", g.Members[1].Error)
	}
	if wasAsked(&asked, "Lab enroll hpc") || wasAsked(&asked, "Campus enroll hpc") {
		t.Errorf("a member that must be skipped was asked to enroll: %v", asked)
	}
}

// Every member unapproved: nothing a retry changes, so the group stops and
// says why, and does not hold a supervisor.
func TestAllUnapprovedStopsAndSaysWhy(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldApproving(t, nil, a, b)
	groupWorld(t, c, a, b)
	err := c.ConnectGroup(context.Background(), "campus")
	if err == nil || helperclient.CodeOf(err) != hproto.ErrNotApproved {
		t.Fatalf("%v", err)
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 {
		t.Errorf("%d supervisors left", n)
	}
	g := groupOf(t, c)
	if g.State != "disconnected" {
		t.Errorf("%+v", g)
	}
	// The group stopped by itself; Status still says why each member was refused.
	for _, m := range g.Members {
		if !strings.Contains(m.Error, "approved") {
			t.Errorf("member %s lost its error: %q", m.URL, m.Error)
		}
	}
	// A new connect starts from a clean slate, and so does a disconnect.
	if err := c.DisconnectGroup(context.Background(), "campus"); err != nil {
		t.Fatal(err)
	}
	for _, m := range groupOf(t, c).Members {
		if m.Error != "" {
			t.Errorf("an error outlived the disconnect: %q", m.Error)
		}
	}
}

// Connecting a member through the plain API connects its group.
func TestConnectOnAMemberConnectsTheGroup(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	ctx := context.Background()
	if err := c.Connect(ctx, b.URL); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); g.Active != a.URL {
		t.Fatalf("the group starts at its first member, not the one named: %+v", g)
	}
	if err := c.Disconnect(ctx, b.URL); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); g.State != "disconnected" || only(t, c, a.URL).Connected {
		t.Fatalf("%+v", g)
	}
}

// A session is never copied between members: a member not signed in is
// skipped, whatever its siblings hold.
func TestASessionIsNotSharedWithinTheGroup(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	if err := c.Logout(context.Background(), b.URL); err != nil {
		t.Fatal(err)
	}
	a.down.Store(true)
	err := c.ConnectGroup(context.Background(), "campus")
	if !errors.Is(err, ErrNotSignedIn) {
		t.Fatalf("got %v, want ErrNotSignedIn", err)
	}
	if g := groupOf(t, c); g.Active != "" {
		t.Fatalf("%+v", g)
	}
}

func TestRemovingAMemberPrunesTheGroup(t *testing.T) {
	var asked []string
	a, b, d := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked), newVPNServer(t, "Annex", false, &asked)
	c := worldOf(t, a, b, d)
	groupWorld(t, c, a, b, d)
	if err := c.RemoveServer(context.Background(), d.URL); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); len(g.Servers) != 2 {
		t.Fatalf("%+v", g)
	}
	if err := c.RemoveServer(context.Background(), b.URL); err != nil {
		t.Fatal(err)
	}
	if gs := c.Status().Groups; len(gs) != 0 {
		t.Fatalf("a group of one survived: %+v", gs)
	}
	if _, ok := c.groupOfServer(a.URL); ok {
		t.Error("the last server is still in a group")
	}
}

// tunnelSet is the servers whose tunnel the helper holds, sorted.
func tunnelSet(t *testing.T, c *Core) []string {
	t.Helper()
	r, err := c.helper.Status()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, tn := range r.Tunnels {
		out = append(out, tn.ServerURL)
	}
	slices.Sort(out)
	return out
}

// ungrouped is a world of servers, tenants chosen, no group yet.
func ungrouped(t *testing.T, c *Core, servers ...*vpnServer) {
	t.Helper()
	for _, v := range servers {
		_, _ = c.Tenants(context.Background(), v.URL)
		_ = c.SetTenant(v.URL, "hpc")
	}
	c.gt = fast
	old := stopWait
	stopWait = time.Second
	t.Cleanup(func() { stopWait = old })
	t.Cleanup(func() { c.DisconnectAll(context.Background()) })
}

// A server connected on its own cannot join a group: the group would hold two
// tunnels. Once it is disconnected the group can be made.
func TestAConnectedServerCannotJoinAGroup(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	ungrouped(t, c, a, b)
	ctx := context.Background()
	if err := c.Connect(ctx, b.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddGroup("campus", a.URL, b.URL); !errors.Is(err, ErrMemberConnected) {
		t.Fatalf("got %v, want ErrMemberConnected", err)
	}
	if gs := c.Status().Groups; len(gs) != 0 {
		t.Fatalf("the refused group was made: %+v", gs)
	}
	if err := c.Disconnect(ctx, b.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddGroup("campus", a.URL, b.URL); err != nil {
		t.Fatal(err)
	}
}

// Tunnels members already hold when the group is connected (the app restarted
// under them) are adopted: the first in priority order is the group's active
// one, the others come down. The set of tunnels is exactly that one.
func TestConnectingAGroupAdoptsAHeldTunnelAndDropsTheOthers(t *testing.T) {
	var asked []string
	a, b, d := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked), newVPNServer(t, "Annex", false, &asked)
	c := worldOf(t, a, b, d)
	groupWorld(t, c, a, b, d)
	ctx := context.Background()
	// Below the group API, as a tunnel left from before the group existed.
	for _, u := range []string{b.URL, d.URL} {
		if err := c.connect(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if g := groupOf(t, c); g.Active != b.URL || g.State != "connected" {
		t.Fatalf("%+v", g)
	}
	if got := tunnelSet(t, c); !slices.Equal(got, []string{b.URL}) {
		t.Fatalf("tunnels %v, want only %s", got, b.URL)
	}
	// The adopted tunnel is the group's: disconnecting the group ends it.
	if err := c.DisconnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if got := tunnelSet(t, c); len(got) != 0 {
		t.Fatalf("tunnels left: %v", got)
	}
}

// Removing a standby member takes down the tunnel it holds, if any: the
// active member's tunnel stays, and no tunnel is left without a row.
func TestRemovingAStandbyMemberTakesItsTunnelDown(t *testing.T) {
	var asked []string
	a, b, d := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked), newVPNServer(t, "Annex", false, &asked)
	c := worldOf(t, a, b, d)
	groupWorld(t, c, a, b, d)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	// A standby member that holds a tunnel all the same.
	if err := c.connect(ctx, b.URL); err != nil {
		t.Fatal(err)
	}
	if got, want := tunnelSet(t, c), slices.Sorted(slices.Values([]string{a.URL, b.URL})); !slices.Equal(got, want) {
		t.Fatalf("setup: tunnels %v, want %v", got, want)
	}
	if err := c.RemoveServer(ctx, b.URL); err != nil {
		t.Fatal(err)
	}
	if got := tunnelSet(t, c); !slices.Equal(got, []string{a.URL}) {
		t.Fatalf("tunnels %v, want only the active %s", got, a.URL)
	}
	if g := groupOf(t, c); g.Active != a.URL || len(g.Servers) != 2 {
		t.Fatalf("%+v", g)
	}
}

func TestGroupValidation(t *testing.T) {
	base := func(g ...Group) *Config {
		return &Config{Servers: []ServerEntry{{URL: "https://a.example"}, {URL: "https://b.example"}, {URL: "https://c.example"}, {URL: "https://d.example"}}, Groups: g}
	}
	ok := Group{Name: "g", Servers: []string{"https://a.example", "https://b.example"}}
	// The reasons are told apart, not just refused.
	for want, g := range map[string][]Group{
		"listed twice": {{Name: "g", Servers: []string{"https://a.example", "https://a.example"}}},
		"two groups":   {ok, {Name: "h", Servers: []string{"https://b.example", "https://c.example"}}},
	} {
		if err := base(g...).Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
	}
	if err := base(ok, Group{Name: "g", Servers: []string{"https://c.example", "https://d.example"}}).Validate(); err == nil || !strings.Contains(err.Error(), "g is listed twice") {
		t.Errorf("a group name twice: %v", err)
	}
	if err := base(ok).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string][]Group{
		"no name":         {{Servers: ok.Servers}},
		"long name":       {{Name: strings.Repeat("x", 65), Servers: ok.Servers}},
		"control in name": {{Name: "a\nb", Servers: ok.Servers}},
		"one member":      {{Name: "g", Servers: []string{"https://a.example"}}},
		"unknown member":  {{Name: "g", Servers: []string{"https://a.example", "https://z.example"}}},
		"repeated member": {{Name: "g", Servers: []string{"https://a.example", "https://a.example"}}},
		"same name twice": {ok, {Name: "g", Servers: []string{"https://c.example", "https://d.example"}}},
		"in two groups":   {ok, {Name: "h", Servers: []string{"https://b.example", "https://c.example"}}},
	} {
		if err := base(g...).Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The file stays version 2: a file without groups reads as before, and one
// with groups round-trips.
func TestGroupsRoundTripInTheV2File(t *testing.T) {
	var cfg Config
	old := `{"version":2,"servers":[{"url":"https://a.example"},{"url":"https://b.example"}]}`
	if err := json.Unmarshal([]byte(old), &cfg); err != nil || len(cfg.Groups) != 0 {
		t.Fatalf("%v %+v", err, cfg)
	}
	cfg.Groups = []Group{{Name: "g", Servers: []string{"https://a.example", "https://b.example"}}}
	raw, err := json.Marshal(cfg)
	if err != nil || !strings.Contains(string(raw), `"groups"`) {
		t.Fatalf("%v %s", err, raw)
	}
	var back Config
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Groups) != 1 || back.Groups[0].Servers[1] != "https://b.example" {
		t.Fatalf("%v %+v", err, back)
	}
	cfg.Groups = nil
	raw, _ = json.Marshal(cfg)
	if strings.Contains(string(raw), "groups") {
		t.Errorf("an empty group list is written: %s", raw)
	}
}

func TestAnUnknownGroupIsRefused(t *testing.T) {
	c := New(&Config{})
	if err := c.ConnectGroup(context.Background(), "nope"); !errors.Is(err, ErrUnknownGroup) {
		t.Fatalf("%v", err)
	}
	if err := c.DisconnectGroup(context.Background(), "nope"); !errors.Is(err, ErrUnknownGroup) {
		t.Fatalf("%v", err)
	}
}
