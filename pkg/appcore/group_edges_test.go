package appcore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/claimward/claimward-vpn-client/pkg/tokenstore"
)

func fourServers(t *testing.T) (*Core, []*vpnServer, *[]string) {
	t.Helper()
	var asked []string
	var vs []*vpnServer
	for _, n := range []string{"Campus", "Lab", "Annex", "Depot"} {
		vs = append(vs, newVPNServer(t, n, false, &asked))
	}
	c := worldOf(t, vs...)
	groupWorld(t, c, vs[0], vs[1])
	return c, vs, &asked
}

func TestGroupEditsAreRefusedAndKeptConsistent(t *testing.T) {
	c, vs, _ := fourServers(t)
	if _, ok := c.groupOfServer("::not a url"); ok || !strings.Contains(logOf(c), "is not a server URL") {
		t.Errorf("a bad URL is in a group, or passed unnoticed:\n%s", logOf(c))
	}
	// The URL itself is refused, not the group built around its empty shell.
	if _, err := c.AddGroup("x", "::not a url", vs[2].URL); err == nil || strings.Contains(err.Error(), "not a server you added") {
		t.Errorf("a bad URL: %v", err)
	}
	// Stopping a group that is not running is not an error, and not a crash.
	if err := c.DisconnectGroup(context.Background(), "campus"); err != nil {
		t.Errorf("%v", err)
	}
	// A refused group leaves nothing behind.
	if _, err := c.AddGroup("campus", vs[2].URL, vs[3].URL); err == nil {
		t.Error("a name twice was accepted")
	}
	if n := len(c.Status().Groups); n != 1 {
		t.Fatalf("%d groups after a refusal", n)
	}
	// A group that cannot be saved is not kept.
	c.save = func(*Config) error { return errors.New("disk full") }
	if _, err := c.AddGroup("annex", vs[2].URL, vs[3].URL); err == nil {
		t.Error("a group that could not be saved was accepted")
	}
	if n := len(c.Status().Groups); n != 1 {
		t.Fatalf("%d groups after a failed save", n)
	}
	c.save = func(*Config) error { return nil }
	if _, err := c.AddGroup("annex", vs[2].URL, vs[3].URL); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveGroup(context.Background(), "nope"); !errors.Is(err, ErrUnknownGroup) {
		t.Errorf("%v", err)
	}
	if err := c.RemoveGroup(context.Background(), "annex"); err != nil {
		t.Fatal(err)
	}
	if n := len(c.Status().Groups); n != 1 {
		t.Fatalf("%d groups after a removal", n)
	}
}

func TestLoginGroupNeedsAnAnsweringMember(t *testing.T) {
	c, vs, _ := fourServers(t)
	ctx := context.Background()
	if err := c.LoginGroup(ctx, "nope", ""); !errors.Is(err, ErrUnknownGroup) {
		t.Errorf("%v", err)
	}
	vs[0].down.Store(true)
	vs[1].down.Store(true)
	if err := c.LoginGroup(ctx, "campus", ""); err == nil || !strings.Contains(err.Error(), "no member of group campus answers") {
		t.Errorf("%v", err)
	}
}

// Connecting a connected group changes nothing: one supervisor, the same.
func TestConnectingTwiceKeepsOneSupervisor(t *testing.T) {
	c, _, _ := fourServers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	first := c.runs["campus"]
	c.mu.Unlock()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	second, n := c.runs["campus"], len(c.runs)
	c.mu.Unlock()
	if first == nil || first != second || n != 1 {
		t.Fatalf("%p %p %d", first, second, n)
	}
}

// DisconnectGroup during the first pass ends that pass: it is not left running
// with a tunnel and no supervisor.
func TestDisconnectDuringTheFirstPassEndsIt(t *testing.T) {
	c, vs, _ := fourServers(t)
	c.gt.probe = time.Minute
	vs[0].stall.Store(true)
	res := make(chan error, 1)
	go func() { res <- c.ConnectGroup(context.Background(), "campus") }()
	deadline := time.Now().Add(10 * time.Second)
	for vs[0].stalled.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first pass never reached the first member")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := c.DisconnectGroup(context.Background(), "campus"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-res:
		if err == nil {
			t.Error("ConnectGroup connected after DisconnectGroup")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ConnectGroup still running after DisconnectGroup")
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 || only(t, c, vs[0].URL).Connected {
		t.Errorf("%d supervisors, tunnel up: %v", n, only(t, c, vs[0].URL).Connected)
	}
}

// A first pass that succeeds after the run was stopped leaves no tunnel behind.
func TestAFirstPassThatOutlivesItsRunTakesItsTunnelDown(t *testing.T) {
	c, vs, _ := fourServers(t)
	c.gt.afterFirst = func() {
		c.mu.Lock()
		run := c.runs["campus"]
		c.mu.Unlock()
		run.cancel()
	}
	err := c.ConnectGroup(context.Background(), "campus")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if only(t, c, vs[0].URL).Connected {
		t.Error("the tunnel made by the orphaned pass is still up")
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 {
		t.Errorf("%d runs left", n)
	}
}

// A supervisor pass that succeeds after the group was stopped (the helper's
// connect cannot be cancelled, and the stop gave up waiting) takes its tunnel
// down: nothing owns it any more.
func TestASupervisorPassThatOutlivesItsRunTakesItsTunnelDown(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldOf(t, a, b)
	groupWorld(t, c, a, b)
	c.gt.afterPass = func() {
		c.mu.Lock()
		run := c.runs["campus"]
		c.mu.Unlock()
		run.cancel()
	}
	if err := c.ConnectGroup(context.Background(), "campus"); err != nil {
		t.Fatal(err)
	}
	a.down.Store(true)
	eventually(t, "the supervisor ended", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.runs) == 0
	})
	if only(t, c, a.URL).Connected || only(t, c, b.URL).Connected {
		t.Errorf("a tunnel is left up with no supervisor: %+v", c.Status().Servers)
	}
}

// A search that is stopped is not a refusal, and asks nobody.
func TestACancelledSearchAsksNobody(t *testing.T) {
	c, vs, asked := fourServers(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.ConnectGroup(ctx, "campus"); err == nil {
		t.Fatal("connected with a cancelled context")
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 {
		t.Errorf("%d supervisors after a cancelled connect", n)
	}
	g, _ := c.group("campus")
	run := &groupRun{members: map[string]string{}}
	ok, retry, err := c.pass(ctx, g, run, "")
	if ok || !retry || !errors.Is(err, context.Canceled) {
		t.Errorf("pass: %v %v %v", ok, retry, err)
	}
	if strings.Contains(logOf(c), "skipped") || len(run.members) != 0 {
		t.Errorf("a stopped pass judged a member:\n%s", logOf(c))
	}
	if wasAsked(asked, "Campus enroll hpc") || only(t, c, vs[0].URL).Connected {
		t.Error("a member was asked")
	}
}

func TestHealthJudgesTheTunnelAndTheHelper(t *testing.T) {
	c, vs, _ := fourServers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if !c.healthy(ctx, vs[0].URL) {
		t.Error("the active member is not healthy")
	}
	if c.healthy(ctx, vs[1].URL) {
		t.Error("a member with no tunnel is healthy")
	}
	vs[0].down.Store(true)
	if c.healthy(ctx, vs[0].URL) {
		t.Error("a member that does not answer is healthy")
	}
	// A helper that cannot be asked proves nothing against the server.
	dead := New(&Config{SocketPath: "/nonexistent/h.sock"})
	if !dead.healthy(ctx, vs[0].URL) {
		t.Error("an unreachable helper condemned the server")
	}
}

// A helper that cannot be asked holds no member: the group is made and
// connecting it adopts nothing.
func TestAnUnreachableHelperHoldsNoMember(t *testing.T) {
	dead := New(&Config{SocketPath: "/nonexistent/h.sock"})
	g := Group{Name: "g", Servers: []string{"https://a.example", "https://b.example"}}
	if h := dead.heldMembers(g); len(h) != 0 {
		t.Errorf("an unreachable helper holds %v", h)
	}
}

// A group name carries no control, C1 or bidi-format character.
func TestAGroupNameRefusesInvisibleCharacters(t *testing.T) {
	for _, n := range []string{"a\u0085b", "a‮b", "a\x00b", "a​b"} {
		cfg := &Config{Servers: []ServerEntry{{URL: "https://a.example"}, {URL: "https://b.example"}},
			Groups: []Group{{Name: n, Servers: []string{"https://a.example", "https://b.example"}}}}
		if err := cfg.validateGroups(); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
}

// When no member can ever connect (none approved) the supervisor ends, and
// says why, instead of searching for ever.
func TestTheSupervisorStopsWhenWaitingChangesNothing(t *testing.T) {
	var asked []string
	a, b := newVPNServer(t, "Campus", false, &asked), newVPNServer(t, "Lab", false, &asked)
	c := worldApproving(t, nil, a, b)
	groupWorld(t, c, a, b)
	g, _ := c.group("campus")
	run := &groupRun{name: "campus", cancel: func() {}, done: make(chan struct{}), members: map[string]string{}, active: b.URL}
	c.mu.Lock()
	c.runs["campus"] = run
	c.mu.Unlock()
	go c.supervise(context.Background(), g, run)
	select {
	case <-run.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the supervisor searches for ever")
	}
	if !strings.Contains(logOf(c), "stopped") {
		t.Errorf("no reason given:\n%s", logOf(c))
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 {
		t.Errorf("%d supervisors left", n)
	}
}

// Each reason a session cannot be used is told as itself, through the public
// Connect and Disconnect: not signed in, an unreadable store, a bad device key.
func TestConnectSaysWhySheCannotConnect(t *testing.T) {
	ctx := context.Background()
	// A store of its own, so that clearing the one session leaves it empty.
	t.Cleanup(tokenstore.UseMemory())
	c, _, url := world(t)
	key := tokenstore.Key(url, provID)

	// A device key that is not a key.
	if err := tokenstore.Save(key, &tokenstore.Session{Provider: provID, Bearer: "a.b.c", WGPrivateKey: "nope"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(ctx, url); err == nil || !strings.Contains(err.Error(), "device key invalid") {
		t.Errorf("a bad device key: %v", err)
	}

	// No session at all.
	tokenstore.Clear(key)
	if err := c.Connect(ctx, url); !errors.Is(err, ErrNotSignedIn) {
		t.Errorf("not signed in: %v", err)
	}
	if !strings.Contains(logOf(c), "connect: ") {
		t.Errorf("the refusal was not logged:\n%s", logOf(c))
	}

	// A store that cannot be read is not "not signed in".
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	p, err := tokenstore.Path()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(ctx, url); err == nil || errors.Is(err, ErrNotSignedIn) {
		_, serr := os.Stat(p)
		t.Errorf("an unreadable store: %v (%s: %v)", err, p, serr)
	}

	// An unknown server cannot be disconnected.
	if err := c.Disconnect(ctx, "https://127.0.0.1:1"); err == nil {
		t.Error("disconnected a server nobody added")
	}
}
