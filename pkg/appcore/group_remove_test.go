package appcore

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// RemoveGroup changes the configuration and stops the run in one step: while
// the tunnel comes down, the group can no longer be connected.
func TestRemoveGroupLeavesNoGapToConnectIn(t *testing.T) {
	c, vs, _ := fourServers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	vs[0].onDeregister = func() {
		go func() { res <- c.ConnectGroup(ctx, "campus") }()
	}
	if err := c.RemoveGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-res:
		if !errors.Is(err, ErrUnknownGroup) {
			t.Errorf("ConnectGroup in the gap: %v, want ErrUnknownGroup", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connect in the gap never answered")
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 || only(t, c, vs[0].URL).Connected || len(c.Config().Groups) != 0 {
		t.Errorf("%d runs, tunnel up %v, groups %v", n, only(t, c, vs[0].URL).Connected, c.Config().Groups)
	}
}

func threeMembers(t *testing.T) (*Core, []*vpnServer) {
	t.Helper()
	var asked []string
	var vs []*vpnServer
	for _, n := range []string{"Campus", "Lab", "Annex"} {
		vs = append(vs, newVPNServer(t, n, false, &asked))
	}
	c := worldOf(t, vs...)
	groupWorld(t, c, vs...)
	return c, vs
}

// A removal that cannot be saved changes nothing: the group stays, its run
// stays, and the tunnel stays up.
func TestARemoveGroupThatCannotBeSavedChangesNothing(t *testing.T) {
	c, vs := threeMembers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	c.save = func(*Config) error { return errors.New("disk full") }
	if err := c.RemoveGroup(ctx, "campus"); err == nil {
		t.Fatal("a removal that could not be saved was reported as done")
	}
	g := groupOf(t, c)
	if g.State != "connected" || g.Active != vs[0].URL {
		t.Errorf("the group was disturbed: %+v", g)
	}
	if !only(t, c, vs[0].URL).Connected {
		t.Error("the tunnel was taken down")
	}
	c.save = func(*Config) error { return nil }
}

// Removing a standby member takes it out of the group; the tunnel through the
// active member and the supervisor are not touched.
func TestRemovingAStandbyMemberKeepsTheActiveTunnel(t *testing.T) {
	c, vs := threeMembers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	before := c.runs["campus"]
	c.mu.Unlock()
	if err := c.RemoveServer(ctx, vs[1].URL); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	after := c.runs["campus"]
	c.mu.Unlock()
	g := groupOf(t, c)
	if before == nil || before != after || g.State != "connected" || g.Active != vs[0].URL || len(g.Servers) != 2 {
		t.Fatalf("the group was disturbed: %+v", g)
	}
	if !only(t, c, vs[0].URL).Connected {
		t.Error("the active tunnel was taken down")
	}
	for _, s := range c.Config().Servers {
		if s.URL == vs[1].URL {
			t.Error("the standby is still configured")
		}
	}
	// The supervisor must not try the removed member after a failover.
	vs[0].down.Store(true)
	eventually(t, "failover to the remaining member", func() bool { return groupOf(t, c).Active == vs[2].URL })
}

// A standby member leaving a two-member group dissolves it, but the active
// tunnel stays up, as a server connected alone.
func TestDissolvingAGroupByAStandbyKeepsTheActiveTunnel(t *testing.T) {
	c, vs, _ := fourServers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveServer(ctx, vs[1].URL); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 || len(c.Config().Groups) != 0 || !only(t, c, vs[0].URL).Connected {
		t.Fatalf("%d runs, groups %v, active up %v", n, c.Config().Groups, only(t, c, vs[0].URL).Connected)
	}
}

// Removing the ACTIVE member stops the group and takes its tunnel down.
func TestRemovingTheActiveMemberStopsTheGroup(t *testing.T) {
	c, vs := threeMembers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveServer(ctx, vs[0].URL); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if n != 0 || only(t, c, vs[1].URL).Connected || only(t, c, vs[2].URL).Connected {
		t.Fatalf("%d runs: %+v", n, c.Status().Servers)
	}
	if g := groupOf(t, c); g.State != "disconnected" || len(g.Servers) != 2 {
		t.Fatalf("%+v", g)
	}
}

// Removing a member of a searching group stops the search.
func TestRemovingAMemberWhileSearchingStopsTheSearch(t *testing.T) {
	c, vs := threeMembers(t)
	ctx := context.Background()
	for _, v := range vs {
		v.down.Store(true)
	}
	_ = c.ConnectGroup(ctx, "campus")
	if g := groupOf(t, c); g.State != "searching" {
		t.Fatalf("setup: %+v", g)
	}
	// While searching nobody is active, so no member is a standby: a connect
	// to the removed one may be in flight, and the run stops with it.
	if err := c.RemoveServer(ctx, vs[1].URL); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	n := len(c.runs)
	c.mu.Unlock()
	if g := groupOf(t, c); n != 0 || g.State != "disconnected" {
		t.Errorf("%d runs, group %+v", n, g)
	}
}

// ConnectGroup and RemoveGroup racing leave no run behind a removed group.
func TestAConnectRacingARemovalLeavesNoRun(t *testing.T) {
	c, vs := threeMembers(t)
	ctx := context.Background()
	// Deterministic: a removal is started inside the window between the lookup
	// and the registration. With one critical section it waits for the lock and
	// then stops the run; with two locks it would finish first and strand a run.
	var rm sync.WaitGroup
	afterGroupLookup = func() {
		afterGroupLookup = nil
		rm.Add(1)
		go func() { defer rm.Done(); _ = c.RemoveGroup(ctx, "campus") }()
		time.Sleep(50 * time.Millisecond)
	}
	t.Cleanup(func() { afterGroupLookup = nil })
	_ = c.ConnectGroup(ctx, "campus")
	rm.Wait()
	c.mu.Lock()
	left := len(c.runs)
	c.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d runs left for a removed group", left)
	}
	if _, err := c.AddGroup("campus", vs[0].URL, vs[1].URL, vs[2].URL); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		done := make(chan struct{})
		go func() { _ = c.ConnectGroup(ctx, "campus"); close(done) }()
		_ = c.RemoveGroup(ctx, "campus")
		<-done
		c.mu.Lock()
		n := len(c.runs)
		c.mu.Unlock()
		if n != 0 {
			t.Fatalf("round %d: %d runs left for a removed group", i, n)
		}
		if _, err := c.AddGroup("campus", vs[0].URL, vs[1].URL, vs[2].URL); err != nil {
			t.Fatal(err)
		}
	}
}

// A run releasing its tunnel for a server that is no longer configured still
// asks the helper to take it down (the lookup by name would fail and leave it).
func TestReleasingAnOrphanForARemovedServerTakesItDown(t *testing.T) {
	c, vs := threeMembers(t)
	if err := c.ConnectGroup(context.Background(), "campus"); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	run := c.runs["campus"]
	saved := slices.Clone(c.cfg.Servers)
	c.cfg.Servers = nil
	c.mu.Unlock()
	c.releaseOrphan(run)
	c.mu.Lock()
	c.cfg.Servers = saved
	c.mu.Unlock()
	if only(t, c, vs[0].URL).Connected {
		t.Error("the tunnel of the removed server is still up")
	}
}

// RemoveServer, too, closes the gap: nothing connects the member between the
// configuration change and the tunnel coming down.
func TestRemoveServerLeavesNoGapToConnectIn(t *testing.T) {
	c, vs := threeMembers(t)
	ctx := context.Background()
	if err := c.ConnectGroup(ctx, "campus"); err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	vs[0].onDeregister = func() {
		go func() { res <- c.Connect(ctx, vs[0].URL) }()
	}
	if err := c.RemoveServer(ctx, vs[0].URL); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-res:
		if !errors.Is(err, ErrUnknownServer) {
			t.Errorf("connect in the gap: %v, want ErrUnknownServer", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connect in the gap never answered")
	}
}

// A run stopped while its pass enrolled takes down only the tunnel it owns: a
// newer run that connected the same member keeps it.
func TestAnOrphanedPassDoesNotTakeDownANewerRunsTunnel(t *testing.T) {
	c, vs, _ := fourServers(t)
	var newer *groupRun
	c.gt.afterFirst = func() {
		c.mu.Lock()
		old := c.runs["campus"]
		old.cancel()
		// A newer run took over and owns the very member the old pass connected.
		newer = &groupRun{name: "campus", cancel: func() {}, done: make(chan struct{}), members: map[string]string{}, active: vs[0].URL}
		c.runs["campus"] = newer
		c.owner[vs[0].URL] = newer
		c.mu.Unlock()
	}
	err := c.ConnectGroup(context.Background(), "campus")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if !only(t, c, vs[0].URL).Connected {
		t.Error("the old run took down the tunnel of the newer one")
	}
	c.mu.Lock()
	if c.runs["campus"] != newer {
		t.Error("the old run removed the newer run")
	}
	delete(c.runs, "campus")
	c.mu.Unlock()
}

// A name must be something a person can read: not blank, no line separators.
func TestGroupNamesThatCannotBeReadAreRefused(t *testing.T) {
	c, vs, _ := fourServers(t)
	for _, name := range []string{" ", "\t  ", "a b", "a b", " ", "a\x00b", "a​b"} {
		if _, err := c.AddGroup(name, vs[2].URL, vs[3].URL); err == nil {
			t.Errorf("name %q was accepted", name)
		}
	}
	if len(c.Config().Groups) != 1 {
		t.Fatalf("%+v", c.Config().Groups)
	}
}
