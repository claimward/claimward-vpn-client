package appcore

// Failover groups.
//
// A Group is an ordered list of mutually independent, equivalent servers
// (each with its own address pool). Core holds exactly one tunnel for a
// connected group, through its active member; when that member stops
// answering, Core enrolls at the next one.
//
// The switch is Core's, not the helper's: Core holds the sessions and the
// bearers, knows the group, and can say which member the person sees. The
// helper stays unaware of groups and judges every member as it would a server
// connected alone: a member the system has not approved is refused by the
// helper (server_not_approved), and the group skips it with that error.
// Membership in a group never approves anything.
//
// Policy:
//   - Order is priority: the first member that can be connected is used.
//   - Sticky: once a lower-priority member is active, a primary that comes back
//     is NOT returned to; the tunnel (address, TCP sessions) is not disturbed a
//     second time for it. Disconnect and Connect the group to start again from
//     the top.
//   - A failover changes the tunnel address (the pools are independent) and
//     breaks the TCP sessions that ran through the old tunnel.
//   - No flapping: a member is given up on only after gt.threshold consecutive
//     failed checks, gt.poll apart; and the member that just failed is tried
//     last in the next pass.
//   - When no member can be connected the passes repeat with an exponential
//     backoff (gt.backoffMin doubling up to gt.backoffMax), unless every
//     failure is one a retry cannot change (not approved, not signed in,
//     tenant to choose, exclusive): then the group stops and says why.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/claimward/claimward-vpn-client/pkg/helperclient"
	"github.com/claimward/claimward-vpn-client/pkg/hproto"
	"github.com/claimward/claimward-vpn-client/pkg/secureurl"
)

// Group is a failover group: the URLs of servers the person added (Servers of
// the configuration), in priority order. A server belongs to at most one group.
type Group struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"`
}

// ErrUnknownGroup is a call naming a group that is not configured.
var ErrUnknownGroup = errors.New("not a group you made")

// ErrMemberConnected refuses a group made of a server that holds a tunnel on
// its own: the group would then hold two, and nothing would supervise the
// second. Disconnect the server first.
var ErrMemberConnected = errors.New("a server of the group is connected on its own: disconnect it first")

// heldMembers are the servers of g whose tunnel the helper holds, in priority
// order. A helper that cannot be asked reports none.
func (c *Core) heldMembers(g Group) []string {
	c.mu.Lock()
	helper := c.helper
	c.mu.Unlock()
	r, err := helper.Status()
	if err != nil {
		return nil
	}
	var held []string
	for _, u := range g.Servers {
		if slices.ContainsFunc(r.Tunnels, func(t hproto.Tunnel) bool { return t.ServerURL == u }) {
			held = append(held, u)
		}
	}
	return held
}

// maxGroupName bounds a group's name, in runes.
const maxGroupName = 64

func (c *Config) validateGroups() error {
	names := map[string]bool{}
	member := map[string]string{}
	for _, g := range c.Groups {
		if strings.TrimSpace(g.Name) == "" || utf8.RuneCountInString(g.Name) > maxGroupName || strings.ContainsFunc(g.Name, func(r rune) bool {
			// Zl and Zp are U+2028 and U+2029: line breaks that IsControl misses.
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
		}) {
			return fmt.Errorf("group %q: a name of 1 to %d printable characters is needed", g.Name, maxGroupName)
		}
		if names[g.Name] {
			return errors.New("group " + g.Name + " is listed twice")
		}
		names[g.Name] = true
		if len(g.Servers) < 2 {
			return errors.New("group " + g.Name + ": a failover group needs at least two servers")
		}
		for _, u := range g.Servers {
			if !slices.ContainsFunc(c.Servers, func(e ServerEntry) bool { return e.URL == u }) {
				return errors.New("group " + g.Name + ": " + u + " is not a server you added")
			}
			if other, ok := member[u]; ok {
				if other == g.Name {
					return errors.New("group " + g.Name + ": " + u + " is listed twice")
				}
				return errors.New(u + " is in two groups: " + other + " and " + g.Name)
			}
			member[u] = g.Name
		}
	}
	return nil
}

// groupTiming is the failover's pace.
type groupTiming struct {
	// poll is how often the active member is checked, probe bounds one check's
	// request, threshold is the consecutive failed checks that make it
	// unhealthy; backoffMin..backoffMax is the wait between passes that
	// connected nothing.
	poll, probe            time.Duration
	threshold              int
	backoffMin, backoffMax time.Duration
	// afterFirst, when set, runs between ConnectGroup's first pass and its
	// verdict: a seam for tests to stop the run at that instant.
	afterFirst func()
	// afterPass, when set, runs right after each of the supervisor's passes.
	afterPass func()
	// afterCheck, when set, runs after each health check of the active member
	// with the consecutive failed checks so far (0 = the check passed).
	afterCheck func(fails int)
}

var defaultGroupTiming = groupTiming{
	poll: 5 * time.Second, probe: 5 * time.Second, threshold: 3,
	backoffMin: 2 * time.Second, backoffMax: time.Minute,
}

// groupRun is a connected (or searching) group.
type groupRun struct {
	name   string
	cancel context.CancelFunc
	// done is closed when the supervisor has ended.
	done chan struct{}
	// The fields below are guarded by Core.mu.
	active       string
	members      map[string]string // last error per member ("" = none)
	failovers    int
	lastFailover time.Time
}

// GroupMember is one member of a group in Status.
type GroupMember struct {
	URL    string `json:"url"`
	Active bool   `json:"active,omitempty"`
	// Error is why the group last could not use the member ("" = none).
	Error string `json:"error,omitempty"`
}

// GroupStatus is one failover group in Status.
type GroupStatus struct {
	Name    string   `json:"name"`
	Servers []string `json:"servers"`
	// Active is the member the group is connected through ("" = none).
	Active string `json:"active,omitempty"`
	// State is "disconnected", "connected" or "searching" (no member could be
	// connected yet; passes go on with a backoff).
	State        string        `json:"state"`
	Members      []GroupMember `json:"members"`
	Failovers    int           `json:"failovers,omitempty"`
	LastFailover *time.Time    `json:"last_failover,omitempty"`
}

// group finds a configured group.
func (c *Core) group(name string) (Group, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.cfg.Groups {
		if g.Name == name {
			return Group{Name: g.Name, Servers: slices.Clone(g.Servers)}, nil
		}
	}
	return Group{}, ErrUnknownGroup
}

// groupOfURLLocked is the group a canonical URL belongs to. Caller holds c.mu.
func (c *Core) groupOfURLLocked(url string) (Group, bool) {
	for _, g := range c.cfg.Groups {
		if slices.Contains(g.Servers, url) {
			return Group{Name: g.Name, Servers: slices.Clone(g.Servers)}, true
		}
	}
	return Group{}, false
}

// groupOfServer is the group a server belongs to, by any spelling of its URL.
func (c *Core) groupOfServer(server string) (Group, bool) {
	canon, err := secureurl.Canonical(server)
	if err != nil {
		c.logf("group lookup: %q is not a server URL: %v", server, err)
		return Group{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.cfg.Groups {
		if slices.Contains(g.Servers, canon) {
			return Group{Name: g.Name, Servers: slices.Clone(g.Servers)}, true
		}
	}
	return Group{}, false
}

// AddGroup makes a failover group of servers already added, in priority order.
func (c *Core) AddGroup(name string, servers ...string) (Group, error) {
	g := Group{Name: name}
	for _, s := range servers {
		canon, err := secureurl.Canonical(s)
		if err != nil {
			return Group{}, err
		}
		g.Servers = append(g.Servers, canon)
	}
	if len(c.heldMembers(g)) > 0 {
		return Group{}, ErrMemberConnected
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.cfg.Groups
	c.cfg.Groups = append(slices.Clone(old), g)
	if err := c.cfg.validateGroups(); err != nil {
		c.cfg.Groups = old
		return Group{}, err
	}
	if err := c.persist(); err != nil {
		c.cfg.Groups = old
		return Group{}, err
	}
	return g, nil
}

// RemoveGroup disconnects a group and forgets it; its servers stay added. The
// group leaves the configuration and its run leaves c.runs in one critical
// section, so nothing can connect the group in between; the tunnel comes down
// after.
func (c *Core) RemoveGroup(_ context.Context, name string) error {
	c.mu.Lock()
	var members []string
	for _, g := range c.cfg.Groups {
		if g.Name == name {
			members = slices.Clone(g.Servers)
		}
	}
	old := c.cfg.Groups
	kept := slices.DeleteFunc(slices.Clone(old), func(g Group) bool { return g.Name == name })
	if len(kept) == len(old) {
		c.mu.Unlock()
		return ErrUnknownGroup
	}
	c.cfg.Groups = kept
	if err := c.persist(); err != nil {
		c.cfg.Groups = old
		c.mu.Unlock()
		return err
	}
	run := c.runs[name]
	delete(c.runs, name)
	delete(c.ended, name)
	c.mu.Unlock()
	c.logf("group %s: removed", name)
	var first error
	if run != nil {
		first = c.waitRun(run)
	}
	for _, u := range members {
		if err := c.disconnectURL(u); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// dropMemberLocked removes a server from its group, and the group with it
// when fewer than two servers remain. Caller holds c.mu.
func (c *Core) dropMemberLocked(url string) {
	var kept []Group
	for _, g := range c.cfg.Groups {
		g.Servers = slices.DeleteFunc(slices.Clone(g.Servers), func(s string) bool { return s == url })
		if len(g.Servers) >= 2 {
			kept = append(kept, g)
		}
	}
	c.cfg.Groups = kept
}

// groupStatuses is the groups of cfg, for Status.
func (c *Core) groupStatuses(cfg Config) []GroupStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []GroupStatus
	for _, g := range cfg.Groups {
		gs := GroupStatus{Name: g.Name, Servers: g.Servers, State: "disconnected"}
		run := c.runs[g.Name]
		if run != nil {
			gs.Active, gs.State = run.active, "searching"
			if run.active != "" {
				gs.State = "connected"
			}
			gs.Failovers = run.failovers
			if !run.lastFailover.IsZero() {
				t := run.lastFailover
				gs.LastFailover = &t
			}
		}
		for _, u := range g.Servers {
			m := GroupMember{URL: u, Active: run != nil && run.active == u}
			if run != nil {
				m.Error = run.members[u]
			} else {
				// A group that stopped by itself still says why.
				m.Error = c.ended[g.Name][u]
			}
			gs.Members = append(gs.Members, m)
		}
		out = append(out, gs)
	}
	return out
}

// LoginGroup signs in at every member that answers, one sign-in each: a session
// is never copied from one member to another, because an identity provider may
// rotate refresh tokens and two copies of one would invalidate each other. A
// member that does not answer is reported; the group is signed in if at least
// one member was.
func (c *Core) LoginGroup(ctx context.Context, name, providerID string) error {
	g, err := c.group(name)
	if err != nil {
		return err
	}
	var errs []error
	signed := 0
	for _, u := range g.Servers {
		pctx, cancel := context.WithTimeout(ctx, c.gt.probe)
		_, perr := c.discClient().Refresh(pctx, u)
		cancel()
		if perr == nil {
			perr = c.Login(ctx, u, providerID)
		}
		if perr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, perr))
			continue
		}
		signed++
	}
	if signed == 0 {
		return fmt.Errorf("no member of group %s answers: %w", name, errors.Join(errs...))
	}
	return nil
}

// ConnectGroup connects the group through its first usable member and keeps it
// connected: see the package's group policy. It returns nil once a member is
// connected, and also when the group is already running (a second call). When
// no member can be connected it returns why; if any failure is one a retry may
// change (a server not answering) the group keeps trying in the background
// with a backoff -- Status says "searching" -- until DisconnectGroup.
func (c *Core) ConnectGroup(ctx context.Context, name string) error {
	rctx, cancel := context.WithCancel(context.Background())
	run := &groupRun{name: name, cancel: cancel, done: make(chan struct{}), members: map[string]string{}}
	// The group is looked up and its run registered in one critical section: a
	// removal in between would leave a run for a group that no longer exists.
	c.mu.Lock()
	var g Group
	found := false
	for _, cg := range c.cfg.Groups {
		if cg.Name == name {
			g, found = Group{Name: cg.Name, Servers: slices.Clone(cg.Servers)}, true
		}
	}
	if !found {
		c.mu.Unlock()
		cancel()
		return ErrUnknownGroup
	}
	if c.runs[name] != nil {
		c.mu.Unlock()
		cancel()
		return nil
	}
	if afterGroupLookup != nil {
		afterGroupLookup()
	}
	c.runs[name] = run
	delete(c.ended, name)
	c.mu.Unlock()
	c.logf("group %s: connecting…", name)
	// The first pass ends when the caller gives up or when DisconnectGroup
	// cancels the run, whichever comes first.
	//
	// A tunnel a member already holds (the app restarted under it, or it was
	// connected before the group existed) is adopted as the group's: the first
	// held member in priority order stays, any other is taken down, so the
	// group never holds two.
	var ok, retry bool
	var perr error
	if held := c.heldMembers(g); len(held) > 0 {
		for _, u := range held[1:] {
			_ = c.disconnectURL(u)
		}
		c.mu.Lock()
		run.members[held[0]], run.active = "", held[0]
		c.owner[held[0]] = run
		c.mu.Unlock()
		c.logf("group %s: adopted the tunnel of %s", name, held[0])
		ok = true
	} else {
		pctx, pcancel := context.WithCancel(ctx)
		stop := context.AfterFunc(rctx, pcancel)
		ok, retry, perr = c.pass(pctx, g, run, "")
		stop()
		pcancel()
	}
	if c.gt.afterFirst != nil {
		c.gt.afterFirst()
	}
	if ok && rctx.Err() != nil {
		// DisconnectGroup gave up waiting for this pass: no supervisor will
		// ever own the tunnel it made, so take it down.
		c.releaseOrphan(run)
		ok, perr = false, rctx.Err()
	}
	if !ok && (!retry || ctx.Err() != nil || rctx.Err() != nil) {
		c.mu.Lock()
		c.endRunLocked(run)
		c.mu.Unlock()
		cancel()
		close(run.done)
		return perr
	}
	go c.supervise(rctx, g, run)
	if !ok {
		return perr
	}
	return nil
}

// DisconnectGroup stops keeping the group connected and takes its tunnel down.
func (c *Core) DisconnectGroup(_ context.Context, name string) error {
	g, err := c.group(name)
	if err != nil {
		return err
	}
	c.logf("group %s: disconnecting…", name)
	first := c.stopRun(name)
	for _, u := range g.Servers {
		if err := c.disconnect(u); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// endRunLocked removes a run that ended by itself and keeps why its members
// were refused, for Status. A run someone else already replaced or stopped
// leaves things alone. Caller holds c.mu.
func (c *Core) endRunLocked(run *groupRun) {
	if c.runs[run.name] != run {
		return
	}
	delete(c.runs, run.name)
	if len(run.members) > 0 {
		c.ended[run.name] = maps.Clone(run.members)
	}
}

// releaseOrphan takes down the tunnel of a run that was stopped while its pass
// enrolled: nothing supervises it any more. It does so only if this run is the
// tunnel's owner or nobody is: a newer run that connected the same member owns
// that tunnel, and keeps it.
func (c *Core) releaseOrphan(run *groupRun) {
	c.mu.Lock()
	up := run.active
	run.active = ""
	o := c.owner[up]
	c.mu.Unlock()
	if up == "" || (o != nil && o != run) {
		return
	}
	// By URL: the server may already be gone from the configuration.
	_ = c.disconnectURL(up)
}

// stopRun ends a group's supervisor and waits for it.
func (c *Core) stopRun(name string) error {
	c.mu.Lock()
	run := c.runs[name]
	delete(c.runs, name)
	delete(c.ended, name)
	c.mu.Unlock()
	if run == nil {
		return nil
	}
	return c.waitRun(run)
}

// waitRun cancels a run already taken out of c.runs and waits for it.
func (c *Core) waitRun(run *groupRun) error {
	run.cancel()
	select {
	case <-run.done:
		return nil
	case <-time.After(stopWait):
		return errors.New("the group's supervisor did not stop")
	}
}

// afterGroupLookup is a test seam, called between ConnectGroup's group lookup
// and its run registration; a test uses it to race a removal into that window.
var afterGroupLookup func()

// stopWait bounds how long stopping a supervisor is waited for.
var stopWait = 30 * time.Second

// stopAllGroups ends every supervisor.
func (c *Core) stopAllGroups() {
	c.mu.Lock()
	var names []string
	for n := range c.runs {
		names = append(names, n)
	}
	c.mu.Unlock()
	for _, n := range names {
		_ = c.stopRun(n)
	}
}

// permanent says a connection failure is one retrying changes nothing: the
// person has to act (approve the server, sign in, choose a tenant or a
// provider), or the server refuses by design.
func permanent(err error) bool {
	switch helperclient.CodeOf(err) {
	case hproto.ErrNotApproved, hproto.ErrIdentityChanged, hproto.ErrApprovalDenied, hproto.ErrExclusive:
		return true
	}
	return errors.Is(err, ErrTenantRequired) || errors.Is(err, ErrProviderRequired) ||
		errors.Is(err, ErrNotSignedIn) || errors.Is(err, ErrUnknownServer)
}

// pass tries every member once, in priority order but for avoid (the member
// that just failed), which goes last, and stops at the first that connects. It
// says whether one did, whether some failure may pass with time, and why not.
func (c *Core) pass(ctx context.Context, g Group, run *groupRun, avoid string) (connected, retry bool, err error) {
	order := slices.Clone(g.Servers)
	if i := slices.Index(order, avoid); i >= 0 {
		order = append(slices.Delete(order, i, i+1), avoid)
	}
	var errs []error
	for _, u := range order {
		if ctx.Err() != nil {
			// Stopped, not refused: the caller's own wait ends the search.
			return false, true, ctx.Err()
		}
		merr := c.tryMember(ctx, g, u)
		c.mu.Lock()
		if merr == nil {
			run.members[u], run.active = "", u
			if c.runs[g.Name] == run {
				// Only a run still in charge owns the tunnel it made.
				c.owner[u] = run
			}
			c.mu.Unlock()
			c.logf("group %s: connected through %s", g.Name, u)
			return true, false, nil
		}
		run.members[u] = merr.Error()
		c.mu.Unlock()
		c.logf("group %s: %s skipped: %v", g.Name, u, merr)
		errs = append(errs, fmt.Errorf("%s: %w", u, merr))
		if !permanent(merr) {
			retry = true
		}
	}
	return false, retry, errors.Join(errs...)
}

// tryMember connects one member: it must answer a discovery request in time
// (so a dead server costs one timeout, not the helper's whole enrolment one),
// then goes through the same path as a server connected alone, approval and
// exclusivity included.
func (c *Core) tryMember(ctx context.Context, g Group, url string) error {
	pctx, cancel := context.WithTimeout(ctx, c.gt.probe)
	_, err := c.discClient().Refresh(pctx, url)
	cancel()
	if err != nil {
		return fmt.Errorf("not answering: %w", err)
	}
	// A session is never copied from another member: the identity provider
	// may rotate refresh tokens, and two copies of one would revoke each other.
	return c.connect(ctx, url)
}

// healthy says whether the active member still carries the group: the helper
// holds its tunnel, and its server answers a discovery request in time. A
// helper that cannot be asked proves nothing about the server.
func (c *Core) healthy(ctx context.Context, url string) bool {
	c.mu.Lock()
	helper := c.helper
	c.mu.Unlock()
	r, err := helper.Status()
	if err != nil {
		return true
	}
	if !slices.ContainsFunc(r.Tunnels, func(t hproto.Tunnel) bool { return t.ServerURL == url }) {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, c.gt.probe)
	defer cancel()
	_, err = c.discClient().Refresh(pctx, url)
	return err == nil || ctx.Err() != nil
}

// sleep waits d, and says false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// supervise keeps a group connected until ctx ends or no member can be
// connected for a reason time does not change.
func (c *Core) supervise(ctx context.Context, g Group, run *groupRun) {
	defer close(run.done)
	defer func() {
		c.mu.Lock()
		c.endRunLocked(run)
		c.mu.Unlock()
	}()
	gt := c.gt
	var failed string
	fails, backoff, searchNow := 0, gt.backoffMin, false
	for {
		c.mu.Lock()
		active := run.active
		c.mu.Unlock()
		if active != "" {
			if !sleep(ctx, gt.poll) {
				return
			}
			if c.healthy(ctx, active) {
				fails = 0
				if gt.afterCheck != nil {
					gt.afterCheck(0)
				}
				continue
			}
			fails++
			if gt.afterCheck != nil {
				gt.afterCheck(fails)
			}
			c.logf("group %s: %s is not answering (%d of %d)", g.Name, active, fails, gt.threshold)
			if fails < gt.threshold {
				continue
			}
			fails = 0
			c.logf("group %s: failing over from %s", g.Name, active)
			_ = c.disconnect(active)
			c.mu.Lock()
			run.active, failed = "", active
			c.mu.Unlock()
			searchNow = true
		} else if !searchNow && !sleep(ctx, backoff) {
			return
		}
		searchNow = false
		// Members may have left the group since the last pass.
		if fg, err := c.group(g.Name); err == nil {
			g = fg
		}
		ok, retry, _ := c.pass(ctx, g, run, failed)
		if gt.afterPass != nil {
			gt.afterPass()
		}
		if ok && ctx.Err() != nil {
			// The group was stopped while this pass enrolled (the helper's
			// connect cannot be cancelled, and the stop gave up waiting): the
			// tunnel it made has no owner any more, so take it down, unless a
			// newer run has made it its own.
			c.releaseOrphan(run)
			return
		}
		if ok {
			backoff = gt.backoffMin
			if failed != "" {
				c.mu.Lock()
				run.failovers++
				run.lastFailover = time.Now()
				c.mu.Unlock()
				failed = ""
			}
			continue
		}
		if !retry {
			c.logf("group %s: no member can be connected, and waiting will not change that: stopped", g.Name)
			return
		}
		backoff = min(backoff*2, gt.backoffMax)
		c.logf("group %s: no member connected; trying again in %s", g.Name, backoff)
	}
}
