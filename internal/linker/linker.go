// Package linker is the agent for a host that holds an overlay address but
// terminates no tunnels.
//
// It is deliberately the smallest of the three. A linker makes no decisions,
// answers no probes, meters nothing, and never learns which tunnel is carrying
// traffic - it only has to put replies onto the backend, and the backend
// already tracks the active path. Everything that makes failover-backend
// non-trivial exists to serve probing and decision handling, and none of it
// applies here.
//
// What it does is install two rules and then keep re-checking them:
//
//	ip rule  add from 10.99.0.3 lookup 200
//	ip route replace default via <backend LAN> table 200
//
// plus the overlay address itself on a dummy interface, for the same reason the
// other two hosts use one: the address must not belong to any link that can go
// away.
package linker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/quinlan102/homeport/internal/model"
	"github.com/quinlan102/homeport/internal/sysx"
)

// reconcileInterval matches the other two agents. Anything the kernel drops -
// the table's default route goes with the LAN interface if it bounces - is back
// within this long.
const reconcileInterval = 10 * time.Second

// Linker is the agent.
type Linker struct {
	log    *slog.Logger
	boot   model.Bootstrap
	runner sysx.Runner

	// Egress state, in two halves on purpose. egressWant is the last list the
	// frontend pushed; egressHave is the list actually installed, recorded only
	// once the kernel has taken it. They differ only after a failed attempt.
	//
	// One value would not do, and recording it up front was a real bug: the
	// list was marked applied before `nft -f` had run, so a failure - the LAN
	// interface not up yet at boot being the ordinary one - left the agent
	// believing the networks were on the overlay when they were not. Nothing
	// retried, because a push arrives once per configuration version and this
	// host's own reconcile never looked at egress, so the containers stayed on
	// the local service until somebody happened to save settings again.
	//
	// egressKnown separates "never been told anything" from "told an empty
	// list", which are different instructions.
	mu          sync.Mutex
	egressKnown bool
	egressWant  []string
	egressHave  []string
	egressOK    bool

	// returnOK is the same idea for the marking table: recorded only once
	// `nft -f` has taken it, so a load that failed is retried by reconcile
	// instead of being believed. It also gates the mark rule, which must never
	// go in without it - see ensureReturnPath.
	returnOK bool

	// applyMu serialises the shell-outs themselves. Both the control session
	// and the reconcile loop can reach applyEgress, and two runs interleaving
	// would race `nft -f` against `ip rule add` for the same table.
	applyMu sync.Mutex

	// The rule pass, guarded by applyMu. rulesConfirmed says a pass has found
	// the full set at least once, which separates a rule something removed
	// from one that had not gone in yet, and rulesFailing marks a streak of
	// failed repairs. See reconcileRules.
	rulesConfirmed bool
	rulesFailing   bool
}

// table is the routing table this host uses for overlay traffic.
//
// From the bootstrap file rather than the control channel, because the rule and
// route it names are what carry that channel - the agent cannot be told a value
// it needs in order to be told anything.
func (l *Linker) table() int {
	if l.boot.Linker.Table != 0 {
		return l.boot.Linker.Table
	}
	return sysx.DefaultLinkerTable
}

// New builds a linker from its bootstrap file.
func New(log *slog.Logger, boot model.Bootstrap) *Linker {
	return &Linker{
		log:    log,
		boot:   boot,
		runner: &sysx.ExecRunner{Log: log},
	}
}

// Run installs the plumbing and then reconciles it until the context is done.
//
// There is no observe mode here, and that is not an oversight. The other two
// agents have one because their rules move published traffic the moment they
// exist. These rules match only packets sourced from this host's overlay
// address, and nothing on the box uses that address unless a service was
// deliberately bound to it - so on a host where nothing has opted in, the rules
// are inert. What actually directs traffic here is the frontend's DNAT, which
// has its own observe mode and is where the decision belongs.
func (l *Linker) Run(ctx context.Context) error {
	l.apply(ctx)

	// The control channel is what carries the egress networks down. It is not
	// required for anything else: routing published traffic works whether or
	// not the frontend is reachable, which is the property that lets a linker
	// keep serving through a frontend restart.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); l.runControlClient(ctx) }()

	tick := time.NewTicker(reconcileInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-tick.C:
			l.reconcile(ctx)
		}
	}
}

// applyEgress installs the source NAT for container networks the frontend has
// named for this host.
//
// Called from the control session's goroutine on every push, and from the
// reconcile loop when a previous attempt failed. It shells out, which is why it
// must not be called from anywhere that also has to stay responsive - but
// neither of those callers has anything else to do meanwhile.
func (l *Linker) applyEgress(ctx context.Context, cidrs []string) {
	l.mu.Lock()
	l.egressKnown = true
	l.egressWant = append([]string(nil), cidrs...)
	unchanged := l.egressOK && equalStrings(l.egressHave, cidrs)
	l.mu.Unlock()
	if unchanged {
		return
	}

	l.applyMu.Lock()
	defer l.applyMu.Unlock()

	// Parsed once, here, and carried down: the branch that decides and the
	// ruleset that is written must not be able to disagree about what usable
	// meant. The backend's applyEgress states the same rule, and for a while
	// the two disagreed about the case that matters most.
	usable := sysx.EgressNetworks(cidrs)
	if len(usable) != len(cidrs) {
		l.log.Warn("ignoring egress networks that are not IPv4 networks",
			"asked", cidrs, "usable", usable)
	}
	// A list that is not empty as sent and is empty as parsed is a fault, not
	// an instruction. The backend already treats it as one - see its
	// applyEgress - and this agent used to read it as "the feature is off" and
	// take a working ruleset down: containers lost their tunnel egress and the
	// server browser started advertising the house's address, on the word of a
	// push nothing honest produces. Recorded as handled, deliberately: the
	// parse of a fixed list is deterministic, so a retry every reconcile tick
	// could never succeed and would only repeat this line every ten seconds.
	// An empty list as sent still reaches installEgress and still removes the
	// rules - that one is the instruction.
	if len(cidrs) > 0 && len(usable) == 0 {
		l.log.Error("cannot pull networks onto the overlay: none of them are IPv4 networks; "+
			"leaving the egress rules as they are",
			"networks", cidrs)
		l.mu.Lock()
		l.egressHave = append([]string(nil), cidrs...)
		l.egressOK = true
		l.mu.Unlock()
		return
	}

	if err := l.installEgress(ctx, usable); err != nil {
		l.mu.Lock()
		l.egressOK = false
		l.mu.Unlock()
		l.log.Error("egress networks not installed; this host's containers stay on the local service",
			"networks", cidrs, "err", err,
			"hint", "retried on the next reconcile tick")
		return
	}

	// Recorded only now the kernel has accepted it, so a failure is retried
	// rather than remembered as a success.
	l.mu.Lock()
	l.egressHave = append([]string(nil), cidrs...)
	l.egressOK = true
	l.mu.Unlock()

	// On what was installed, not on what arrived: entries the parse could not
	// use were dropped on the way in, and naming them here as routed would
	// have the journal disagree with the kernel.
	if len(usable) == 0 {
		l.log.Info("no egress networks configured for this host; source NAT removed")
	} else {
		l.log.Info("egress networks installed", "networks", usable,
			"source", l.boot.Linker.OverlayIP)
	}
}

// installEgress does the work, and reports whether the system took it. Split
// out so applyEgress has exactly one success path to commit on.
//
// It takes the parsed list, not the pushed one: applyEgress filters through
// sysx.EgressNetworks exactly once and carries the result down, so this
// function, its early-out and the ruleset builder cannot disagree about what
// usable meant. An empty list here is therefore an instruction - the pushed
// list was empty - because applyEgress refuses the all-unusable case before
// this is called. Acting on it matters: keyed the other way, the mark rule
// went in and an empty ruleset was loaded over whatever table was already
// there, and a marked packet with no ruleset behind it is the leak the
// ordering below exists to prevent.
func (l *Linker) installEgress(ctx context.Context, usable []string) error {
	if len(usable) == 0 {
		sysx.RemoveLinkerEgressRuleset(ctx, l.runner, l.boot.Linker.BackendLAN, l.table())
		return nil
	}

	// Discovered rather than configured: the interface that carries the route
	// to the backend is the one these packets leave by, so asking the kernel
	// cannot be wrong in the way a typed interface name can.
	iface, err := sysx.LanIfaceTo(ctx, l.runner, l.boot.Linker.BackendLAN)
	if err != nil {
		return fmt.Errorf("cannot determine which interface reaches the backend at %s: %w",
			l.boot.Linker.BackendLAN, err)
	}
	if iface == "" {
		return fmt.Errorf("no route to the backend at %s, so no interface to scope the source NAT to",
			l.boot.Linker.BackendLAN)
	}

	// Rules first, ruleset second, as the backend does it. The ruleset is what
	// starts marking packets, and a marked packet with no lookup rule and no
	// refusal behind it falls through to main and leaves by this host's own
	// internet, where Docker's masquerade binds the flow to that address for
	// good. Loading the ruleset first reopened that window on every boot and
	// every retry, for exactly as long as the two rule adds took.
	if err := sysx.EnsureLinkerEgressRule(ctx, l.runner, l.boot.Linker.BackendLAN, l.table()); err != nil {
		return fmt.Errorf("install the egress mark rule: %w", err)
	}
	ruleset := sysx.BuildLinkerEgressRuleset(usable, iface, l.boot.Linker.OverlayIP, l.boot.Overlay.Subnet)
	// Networks and an interface, so the only way back is an overlay address the
	// generator would not render. LoadBootstrap refuses that now, and this is
	// the second lock on the same door: an empty ruleset is a zero-byte file
	// that `nft -f` accepts, so passing it on would latch egressOK against a
	// table that was never created and retryEgress would never look again.
	if ruleset == "" {
		return fmt.Errorf("no egress ruleset could be built for overlay address %q",
			l.boot.Linker.OverlayIP)
	}
	if _, err := sysx.ApplyLinkerEgressRuleset(ctx, l.runner, l.boot.StateDir, ruleset); err != nil {
		return fmt.Errorf("load the egress source NAT: %w", err)
	}
	return nil
}

// retryEgress re-attempts an install the kernel refused last time.
//
// A push arrives once per configuration version, so without this a transient
// failure is permanent: the frontend has nothing more to say, and the agent
// would sit believing it had been told something it never managed to apply.
func (l *Linker) retryEgress(ctx context.Context) {
	l.mu.Lock()
	pending := l.egressKnown && !(l.egressOK && equalStrings(l.egressHave, l.egressWant))
	want := append([]string(nil), l.egressWant...)
	l.mu.Unlock()
	if !pending {
		return
	}
	l.applyEgress(ctx, want)
}

// reconcileRules puts back any policy-routing rule this agent installed that
// is no longer in the kernel, and says so.
//
// The same pass the backend and the frontend run, for the same cause:
// systemd-networkd by default deletes every rule it did not create whenever it
// starts, and an unattended upgrade restarts it. The overlay rule and the
// return mark rule were already put back every tick, in silence; the egress
// lookup and its refusal were not put back at all, because retryEgress covers
// an install that failed and this one had succeeded. The egress table is not
// lost that way, so it went on marking container traffic 0x301 with neither
// the lookup nor the refusal behind it, and a marked packet fell through to
// main and left by this host's own internet - the leak the rules-before-ruleset
// ordering in installEgress exists to prevent, reached from the other side.
//
// The full pass runs every tick, unlike the backend's and the frontend's, and
// that is not an oversight: this agent always re-ensured its rules every tick,
// and the Ensure helpers carry a retry the rule listing cannot see. A change of
// linker.table leaves a stray rule into the old table as the marker that the
// old table still holds this system's default route; ensurePinnedRule keeps
// that marker whenever the cleanup fails and returns success. Gated on the
// listing changing, the marker would be recorded as the confirmed state and
// the cleanup never tried again - the host's own second-ISP table left
// pointing at the backend for good. Under applyMu, so a push cannot add or
// remove rules between the two listings and have its own work reported as a
// restoration, or remove egress between the table being read and the rule
// going back.
func (l *Linker) reconcileRules(ctx context.Context) {
	l.applyMu.Lock()
	defer l.applyMu.Unlock()
	li := l.boot.Linker

	before, err := sysx.RuleListing(ctx, l.runner)
	if err != nil {
		l.rulesFailed(err)
		return
	}

	var errs []error
	if err := sysx.EnsureLinkerRule(ctx, l.runner, li.OverlayIP, li.BackendLAN, l.table()); err != nil {
		errs = append(errs, fmt.Errorf("overlay rule: %w", err))
	}
	// Only where the table it selects is loaded: the rule on its own is
	// plumbing that reads as correct in `ip rule` for a table never built.
	if l.returnPathOK() {
		if err := sysx.EnsureLinkerMarkRule(ctx, l.runner, li.BackendLAN, l.table()); err != nil {
			errs = append(errs, fmt.Errorf("return mark rule: %w", err))
		}
	}
	// Wherever the egress table is loaded, asked of the kernel rather than of
	// the last push: a push whose networks all failed to parse leaves the
	// previous table in place and marking, and so does a later install that
	// failed. With no table there is nothing to protect, and this must not be
	// what gives a host the rule.
	if loaded, err := sysx.TableLoaded(ctx, l.runner, sysx.NFTLinkerEgressTable); err != nil {
		errs = append(errs, fmt.Errorf("read the egress table: %w", err))
	} else if loaded {
		if err := sysx.EnsureLinkerEgressRule(ctx, l.runner, li.BackendLAN, l.table()); err != nil {
			errs = append(errs, fmt.Errorf("egress rule: %w", err))
		}
	}

	after, readErr := sysx.RuleListing(ctx, l.runner)
	if readErr == nil {
		if added := sysx.AddedRules(before, after); len(added) > 0 {
			if l.rulesConfirmed {
				l.log.Warn("restored policy-routing rules that were missing from the kernel; "+
					"unless a failed rule install was logged just before this, something on this host removed them",
					"rules", added,
					"hint", "systemd-networkd deletes rules it did not create unless "+
						"ManageForeignRoutingPolicyRules=no is set - see deploy/SETUP.md")
			} else {
				l.log.Info("installed policy-routing rules that were missing from the kernel; "+
					"no pass had confirmed them yet, so this is most likely the install being finished",
					"rules", added,
					"hint", "if it follows a systemd-networkd restart, see deploy/SETUP.md")
			}
		}
	}

	if err := errors.Join(append(errs, readErr)...); err != nil {
		l.rulesFailed(err)
		return
	}
	if l.rulesFailing {
		l.rulesFailing = false
		l.log.Info("policy-routing rules are complete again")
	}
	l.rulesConfirmed = true
}

// rulesFailed reports a rule pass that could not finish, once per streak: it
// is retried every ten seconds, and a line per attempt would push everything
// else out of the journal for as long as the fault lasted.
func (l *Linker) rulesFailed(err error) {
	if l.rulesFailing {
		return
	}
	l.rulesFailing = true
	l.log.Error("cannot restore the policy-routing rules; this host's overlay traffic "+
		"or container egress may be leaving by the wrong route. Retrying every tick",
		"err", err)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ensureReturnPath installs the connection-marking table and the rule that
// depends on it, as one thing.
//
// Containers cannot bind the overlay address - it does not exist in their
// namespace - so they are published by Docker DNAT and their replies come back
// carrying the container's own address, which the source rule cannot match.
// Marking the connection on the way in is what lets the reply be routed on the
// way out. Costs nothing where no container is published: nothing is addressed
// to the overlay address unless the frontend sends it.
//
// The table and the rule are a pair and are installed as one, which is the
// whole reason this is a function rather than four lines in each caller.
// Nothing sets the mark unless the table is loaded, so the rule on its own
// selects a table for traffic that can never carry it: plumbing that reads as
// correct in `ip rule` while the thing it serves was never built. apply used to
// guard that and reconcile used to install the rule unconditionally, so the
// guard lasted until the next tick and no longer.
//
// An empty ruleset is the same hazard as the egress one: `nft -f` loads a
// zero-byte file without complaint, so passing it on would report success over
// a table that was never created. LoadBootstrap refuses the address that gets
// here, so this is the second lock on the same door rather than the only one.
func (l *Linker) ensureReturnPath(ctx context.Context) {
	li := l.boot.Linker

	returnRules := sysx.BuildLinkerReturnRuleset(li.OverlayIP)
	if returnRules == "" {
		l.log.Error("cannot build return marking; containerised services published here will time out",
			"overlay_ip", li.OverlayIP, "hint", "linker.overlay_ip is not an IPv4 address")
		return
	}
	if _, err := sysx.ApplyLinkerReturnRuleset(ctx, l.runner, l.boot.StateDir, returnRules); err != nil {
		// Left unrecorded, so reconcile comes back for it. Before this, a load
		// that failed at boot was never retried while its rule was kept
		// perpetually fresh, which is the pairing inverted.
		l.log.Error("cannot install return marking; containerised services published here will time out",
			"err", err)
		return
	}
	l.mu.Lock()
	l.returnOK = true
	l.mu.Unlock()

	if err := sysx.EnsureLinkerMarkRule(ctx, l.runner, li.BackendLAN, l.table()); err != nil {
		l.log.Error("cannot install the return mark rule", "err", err)
	}
}

// returnPathOK reports whether the marking table is loaded, which is what
// decides between rebuilding it and merely keeping its rule fresh.
func (l *Linker) returnPathOK() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.returnOK
}

// apply installs everything, unconditionally. Each step is idempotent.
func (l *Linker) apply(ctx context.Context) {
	ov := l.boot.Overlay
	li := l.boot.Linker

	if err := sysx.EnsureOverlayAddress(ctx, l.runner, li.OverlayIP, ov.Device); err != nil {
		l.log.Error("cannot establish the overlay address; nothing published to this host will work",
			"address", li.OverlayIP, "device", ov.Device, "err", err)
	}
	if err := sysx.EnsureLinkerRule(ctx, l.runner, li.OverlayIP, li.BackendLAN, l.table()); err != nil {
		l.log.Error("cannot install the overlay policy rule; replies will leave by the LAN default route",
			"address", li.OverlayIP, "err", err)
	}
	if err := sysx.EnsureLinkerRoute(ctx, l.runner, li.BackendLAN, l.table()); err != nil {
		l.log.Error("cannot point the overlay table at the backend",
			"backend", li.BackendLAN, "err", err)
	}

	// Containers cannot bind the overlay address - it does not exist in their
	// namespace - so they are published by Docker DNAT and their replies come
	// back carrying the container's own address, which the source rule above
	// cannot match. Marking the connection on the way in is what lets the reply
	// be routed on the way out. Costs nothing where no container is published:
	// nothing is addressed to the overlay address unless the frontend sends it.
	l.ensureReturnPath(ctx)

	// Not set, only reported. On a host with one route to the internet the
	// reverse lookup for a client address resolves to the same interface the
	// packet arrived on, so filtering passes and there is nothing to fix. On a
	// multi-homed box it may not, and this is the first thing to suspect - but
	// turning it off system-wide is a change to a machine that is somebody's
	// server first and a linker second, so it is theirs to make.
	if on, err := sysx.RPFilterOn(ctx, l.runner); err == nil && on {
		l.log.Warn("reverse-path filtering is on system-wide",
			"hint", "harmless on a host with a single route to the internet; suspect it first if published traffic arrives but is never answered")
	}
}

// reconcile re-reads the kernel and reinstalls only what is missing.
//
// The route is the part that actually goes: it points at a neighbour rather
// than a device, so the kernel drops it if the LAN interface bounces, and
// nothing would ever put it back. The address and the rule survive most things
// but cost one read each to confirm.
func (l *Linker) reconcile(ctx context.Context) {
	ov := l.boot.Overlay
	li := l.boot.Linker

	if err := sysx.EnsureOverlayAddress(ctx, l.runner, li.OverlayIP, ov.Device); err != nil {
		l.log.Error("overlay address missing and could not be restored",
			"address", li.OverlayIP, "err", err)
	}
	// The marking table and its rule, retried whole while the table has never
	// loaded. An nftables table is not lost with an interface the way a rule
	// or a route is, so there is nothing to repair in the ordinary case and no
	// reason to reload it every tick; once it is in, reconcileRules keeps its
	// rule.
	if !l.returnPathOK() {
		l.ensureReturnPath(ctx)
	}

	// An egress install the kernel refused is retried here, because nothing
	// else would: the frontend pushes once per configuration version, so a
	// transient failure at boot - most often the LAN interface not up yet, so
	// there is no route to the backend to scope the source NAT to - would
	// otherwise last until somebody saved settings again.
	l.retryEgress(ctx)

	// After the two installs above, so that finishing one of them is not then
	// reported as a rule something removed.
	l.reconcileRules(ctx)

	via, err := sysx.LinkerRouteVia(ctx, l.runner, l.table())
	if err != nil {
		l.log.Warn("cannot read the overlay table", "err", err)
		return
	}
	if via == li.BackendLAN {
		return
	}
	if err := sysx.EnsureLinkerRoute(ctx, l.runner, li.BackendLAN, l.table()); err != nil {
		l.log.Error("cannot restore the route to the backend", "backend", li.BackendLAN, "err", err)
		return
	}
	l.log.Warn("restored the overlay route to the backend",
		"backend", li.BackendLAN, "was", via)
}

// Revert removes the two rules this agent installed and nothing else.
//
// The overlay address stays. A service may still be bound to it, and taking an
// address out from under a listening process turns a routing change into a
// crash - which is not what somebody running a revert is asking for.
//
// Stop this host's unit before running it. This is a separate process and
// cannot tell a running agent anything, while reconcile re-reads the kernel
// every ten seconds and puts back the overlay rule, the mark rule and the route
// to the backend. The result is a host that is half reverted and says it is
// clean.
func (l *Linker) Revert(ctx context.Context) {
	sysx.RemoveLinkerEgressRuleset(ctx, l.runner, l.boot.Linker.BackendLAN, l.table())
	sysx.RemoveLinkerReturnRuleset(ctx, l.runner, l.boot.Linker.BackendLAN, l.table())
	sysx.RemoveLinkerRouting(ctx, l.runner, l.boot.Linker.OverlayIP, l.boot.Linker.BackendLAN, l.table())
	l.log.Warn("removed the overlay policy rule and table",
		"note", "the overlay address is left in place; anything bound to it is still listening",
		"hint", "if failover-linker.service is still running, its reconciler puts the routing "+
			"back within ten seconds: stop the unit and run this again")
}
