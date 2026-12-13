package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/quinlan102/homeport/internal/model"
	"github.com/quinlan102/homeport/internal/proto"
)

// ruleKernel models the one part of the kernel these tests are about: the
// policy-routing rule list. `ip rule add`, `del` and `show` (whole, and
// filtered by table) behave as iproute2 does. Routes are remembered just well
// enough to be read back, so the route repairs beside the rule pass see an
// intact host and stay quiet, and nftables tables just well enough for `nft
// list tables` to say which are loaded, because that is what decides whether
// an egress rule is still wanted. Every other command succeeds and answers
// nothing, which is how the rest of the apply is kept out of the way. A canned listing could not do this job - the point is to read back
// what the agent itself wrote, so that the reconciler is measured against
// applyPlumbing rather than against a list someone typed out.
type ruleKernel struct {
	mu       sync.Mutex
	rules    []kernelRule
	routes   map[string]string
	tables   map[string]bool
	calls    []string
	failAdds int
	applying bool
}

type kernelRule struct {
	pref int
	sel  string // as `ip rule show` prints it after the "pref:\t"
}

func newRuleKernel() *ruleKernel {
	k := &ruleKernel{applying: true, routes: map[string]string{}, tables: map[string]bool{}}
	k.flush()
	return k
}

// flush leaves exactly what a freshly booted host has, which is also what
// systemd-networkd leaves behind when it deletes every rule it did not create.
func (k *ruleKernel) flush() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.rules = []kernelRule{
		{0, "from all lookup local"},
		{32766, "from all lookup main"},
		{32767, "from all lookup default"},
	}
}

func (k *ruleKernel) Applying() bool { return k.applying }

func (k *ruleKernel) Run(_ context.Context, name string, args ...string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, name+" "+strings.Join(args, " "))
	if name == "ip" && len(args) >= 3 && args[0] == "route" {
		key, rest := routeKey(args[2:])
		switch args[1] {
		case "replace", "add":
			k.routes[key] = rest
		case "show":
			return k.routes[key], nil
		case "del":
			delete(k.routes, key)
		}
		return "", nil
	}
	if name == "nft" {
		k.nft(args)
		if len(args) == 2 && args[0] == "list" && args[1] == "tables" {
			var b strings.Builder
			for t := range k.tables {
				b.WriteString("table ip " + t + "\n")
			}
			return b.String(), nil
		}
		return "", nil
	}
	if name != "ip" || len(args) < 2 || args[0] != "rule" {
		return "", nil
	}
	switch args[1] {
	case "show":
		table := ""
		if len(args) == 4 && args[2] == "table" {
			table = args[3]
		}
		return k.render(table), nil
	case "add":
		if k.failAdds > 0 {
			k.failAdds--
			return "", errors.New("RTNETLINK answers: Operation not permitted")
		}
		pref, sel := parseRule(args[2:])
		k.rules = append(k.rules, kernelRule{pref, sel})
		return "", nil
	case "del":
		pref, sel := parseRule(args[2:])
		for i, r := range k.rules {
			if r.sel == sel && (pref < 0 || r.pref == pref) {
				k.rules = append(k.rules[:i], k.rules[i+1:]...)
				return "", nil
			}
		}
		return "", errors.New("RTNETLINK answers: No such file or directory")
	}
	return "", nil
}

// nft follows the tables a command loads or deletes: `nft -f <file>` is read
// line by line for `delete table ip X` and `table ip X {`, in order, which is
// the shape every generated ruleset has. Must be called with k.mu held.
func (k *ruleKernel) nft(args []string) {
	switch {
	case len(args) == 2 && args[0] == "-f":
		b, err := os.ReadFile(args[1])
		if err != nil {
			return
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			switch {
			case len(f) == 4 && f[0] == "delete" && f[1] == "table" && f[2] == "ip":
				delete(k.tables, f[3])
			case len(f) == 4 && f[0] == "table" && f[1] == "ip" && f[3] == "{":
				k.tables[f[2]] = true
			}
		}
	case len(args) == 4 && args[0] == "delete" && args[1] == "table" && args[2] == "ip":
		delete(k.tables, args[3])
	}
}

// routeKey names a route by its prefix and table, and returns the rest of the
// command as the line `ip route show` would print for it.
func routeKey(args []string) (string, string) {
	table := "main"
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "table" && i+1 < len(args) {
			table = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return args[0] + "|" + table, strings.Join(rest, " ")
}

func parseRule(args []string) (int, string) {
	pref := -1
	var sel []string
	for i := 0; i < len(args); i++ {
		if args[i] == "pref" && i+1 < len(args) {
			pref, _ = strconv.Atoi(args[i+1])
			i++
			continue
		}
		sel = append(sel, args[i])
	}
	s := strings.Join(sel, " ")
	if !strings.HasPrefix(s, "from ") {
		s = "from all " + s
	}
	return pref, s
}

// render must be called with k.mu held.
func (k *ruleKernel) render(table string) string {
	rs := append([]kernelRule(nil), k.rules...)
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].pref < rs[j].pref })
	var b strings.Builder
	for _, r := range rs {
		if table != "" && !strings.HasSuffix(r.sel, "lookup "+table) {
			continue
		}
		fmt.Fprintf(&b, "%d:\t%s\n", r.pref, r.sel)
	}
	return b.String()
}

func (k *ruleKernel) listing() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.render("")
}

func (k *ruleKernel) resetCalls() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = nil
}

func (k *ruleKernel) ruleCalls() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, c := range k.calls {
		if strings.HasPrefix(c, "ip rule ") {
			out = append(out, c)
		}
	}
	return out
}

// agentWithRules builds an armed backend carrying every rule this agent can
// install - linkers' subnet, container egress - and runs applyPlumbing against
// the fake rule list, so the test starts where a live backend does.
func agentWithRules(t *testing.T) (*Agent, *ruleKernel, *bytes.Buffer) {
	t.Helper()
	return agentWithRulesIn(t, true)
}

// agentWithRulesIn is agentWithRules with the mode chosen: an agent that was
// never armed never loaded its egress table.
func agentWithRulesIn(t *testing.T, armed bool) (*Agent, *ruleKernel, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	a := New(log, model.Bootstrap{
		PSK:      "secret",
		StateDir: t.TempDir(),
		Overlay:  model.OverlayConfig{FrontendIP: "10.99.0.1", BackendIP: "10.99.0.2", Device: "dummy0"},
	})
	k := newRuleKernel()
	k.applying = armed
	a.real = k
	a.runner = k
	a.ifaceExists = func(string) bool { return true }
	a.cfg = proto.BackendConfig{
		Mode: model.ModeArmed,
		Overlay: proto.OverlayInfo{
			FrontendIP: "10.99.0.1", BackendIP: "10.99.0.2", Subnet: "10.99.0.0/24",
		},
		Paths: []proto.PathInfo{
			{ID: 1, Name: "main", Iface: "wg-main", Table: 101, Mark: 0x101},
			{ID: 2, Name: "lte1", Iface: "wg-lte1", Table: 102, Mark: 0x102},
			{ID: 3, Name: "lte2", Iface: "wg-lte2", Table: 103, Mark: 0x103},
		},
		EgressCIDRs: []string{"172.19.0.0/16"},
	}
	a.haveCfg = true
	a.active = 1
	a.applyPlumbing(context.Background(), a.cfg)
	// applyPlumbing installs a path's reply route only where the interface
	// really exists on the machine running the test, so seed them all: the
	// host here is one with every tunnel up, and the per-path route repair
	// beside the rule pass must have nothing to do.
	k.mu.Lock()
	for _, p := range a.cfg.Paths {
		k.routes[fmt.Sprintf("10.99.0.1/32|%d", p.Table)] = "10.99.0.1/32 dev " + p.Iface + " src 10.99.0.2"
	}
	k.mu.Unlock()
	return a, k, &logs
}

// The fault this exists for, as it was found on a live backend: systemd-networkd
// restarted under an unattended upgrade and deleted every rule it had not
// created. The nftables tables survived, so containers went on being marked for
// the tunnel with no rule sending the mark anywhere, and left by the house's
// own address; replies to published services lost their way back down the
// tunnel; and nothing logged a word of it for four days. Every rule
// applyPlumbing installed must come back on the next tick, and the journal must
// say so - measured against what applyPlumbing actually wrote, so a rule added
// there and forgotten in the reconciler fails here.
func TestReconcileRestoresEveryRuleAFlushRemoved(t *testing.T) {
	a, k, logs := agentWithRules(t)
	installed := k.listing()
	for _, want := range []string{
		"fwmark 0x300 lookup 100", "fwmark 0x300 unreachable", // container egress
		"fwmark 0x200 lookup 100", // published replies from containers
		"from 10.99.0.2 lookup 100", "from 10.99.0.0/24 lookup 100",
		"fwmark 0x101 lookup 101", "fwmark 0x103 unreachable", // probes
		"to 10.99.0.0/24 lookup main", "from 10.99.0.1 lookup main",
	} {
		if !strings.Contains(installed, want) {
			t.Fatalf("applyPlumbing did not install %q, so this test would not cover it:\n%s", want, installed)
		}
	}

	ctx := context.Background()
	a.reconcileRouting(ctx) // the confirming pass after an apply
	if got := k.listing(); got != installed {
		t.Fatalf("the confirming pass changed an intact rule list:\nbefore:\n%s\nafter:\n%s", installed, got)
	}
	if strings.Contains(logs.String(), "restored policy-routing rules") {
		t.Fatalf("the confirming pass reported a repair on an intact host:\n%s", logs.String())
	}

	k.flush()
	a.reconcileRouting(ctx)

	if got := k.listing(); got != installed {
		t.Errorf("rules not restored after a flush:\nwant:\n%s\ngot:\n%s", installed, got)
	}
	if !strings.Contains(logs.String(), "restored policy-routing rules") ||
		!strings.Contains(logs.String(), "fwmark 0x300 lookup 100") {
		t.Errorf("the repair was not reported, or did not name what it restored:\n%s", logs.String())
	}
}

// The reconciler runs every ten seconds for the life of the process, so the
// rule pass has to cost next to nothing on a host where nothing is wrong: one
// read of the list, and no Ensure calls behind it.
func TestReconcileRulesIsOneReadWhileTheListIsUnchanged(t *testing.T) {
	a, k, _ := agentWithRules(t)
	ctx := context.Background()
	a.reconcileRouting(ctx) // confirming pass

	k.resetCalls()
	a.reconcileRouting(ctx)

	if got := k.ruleCalls(); len(got) != 1 || got[0] != "ip rule show" {
		t.Errorf("an unchanged rule list cost %d rule commands, want the one listing: %v", len(got), got)
	}
}

// A repair that fails must be tried again rather than written down as done.
// Recording the listing regardless would make the next tick see an unchanged
// list and conclude there was nothing to do, for good.
func TestReconcileRetriesARuleRepairTheKernelRefused(t *testing.T) {
	a, k, _ := agentWithRules(t)
	installed := k.listing()
	ctx := context.Background()
	a.reconcileRouting(ctx)

	k.flush()
	k.mu.Lock()
	k.failAdds = 1
	k.mu.Unlock()
	a.reconcileRouting(ctx)
	if k.listing() == installed {
		t.Fatal("the refused add did not leave anything missing; the test proves nothing")
	}

	a.reconcileRouting(ctx)
	if got := k.listing(); got != installed {
		t.Errorf("a refused repair was not retried on the next tick:\nwant:\n%s\ngot:\n%s", installed, got)
	}
}

// A backend that has never been armed never loaded its egress table, so a
// flush followed by a repair must not be what gives it the egress rule - that
// would be observe mode pulling containers onto the tunnel. Its probe rules
// still come back: observe mode has to go on measuring.
func TestReconcileRulesGivesNoEgressRuleToAHostWithoutTheTable(t *testing.T) {
	a, k, _ := agentWithRulesIn(t, false)
	if strings.Contains(k.listing(), "0x300") {
		t.Fatalf("an agent that was never armed installed an egress rule:\n%s", k.listing())
	}
	ctx := context.Background()

	k.flush()
	a.reconcileRouting(ctx)

	got := k.listing()
	if strings.Contains(got, "0x300") {
		t.Errorf("the repair gave an egress rule to a host with no egress table:\n%s", got)
	}
	if !strings.Contains(got, "fwmark 0x102 lookup 102") {
		t.Errorf("probe rules were not restored in observe mode:\n%s", got)
	}
}

// A disarm leaves the egress table loaded and marking (invariant 13), so the
// mode cannot be what decides whether its rule is restored. Decided that way,
// a flush on a disarmed backend left containers marked 0x300 with nothing
// routing or refusing the mark, and they left by the house's own address.
func TestReconcileRulesRestoresTheEgressRuleOfADisarmedBackend(t *testing.T) {
	a, k, _ := agentWithRules(t)
	if !strings.Contains(k.listing(), "fwmark 0x300 lookup 100") {
		t.Fatalf("the armed apply did not install the egress rule:\n%s", k.listing())
	}
	ctx := context.Background()
	a.reconcileRouting(ctx)

	// Disarmed: the runner stops applying, and nothing removes the table.
	k.mu.Lock()
	k.applying = false
	k.mu.Unlock()
	k.flush()
	a.reconcileRouting(ctx)

	got := k.listing()
	for _, want := range []string{"fwmark 0x300 lookup 100", "fwmark 0x300 unreachable"} {
		if !strings.Contains(got, want) {
			t.Errorf("the egress table is still loaded but %q was not restored:\n%s", want, got)
		}
	}
}

// An agent that has never installed anything - the reconcile tests that drive
// the struct directly - has no rules to defend, and must not start issuing
// rule commands because a listing differs from nothing.
func TestReconcileRulesDoesNothingBeforeAnApply(t *testing.T) {
	a, k, _ := agentWithRules(t)
	a.rulesOwned = false
	k.flush()
	k.resetCalls()

	a.reconcileRouting(context.Background())

	if got := k.ruleCalls(); len(got) != 0 {
		t.Errorf("reconcile issued rule commands before any apply: %v", got)
	}
}

// A repair the kernel keeps refusing must be reported once, not every ten
// seconds for as long as it lasts. And the rules one pass did manage to put
// back must still be named even though the pass as a whole failed: the next
// tick's listing already contains them, so there is no later chance.
func TestAFailingRuleRepairIsReportedOncePerStreak(t *testing.T) {
	a, k, logs := agentWithRules(t)
	installed := k.listing()
	ctx := context.Background()
	a.reconcileRouting(ctx) // confirming pass

	k.flush()
	k.mu.Lock()
	k.failAdds = 1 // the first add is refused, the rest go in
	k.mu.Unlock()
	a.reconcileRouting(ctx)
	if !strings.Contains(logs.String(), "restored policy-routing rules") {
		t.Errorf("rules restored by a pass that partly failed were not reported:\n%s", logs.String())
	}

	k.flush()
	k.mu.Lock()
	k.failAdds = 1 << 20
	k.mu.Unlock()
	for i := 0; i < 3; i++ {
		a.reconcileRouting(ctx)
	}
	if n := strings.Count(logs.String(), "cannot restore the policy-routing rules"); n != 1 {
		t.Errorf("a failing repair was reported %d times across one streak, want 1:\n%s", n, logs.String())
	}

	k.mu.Lock()
	k.failAdds = 0
	k.mu.Unlock()
	a.reconcileRouting(ctx)
	if got := k.listing(); got != installed {
		t.Errorf("rules not restored once the kernel accepted them:\nwant:\n%s\ngot:\n%s", installed, got)
	}
	if !strings.Contains(logs.String(), "policy-routing rules are complete again") {
		t.Errorf("the end of the failing streak was not reported:\n%s", logs.String())
	}
}
