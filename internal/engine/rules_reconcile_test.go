package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/quinlan102/homeport/internal/model"
	"github.com/quinlan102/homeport/internal/notify"
	"github.com/quinlan102/homeport/internal/store"
)

// A copy of internal/agent's fake, because test files cannot be shared
// between packages. Keep the two in step.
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

// engineWithRules builds an armed frontend and runs applySystemConfig against
// the fake rule list, so the test starts where a live frontend does.
func engineWithRules(t *testing.T) (*Engine, *ruleKernel, *bytes.Buffer) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	cfg := model.Defaults()
	cfg.Mode = model.ModeArmed
	e := New(log, st, notify.New(log), cfg, []byte("secret"), t.TempDir())
	k := newRuleKernel()
	e.real = k
	e.runner = k
	e.ifaceExists = func(string) bool { return true }
	e.active = 1
	e.applySystemConfig(context.Background())
	// applySystemConfig installs a path's probe route only where the interface
	// really exists on the machine running the test; seed them all, so the
	// per-path route repair beside the rule pass has nothing to do.
	k.mu.Lock()
	for _, p := range cfg.Paths {
		k.routes[fmt.Sprintf("10.99.0.2/32|%d", p.Table)] = "10.99.0.2/32 dev " + p.Iface + " src 10.99.0.1"
	}
	k.mu.Unlock()
	return e, k, &logs
}

// The frontend runs on the same kind of host as the backend that lost every
// rule to systemd-networkd, and here the loss is worse to diagnose: without the
// probe rules each prober measures whichever tunnel main points at instead of
// its own, so three paths read healthy over one link, and without the control
// rule the backend cannot report in. Every rule applySystemConfig installed
// must come back on the next tick, measured against what it actually wrote.
func TestReconcileRestoresEveryFrontendRuleAFlushRemoved(t *testing.T) {
	e, k, logs := engineWithRules(t)
	installed := k.listing()
	for _, want := range []string{
		"fwmark 0x100 lookup 100", // control channel
		"fwmark 0x101 lookup 101", "fwmark 0x103 unreachable",
	} {
		if !strings.Contains(installed, want) {
			t.Fatalf("applySystemConfig did not install %q, so this test would not cover it:\n%s", want, installed)
		}
	}

	ctx := context.Background()
	e.reconcileRouting(ctx) // the confirming pass after an apply
	if got := k.listing(); got != installed {
		t.Fatalf("the confirming pass changed an intact rule list:\nbefore:\n%s\nafter:\n%s", installed, got)
	}

	k.flush()
	e.reconcileRouting(ctx)

	if got := k.listing(); got != installed {
		t.Errorf("rules not restored after a flush:\nwant:\n%s\ngot:\n%s", installed, got)
	}
	if !strings.Contains(logs.String(), "restored policy-routing rules") {
		t.Errorf("the repair was not reported:\n%s", logs.String())
	}

	k.resetCalls()
	e.reconcileRouting(ctx)
	if got := k.ruleCalls(); len(got) != 1 || got[0] != "ip rule show" {
		t.Errorf("an unchanged rule list cost %d rule commands, want the one listing: %v", len(got), got)
	}
}

// A revert removes the rules on purpose, and the latch already keeps the
// reconciler away. The rule pass must hold the same line from its own state,
// so that a revert is not undone by a listing that has simply changed.
func TestReconcileRulesLeavesARevertedFrontendAlone(t *testing.T) {
	e, k, _ := engineWithRules(t)
	e.Revert(context.Background())
	if e.rulesOwned {
		t.Error("revert left the reconciler owning rules it has just removed")
	}

	k.flush()
	k.resetCalls()
	e.reconcileRouting(context.Background())
	if got := k.ruleCalls(); len(got) != 0 {
		t.Errorf("reconcile touched the rules of a reverted frontend: %v", got)
	}
}

// A frontend that boots ahead of wg-quick installs its control rule only once
// a tunnel appears, and the rule pass is what installs it. That is the apply
// being finished, not something removing a rule, so it must not raise the
// warning or the Activity event that exist to say the rules were flushed:
// a warning on every such boot is how an operator learns to ignore the one
// that means it.
func TestAControlRuleInstalledAfterBootIsNotReportedAsRemoved(t *testing.T) {
	e, k, logs := engineWithRules(t)

	// The state applySystemConfig leaves when no tunnel existed yet: probe rules
	// in, no control rule.
	k.mu.Lock()
	kept := k.rules[:0]
	for _, r := range k.rules {
		if !strings.Contains(r.sel, "fwmark 0x100 ") {
			kept = append(kept, r)
		}
	}
	k.rules = kept
	k.mu.Unlock()
	e.ifaceExists = func(string) bool { return false }

	ctx := context.Background()
	e.reconcileRouting(ctx)
	if strings.Contains(logs.String(), "cannot restore") {
		t.Errorf("a frontend waiting for its tunnels was reported as a failed repair:\n%s", logs.String())
	}

	e.ifaceExists = func(string) bool { return true }
	e.reconcileRouting(ctx)

	if !strings.Contains(k.listing(), "fwmark 0x100 lookup 100") {
		t.Fatalf("the control rule was not installed once a tunnel appeared:\n%s", k.listing())
	}
	if strings.Contains(logs.String(), "something on this host removed them") {
		t.Errorf("installing the control rule after boot was reported as a removal:\n%s", logs.String())
	}
	events, err := e.st.Events(10)
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Message, "policy-routing rules") {
			t.Errorf("installing the control rule after boot wrote an event: %q", ev.Message)
		}
	}
}
