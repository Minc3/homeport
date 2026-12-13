# homeport - orientation for an AI agent

Read this before changing anything. The design has several load-bearing
decisions that look like arbitrary complexity until you know why they are
there, and undoing one of them breaks the system in ways that are hard to
notice from a passing test run.

If you only read one section, read **Invariants** and **Why it is like this**.

---

## 1. What the system does

A Garry's Mod server and some websites are hosted on a Debian box at a house.
They are published to the internet from a Debian box in a datacentre. Between
the two are three WireGuard tunnels riding three different internet services -
a main fixed line, and two LTE services.

The job: give the datacentre box **one stable path** to the home box, and move
it between the three tunnels automatically when one fails, without players
being disconnected and without silently burning through LTE data caps.

```
                    Internet
                       │
              Debian FRONTEND  (datacentre, public IP, always reachable)
                       │
        ┌──────────────┼──────────────┐
     wg-main         wg-lte1        wg-lte2
        └──────────────┼──────────────┘
                    pfSense       (pins each tunnel to a fixed WAN, nothing more)
                       │
              Debian BACKEND    (terminates all three tunnels)
```

Two binaries: `failover-frontend` (the brain) and `failover-backend` (thin
helper). Plus `failoverctl`, a CLI over a local unix socket.

There is a fourth, `failover-linker`, and most sites never run it. It is for the
arrangement where the box terminating the tunnels is not the box doing the work:
a small dedicated backend that only routes, with the game servers and the
websites on separate machines behind it. **Treat it as an addon throughout.** A
site that has not configured one must generate byte-identical rules and
identical `ip` commands to a build that had never heard of it - see invariant
19.

**The frontend is authoritative for everything.** The backend makes no
decisions, has no web interface, and never needs to be logged into.

---

## 2. Working with the repo

```sh
go test ./...                    # all tests, no network or root needed
go vet ./...
gofmt -w ./cmd ./internal

# static linux/amd64, no CGO (modernc.org/sqlite is pure Go)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o build/failover-frontend ./cmd/failover-frontend

make build                       # frontend, backend, failoverctl
make linker                      # the optional extra-host agent, on its own
make deploy-frontend FRONTEND_HOST=root@dc
make deploy-backend  BACKEND_HOST=root@home
make deploy-linker   LINKER_HOST=root@gs1     # one host at a time
```

**The wire version is 2, and hosts do not interoperate across it.** The probe
MAC and the control handshake are domain separated (see §6), so an older
frontend's probes do not authenticate against a newer backend and neither
half of the handshake matches. Upgrade the backend first and the frontend
straight after: only the newer host can recognise the older one's probes as a
version mismatch rather than as a failed authentication, so that order puts the
accurate message on the host doing the reporting (`deploy/SETUP.md` §15 shows
both). In the window between them the frontend measures 100% loss on every path, the
dead-man behaviour keeps the installed route where it is, and published traffic
carries on over whichever tunnel was already active. Three dead paths in the
portal during an upgrade is that, not a fault, and it is not a reason to reach
for `revert`. Linkers can follow at leisure: an un-upgraded one keeps routing
what it was already routing and simply receives no egress pushes until it is
updated.

Rolling back goes host by host, in this order (see invariant 8):

```sh
failoverctl revert                            # frontend, first, agent running
systemctl stop failover-backend               # backend, second
failover-backend -revert
systemctl stop failover-linker                # each extra host, if any
failover-linker -revert
```

The frontend's revert needs its agent **up**, because it goes over the control
socket into the running engine, which is also what disarms it. It also latches
the engine: the probers stop and the reconciler and decision loop hold off
until the next settings save or mode change, because observe mode deliberately
repairs measurement plumbing and would otherwise reinstall the probe tables
within a tick of the revert removing them. A reverted frontend measures
nothing until it is told to resume. The latch is persisted (a `meta` key) and
honoured by the startup sequence, because the unit runs under `Restart=always`:
held only in memory, any crash between the revert and the `systemctl stop`
that follows brought the process back reinstalling everything the revert had
just removed. The portal says the hold out loud (`Status.Reverted`), since the
trackers freeze at whatever they last measured and the frozen cards otherwise
read as three healthy paths. The other two
need theirs **stopped**: those reverts are separate processes with no way to
tell a running agent anything, and the reconciler puts back everything it finds
missing within ten seconds. Reverting underneath a live agent leaves a host that
is half reverted and reports itself clean.

Removing an agent entirely is `sudo ./deploy/uninstall.sh` on each host, in that
same order. It runs the revert above first, while the binary that knows what it
installed is still there, and refuses to remove anything if that fails. Config
and state go with it unless `--keep-config` or `--keep-state` says otherwise;
WireGuard and the overlay address survive regardless.

- **Commit straight to `main`.** No feature branches, no PRs - this is a
  single-operator repo and the branch would only ever be merged by the person
  who wrote it. Do not create one "to be safe"; just commit.
- Go 1.25. Module `github.com/quinlan102/homeport`.
- **One external dependency**: `modernc.org/sqlite`. Keep it that way unless
  there is a strong reason - CGO must stay disabled so the binaries are static.
- Development happens on Windows, deployment is Debian. Linux-only code goes in
  `_linux.go` files with a `!linux` stub beside it (see `internal/sysx/mark_*.go`),
  so the tree still builds and tests on the dev machine.
- **No em dashes, anywhere.** Not in docs, code comments, portal text, help
  strings or generated files. Use a comma, a colon, a spaced hyphen or a new
  sentence instead. The docs and the portal have been purged of them more than
  once; writing a new one is a regression, not a style choice.
- **Line endings are LF everywhere**, pinned by `.gitattributes`. Without it
  `core.autocrlf` hands the Windows working tree CRLF while the blobs stay LF,
  and `gofmt -l` then reports every Go file as unformatted. The check above
  is then useless, and `gofmt -w` rewrites the tree, burying whatever change it was
  run alongside. If you clone and see that, your git predates the file: `git rm
  -r --cached . && git reset --hard` re-checks-out with the right endings.
- System interaction is done by shelling out to `ip`, `nft`, `wg` and `sysctl`
  rather than via netlink libraries. This is deliberate: the commands are the
  same ones an operator would type, so failures are diagnosable and the observe
  mode journal is human-readable.

---

## 3. The core mechanism, in one command

Everything else in this repo exists to decide *when* to run this:

```sh
ip route replace 10.99.0.2/32 dev wg-lte1 src 10.99.0.1
```

Both hosts carry a fixed overlay address on a **dummy interface**:

- frontend `10.99.0.1/32` on `dummy0`
- backend `10.99.0.2/32` on `dummy0`

Failover changes only the outgoing interface. The source and destination
addresses never change, so:

- conntrack keeps its entries - the DNAT binding for a player's UDP flow stays
  valid,
- the client's 5-tuple is untouched - srcds sees the same peer,
- established TCP connections stall for ~2s, retransmit, and continue.

That is why a failover is a brief freeze rather than a mass disconnect. If you
ever find yourself putting the overlay address on a tunnel interface, or adding
SNAT, or terminating traffic in a userspace proxy, you have destroyed this
property.

The three tunnels also each get their own routing table (101/102/103) and
fwmark, purely so the prober can reach the backend through **one specific
tunnel** regardless of which one is active.

---

## 4. Package map

| Package | Role |
|---|---|
| `internal/model` | Config and runtime types shared by the agents. `Defaults()` is the shipped configuration. `Bootstrap` is the tiny on-disk file each agent reads at startup. |
| `internal/proto` | Wire formats. The 66-byte authenticated probe packet, and the newline-delimited JSON control frames. |
| `internal/sysx` | Everything that touches the OS: `ip`/`nft`/`wg`/sysfs, plus the `Runner` abstraction that implements observe mode. |
| `internal/engine` | Frontend brain: probers, per-path health trackers, the selector, the applier, the control server. |
| `internal/agent` | Backend: probe responder, return-route management, LTE metering, control client. |
| `internal/linker` | Optional extra host: overlay address, one policy route to the backend, connection marking so containers can be published, a control client, a reconciler. No probes, no decisions, no metering. |
| `internal/qcache` | The Source query cache: answers A2S_INFO, A2S_PLAYER and A2S_RULES at the frontend from a cache refreshed off the real server, challenging every source first. Frontend-only; the backend and linker never link it. |
| `internal/quota` | Billing periods, metered-byte reconstruction, enforcement decisions. |
| `internal/store` | SQLite. Config, usage ledger, history, events, grants, users/sessions. |
| `internal/web` | Portal HTTP server, JSON API, config validation, embedded static assets. |
| `internal/notify` | Outbound alerts (ntfy / telegram / webhook). |

### Frontend files worth knowing

- `engine/engine.go` - the `Engine` struct and its `Run` loop. `selectPath` is
  the policy; `evaluate` computes blocks and applies the choice;
  `reconcileRouting` puts back what the kernel discarded (see invariant 18).
- `engine/tracker.go` - per-path health state machine. Knows nothing about
  priorities or quotas by design.
- `engine/prober.go` - one UDP prober per path, plus the sliding `Window` used
  for loss/RTT/jitter.
- `engine/control.go` - accepts the backend's connection, pushes config, folds
  in usage deltas.
- `sysx/route.go` - every routing command, with the addressing model explained
  in comments. Also the kernel readbacks the reconcilers depend on (`RouteVia`,
  `DefaultVia`, `RPFilterOff`), which report what is actually installed rather
  than what the agent believes it installed.
- `sysx/nft.go` - DNAT ruleset generation, plus the separate `failover_egress`
  source NAT and the Docker forward exceptions both of them need.
- `engine/blocklist.go` and `sysx/blocklist.go` - the feed-driven drop list.
  The engine half fetches, parses whole-or-nothing, refuses an implausible
  shrink and keeps the last good copy on disk; the sysx half renders a table
  of its own and, separately, the set contents. The separation is the feature:
  a refresh loads elements and never a rule.

### Backend files

- `agent/agent.go` - state, config application, `SetActivePath`, and
  `reconcileRouting`, which shares `applyLoop`'s goroutine so route repairs
  cannot race a decision being applied. Also `Revert`, the backend half of a
  rollback, reached by `failover-backend -revert` rather than over the control
  channel: revert is the panic button, and one a lost frame can press is not a
  panic button.
- `agent/responder.go` - probe replies, and applying the frontend's decision.
- `agent/meter.go` - counter sampling with on-disk buffering.
- `agent/client.go` - dials the frontend, reports upward.

### Linker files

- `linker/linker.go` - the agent. `apply` installs, `reconcile` re-reads,
  `applyEgress` handles what the frontend pushes down. That last one keeps two
  lists: what the frontend asked for and what actually went in. They differ only
  after a failed install, and `reconcile` retries the difference. The frontend
  pushes once per configuration version, so without a retry a transient failure
  at boot (no route to the backend yet, so no interface to scope the source NAT
  to) would last until somebody saved settings again.
- `linker/client.go` - the control client. Dials the frontend from a socket
  bound to the overlay address, so the channel rides the active tunnel like
  everything else this host sends.
- `sysx/linker.go` - the rules, the readbacks, the two nftables tables, and
  `DefaultLinkerTable` (200, and only a default - see `Linker.Table`).

---

## 5. How the pieces talk

### The probe round trip (every 250ms on the active path, 5s on standby)

The two cadences answer different questions, which is why they are so far
apart. The active path is being watched for failure, and every extra second of
detection is a second of traffic going nowhere. A standby path only has to be
known-good by the time it is needed, and probing it is itself billed against
the very quota it is being held in reserve for. At one second a standby tunnel
spent about 650 MB a month on probes alone; at five it spends about 130.

What that costs is failback speed, and only failback. `RecoverThreshold` is a
count of probes, not a duration, so a recovered path now takes
`RecoverThreshold × 5s` to read `up`, about 50s with the shipped values,
before its `HoldDownSec` clean streak even begins. Roughly 140s from a link
coming back to traffic returning to it, against roughly 100s before. Failover
*away* from a dying path is untouched: that is the active path, still at 250ms.

1. Frontend prober for path *N* sends a 66-byte packet from a socket stamped
   with path *N*'s fwmark. The mark selects table 101/102/103, which routes to
   that specific tunnel.
2. The packet carries: path id, sequence, tx timestamp, **the frontend's
   current active path and a monotonic decision sequence**, and an HMAC-SHA256
   tag over everything.
3. Backend responder authenticates it, applies the decision if the sequence
   advanced, and replies from a socket marked for the *same* path - so the
   reply leaves by the tunnel the request arrived on.
4. Frontend matches the reply to its outstanding sequence and records an RTT.
   Unanswered probes are resolved as lost after the timeout.
   The match is on three things: a pending sequence, the nonce that probe
   carried, and this prober's own path id. The backend echoes the nonce and
   the frontend used to throw it away, matching on sequence alone, and every
   generation counted from zero: an authentic reply captured off the wire
   answered again on any later probe reusing its sequence, injected at the
   overlay address from any position the backend forwards for, and what it
   bought was a condemned tunnel that kept resolving its probes as answered.
   Each generation now also seeds its sequence at random, so a captured
   reply does not even name a probe the new generation will send.
5. Results are delivered to the tracker **in sequence order** (`Prober.flush`).

### The linker control channel (TCP, JSON, linker dials frontend)

Only where extra hosts exist. Far smaller than the backend's: the linker reports
liveness, hostname, build and the routing table it actually used, and receives
the egress networks belonging to its own overlay address. It reports no usage
and is told no path or mode.

Its socket is bound to the overlay address deliberately - that is what puts it
on the `from <overlay> lookup <table>` rule and therefore onto the backend, so
the channel follows failover for free. Unbound it would leave by the host's own
default route and never arrive.

The frontend checks the address a linker claims against the configured list
before pushing anything: the shared secret proves a peer belongs to the
deployment, not that it may hold a particular address.

### The control channel (TCP, JSON, backend dials frontend)

Carries configuration down and usage accounting up. Authenticated by an
HMAC challenge/response over the pre-shared key. Runs inside WireGuard, so
there is no second layer of encryption.

**It deliberately does not carry the routing decision.** See §6.

### A failover

`Engine.evaluate` runs every 500ms:

1. Compute a `Block` for each path, in this precedence order:
   `!Enabled → disabled`, `quarantined → quarantine`, `over quota → quota`,
   `degraded → degraded`.
2. `selectPath` returns a chosen path id, or `0` with `held=true`.
3. If the choice changed, install the route, log an event, notify, bump
   `decisionSeq`, flip the probers' active/standby cadence, and **nudge every
   prober** (`Prober.Nudge`) so each sends a probe now instead of on its next
   tick.
4. The new decision reaches the backend on that probe, over whichever tunnel
   is alive. The nudge is what makes this immediate: without it a standby
   path's next probe was wherever its 5s ticker happened to be, and until one
   landed the backend went on answering down the tunnel that had just died.
   That was up to five seconds of frozen players on top of detection, and it
   was not in any setting. A prober also nudges itself on entry, so a fresh
   generation (a frontend restart mid-outage, a settings save, a redial) sends
   at once rather than after a full interval. Each switch and each generation
   start therefore costs one out-of-cadence probe per path, about 130 bytes
   each way, which the standby arithmetic above does not include and which is
   bounded by how often the system switches.

The backend keeps only the newest queued decision (`Agent.SetActivePath`
replaces `pending` only for a higher sequence). Its pre-filter reads `active`
and `lastSeq`, which the worker updates after its apply finishes, so while it
is inside `ip` a straggling probe from the abandoned tunnel carrying the
previous sequence still passes the filter. Unconditional, that straggler
overwrote the newer decision and the abandoned path was applied a second time.

Anything that changes an input to `selectPath` outside the tick wakes the
decision loop (`Engine.wakeDecision`) rather than waiting up to 500ms: a path
changing eligibility in either direction, the operator's pin, approve, revoke
and clear-quarantine actions, and a settings save. Recovery matters as much
as condemnation: with every path down the route is left on a dead tunnel and
the first path back is switched to with no hold-down, so the tick was the
whole of that delay. `Tracker.Usable` is the test, so up to suspect wakes
nothing. The tick remains for the purely time-based inputs: hold-down,
quarantine and grant expiry.

The entry nudge took away a delay that was doing a job. A send the kernel
refuses outright ends the socket and `Prober.Run` opens another, and that
cycle was throttled only by the first send waiting a full interval on the
ticker. Nudging on entry removed the wait and left the cycle with no delay at
all: a core spinning on dial-fail-redial, the sweep never reached, no loss
ever delivered, and `pending` growing until the sends came back and the
backlog was expired as one streak against a path that by then worked.
`sendFailed` books the failed probe as lost on the spot and `Prober.hold`
waits one interval before the next socket, which is what the dial-failure
path (`reportUnreachable`) always did. `hold` also runs the sweep before it
returns, and that is not tidiness: results leave in sequence order, a link
usually dies with a probe sent and unanswered, and only `expire` can resolve
that one. With no loop alive to tick the sweep, every later loss was booked
behind it and none was delivered.

### A usage delta

1. Backend samples `/sys/class/net/<iface>/statistics` every 10s.
2. Computes `Δbytes` and `Δpackets`. A negative delta means the interface was
   recreated - rebaseline, do not log.
3. Buffers the delta to disk with a per-path sequence number.
4. Ships batches up the control channel; the frontend dedupes on the sequence
   (`meta` key `usage_seq:<pathID>`) and folds them into the SQLite ledger,
   converting to billed bytes with `quota.Metered`. The watermark is written in
   the **same transaction** as the ledger insert: as two writes, a crash
   between them left a stale watermark that let the resent batch bill the same
   bytes twice.
5. The frontend acks the highest sequence per path that is durably in the
   ledger (`usage_ack`), and only then does the backend drop its buffered
   copy. A successful TCP write is not delivery - the batch in flight when the
   connection dies would otherwise be lost, and the connection dies at every
   failover, which is exactly when LTE usage is accruing. Anything unacked is
   resent on the next tick; the sequence dedupe makes the overlap free.

---

## 6. Why it is like this

These are the decisions most likely to be "helpfully" reverted. Each one has a
concrete failure it prevents.

**The routing decision rides on the probe packets, not the control channel.**
The control channel is TCP over the overlay, which follows the active route. If
the frontend decided "switch to LTE1" and sent that over TCP, the message would
travel across the path that just died. Probes go out all three tunnels
continuously, so the decision arrives over whatever still works. The monotonic
`DecisionSeq` stops a reordered probe from rewinding it.

**Both ends of the control channel prove themselves, and a dialling agent acts
on nothing until the frontend has.** The handshake used to be one-sided: the
frontend challenged whoever dialled in, and the dialler never challenged back.
The reasoning was that the channel runs inside WireGuard, and for the backend
that holds, because its connection enters the tunnel on its own host. It does
not hold for a linker. A linker reaches the frontend by routing through the
backend as an ordinary LAN neighbour (`from <overlay> lookup <table>`, default
via the backend), so the first hop is plaintext TCP on somebody's office
network and only becomes WireGuard when the backend forwards it. Anything on
that segment could answer in the frontend's place, with no shared secret at
all, and what it would then be believed about is `LinkerConfig.EgressCIDRs` -
rules the linker loads into nftables as root.

`proto.SignAuth` and `proto.SignAuthAck` are the two halves. Both cover both
nonces, so neither end can choose the whole preimage, and they carry different
labels so the cheapest attack on a two-sided handshake - reflecting the
dialler's own proof back at it - does not work. The dialler checks the
frontend's half before it sends its `Hello`, so a peer that cannot prove itself
is not even told which overlay address the host holds.

**And the handshake alone is not enough, which is the part worth reading
twice.** It proves who the peer is at connect time and says nothing about who
is writing down the socket afterwards. The attacker above does not have to
impersonate the frontend: from the same position it can *relay* the handshake
to the real one, let both ends satisfy each other, and then send frames of its
own. Mutual authentication without per-frame authentication would have moved
the attack, not stopped it, and would have read in the diff as a fix.

`proto.Session` is what closes it. Every frame after the handshake carries a
MAC under a key derived from the pre-shared key and both nonces. A relay cannot
alter either nonce without breaking the handshake MACs, so it is forced to hand
both ends the same transcript, which means both ends derive the same key and
the relay - holding no pre-shared key - derives nothing. Each direction has its
own label, so a frame cannot be turned round at its sender, and its own counter,
checked exactly rather than as a floor: the transport is TCP, so a gap is not
late delivery, it is a frame somebody removed. What is left to an on-path
attacker is dropping frames, which is what cutting the cable already did.

`Session.WriteFrame` takes a lock across the counter and the write together,
and that is load-bearing rather than tidy: both the frontend and the backend
write from two goroutines (`pushLoop` beside the read loop's pong and usage
ack), and a sequence number that reached the wire out of order would be read as
tampering by a peer checking it exactly.

It sets the write deadline itself, inside that lock, and the callers no longer
do. Serialising the writes made a caller-side deadline wrong twice over: a
goroutine that set one and then waited out another's stalled write arrived at
the socket with the time already spent and failed instantly, and two goroutines
setting a deadline on one connection were overwriting each other's regardless,
because a deadline belongs to the connection and not to the write. The three
handshake frames still set their own - they are written from one goroutine,
before any session exists.

**A frame is bounded before it is read, and the bound is the frontend's, not
bufio's.** Every read here was `bufio.Reader.ReadBytes('\n')`, and the 4096-byte
reader in front of it was doing none of the work it looked like it was doing:
`ReadBytes` accumulates a line of any length into a fresh allocation, so a peer
that simply never sent a newline was handed as much of the frontend's memory as
it cared to ask for. On the frontend the first read happens *before* the
handshake, so no credential was needed at all, and the positions that can reach
that listener are exactly the ones `proto.Session` exists to defend against: a
linker's first hop is plaintext TCP on somebody's LAN. The cheaper attack was
one step ahead of the defence. `proto.MaxFrameBytes` and `proto.ReadFrame` are
the fix, shared by all three agents rather than copied into each, and
`Session.ReadFrame` reads through the same helper - the limit has to sit ahead
of the MAC check, because a limit applied after the frame is read is a limit on
memory already committed. A megabyte is about twenty times the largest frame
this protocol produces, which is a 500-delta usage batch, and
`proto_test.go` pins that ratio so shrinking one or growing the other has to be
a decision.

**The sender refuses an oversized frame too, and that is not symmetry for its
own sake.** The receiver drops one and closes, which from the sending side is
an ordinary disconnect - so a frame that outgrew the bound would present as a
reconnect loop with nothing anywhere naming the cause, and since the session
counter does not advance on a refused write, the reconnect would build the same
frame again. Nothing reaches it today; it is there for the change that raises
the usage batch's 500.

**And the sender's refusal has to be said out loud, or it moves the silence
rather than ending it.** Every writer here treats a failed write as an ordinary
disconnect and redials, which is right for a broken connection and wrong for
this one: the frame will never be deliverable, and since the session counter
does not advance over a refused write, the next connection builds the identical
frame and refuses it again. `ControlServer.warnUnsendable` and
`Agent.warnUnsendable` are the two ends of that, on the four writes that carry
anything an operator can grow - the config push, the linker push, the usage
batch and the link report - and they log at `Error`, because nothing here
recovers on its own.

The writing loop's exit also has to end the session, or the refusal creates a
zombie instead of a loop. Each of those writes happens on a goroutine beside a
read loop, and a refused frame is a local refusal on a healthy socket: the
writer returned, the reader went on answering pings, and the session reported
itself healthy indefinitely with its reporting dead - on the backend that is
metered LTE deltas buffering on disk unshipped for as long as the process
lives, with the quota never tripping. `Agent.runSession` and the two push-loop
launches in `ControlServer` cancel the session context when their writer
returns, which closes the connection, ends the read loop, and makes the redial
the warning describes actually happen.

**And a bound per frame is a bound on one multiplier.** `maxControlConns`
bounds the other: every accept used to start a goroutine with a reader behind
it and nothing said no. Refusing is a close rather than a queue, because a
caller made to wait is holding one of this host's sockets either way and every
honest peer redials. Sixty-four is far above one backend plus one connection
per linker, including the moment a silently dead session is still parked on its
read deadline while its replacement dials in.

**A total with nothing reserved in it is a pool the honest peer can lose,
which is why `maxPerSource` bounds one address to four of those sixty-four.**
Every connection claims from the pool before it has proved anything, so sixty-
four sockets from one machine - opened and left silent, or churned as their
ten-second handshake deadlines expire - held all of it, and the backend's
redial was closed on sight. The position that can do that is the one
`proto.Session` exists for: a linker reaches this listener as an ordinary LAN
neighbour routed through the backend, so the first hop is plaintext TCP on
somebody's office network, and the backend forwards the overlay range in both
directions. What it costs is not a portal that looks wrong - no usage delta
reaches the ledger, so LTE billing under-counts during exactly the window
quota enforcement exists for, and no configuration reaches the backend. The
per-address share is claimed before the pool slot, so a flood is turned away
without taking one even momentarily, and `releaseSource` deletes an empty
entry rather than leaving it at zero, because the keys are chosen by whoever
dials and a map that only grew would be a second unbounded resource behind the
limit meant to bound the first. It bounds one address and not an attacker with
a subnet to spend; the total is still what covers that.

That cap bounds how many connections are open at once and says nothing about
how fast they can be cycled, which is why the three reports a peer can drive
the rate of - rejected before authentication, no slot in the pool, one address
over its share - all go through `ControlServer`'s `throttle` at one report per
thirty seconds. A peer that cannot authenticate is a peer that redials, so one
`Warn` per attempt was unbounded journal output driven by a party that has
proved nothing, and pushing real entries out of the journal is a cheap way to
hide something. Thirty seconds still surfaces the case the log exists for,
because a genuinely misconfigured backend redials on a backoff that tops out at
exactly that.

**A throttle needs a trailing edge, and the first two hand-rolled copies of
this did not have one.** Each counted an event, reported when the window had
passed *since the last report*, and reset the counter - so a burst that stopped
inside the window was never reported at all. Five hundred failed
authentications over five seconds produced one line saying "1", and the other
four hundred and ninety-nine were counted into a window that never emitted,
because the peer driving it had stopped. The journal then records a single
rejected connection for a flood of five hundred, which is the opposite of what
the log is for. `throttle.flush`, ticked by `listen` for as long as the
listener lives, is what names them; it returns zero when nothing is owing, so a
quiet server still logs nothing. They are fields on the server rather than
locals in the accept loop because `listen` is re-entered after a failed bind,
and counters that reset there would forget a burst in progress.

The rejection log is also where `proto.ErrFrameTooLarge` is finally
distinguished from an authentication failure: the first read in `serve` used to
return in silence, so the one rejection that means "somebody sent something no
honest agent sends" produced no output at all. Distinguished in the message and
in the count: on the shared `rejected` throttle a backend redialling with a
mismatched secret won essentially every window, and the oversized frame was
folded into the generic flush count with no reason attached - so it has its own
counter, `badFrame`. The hello read after the handshake is named too
(`tampered`), and it is the read the session MAC exists for: a relay that
passed the handshake through and then injected a frame of its own fails
exactly there as `proto.ErrBadFrame`, and returning in silence discarded the
one observable trace of the attack the per-frame MAC was built to detect. A
peer that authenticated and then went away still leaves without a line, because
a timeout or a close is an ordinary disconnect.

`ControlServer.listen` fills that channel in when it finds it nil, as its first
statement and before the bind, and both halves are correctness rather than
tidiness. A nil channel does not weaken a select with a default arm, it inverts
it: the send never proceeds, `default` wins every time, and the server refuses
every connection it is ever offered, silently and for the life of the process.
`NewControlServer` sets it, but three tests build the struct literally, which is
exactly how a future caller arrives at a server that accepts nothing while
reporting itself healthy. Doing it ahead of the bind leaves no state of this
server in which the accept loop is reachable without a limit, and it is what
lets the test assert this without a sleep: once `listen` has returned, that
statement has run, whether the bind succeeded, failed, or was never attempted.

**A peer's role arrives in its own Hello, so the address it connects from is
what settles which half of the protocol it is served.** The handshake proves
the peer belongs to this deployment and nothing more, which is exactly the
reasoning already written for a linker's claimed overlay address. It was
applied to linkers and not to the backend: `serve` dispatched on
`hello.Role`, and anything that was not `"linker"` fell through to the backend
branch with no test of any kind. Omitting one JSON field was therefore enough
to be served as the backend, and an empty role is not an exotic frame, it is
what a backend from before linkers existed sends.

What that branch does is write the usage ledger, which is authoritative for
quota enforcement. Every host in the deployment holds the identical key,
because `Bootstrap.Key` is `sha256(psk)` whatever the role and
`install-linker.sh` takes the frontend's psk verbatim, so the peer best placed
to use this is a linker: the least trusted of the three by this system's own
reasoning, sitting on somebody's game server and reaching the listener over a
plaintext LAN hop.

`Engine.KnownBackend` is the check, and the address is what it checks because
the backend already proves it for free: `Agent.controlSession` binds its socket
to the overlay address, and the frontend's WireGuard peer only admits that
range. `KnownLinker` gained the matching half in the other direction, because
being on the configured list only says an address belongs to *some* linker: a
linker must also be connecting *from* the address it claims, or one of them
could name another and be handed that host's egress networks, which it loads
into nftables as root for a machine it is not. Neither needs a wire change and
neither costs more than a comparison.

It costs one thing, and it is worth knowing before an install goes wrong. A
backend whose bootstrap file disagreed with the frontend's about
`overlay.backend_ip` used to converge on its own: it was served, the push told
it which address it was, `Agent.Overlay` prefers the pushed value, and
`applyPlumbing` put that address on `dummy0`, so the next dial came from the
right place. That convergence is the hole, stated as a feature, so it is gone.
A fresh install with mismatched files now never connects at all, which is why
both `deploy/SETUP.md` and `install-backend.sh` name this among the reasons a
channel stays down. Two hosts that already agree see no change.

**This is a fence around a shared credential rather than a replacement for
one.** Every role derives the same key, so the address is doing work a
credential should be doing, and an address is a weaker thing to rest on than a
MAC: a root-compromised linker can add the backend's overlay address to its own
`dummy0` and dial from it, because `rp_filter` is 0 on both hosts by necessity
(§8) and the backend forwards the overlay range in both directions. What the
check buys is that the attack now needs root on that host and a deliberate
spoof, rather than one omitted JSON field. The real fix is a per-role key, some
`HKDF(psk, role)` with the role coming from each host's own bootstrap file
rather than from the Hello, which `proto` already has the label vocabulary for.
It is a wire break, because the frontend has to know which key to verify a
handshake against before the Hello has arrived, so it wants a `proto.Version`
bump and a coordinated upgrade. Not done here.

**A usage delta is bounded before it is billed, and every other value on this
channel already was.** The egress networks go through `EgressNetworks`, the
overlay address through `AddressLiteral`, the subnet through `NetworkLiteral`.
The numbers in a usage frame went through nothing, and they are not inert data:
a large one takes every metered path out of the selector while the links
themselves go on measuring perfectly, and a negative one erases the record the
data cap depends on. The second is the worse direction, because over-billing is
at least visible in the portal with an approve button beside it.

`ControlServer.checkDelta` clamps rather than refuses, and that is the design
rather than a shortcut. Refusing would leave the watermark where it was, so the
backend would resend the same delta on every tick and have it refused every
time: that path's accounting would stall for good, which is worse than billing
a bounded wrong number at `Error`. The ceilings are sanity bounds and not tight
ones, deliberately: `Meter` persists its per-interface baseline across restarts
so that usage accrued while the agent was stopped is still accounted for, which
means the first sample after an outage is a *single* delta covering the whole
of it. There is no interval here to multiply a line rate by, and a bound
derived from one would refuse exactly the delta that exists to survive a long
outage.

**The stamp window has one definition, `clampStamp`, for the reason `clampCounts`
does.** It was written out twice in two different shapes, seconds in one and
`time.Time` in the other, and only the seconds comparison classifies an
overflowing `time.Unix` correctly - so the two agreed on the outcome and not on
the reasoning, and the copy in `engine.go` carried a comment admitting they had
already disagreed once. A change to the window had two places to be found and
nothing to make the second one fail.

**The stamp is bounded in both directions, and the past side is the one that
happens by accident.** `AddUsage` picks the billing period from it, so a stamp
outside the window writes the bytes to a period nothing reads while the current
period stays where it was and the quota never trips. The future side is the
obvious half. The past side is reached by invariant 11's own scenario: the
house loses power, comes back with every link down, so there is no route to
NTP, so the backend's clock is stale, and it is the backend's clock that stamps
every delta. Such a host bills a month of metered LTE into 1970 with the portal
showing the period empty. The comparison is made on the raw seconds, not on
the `time.Time`, and that is the correct way round rather than the obvious one.
`time.Unix` overflows at both extremes and lands both in the same place:
`MinInt64` and `MaxInt64` alike render as the year 292277026596 and both compare
as *before* now. A `time.Time` comparison therefore misses `MaxInt64` in the
future branch entirely and catches it in the past branch, reporting a stamp
tens of billions of years ahead as one too far in the past to bill. Seconds do
not wrap.

The past window is a week, taken from the backlog rather than picked round. The
backend buffers at most `maxBuffered` deltas at one per path per ten seconds, so
the oldest an honest one can be is 5.8 days on a single-path site. A month, the
first value here, was five times that, and the slack was not free: a backend
whose clock is a week stale, which is an ordinary amount for an RTC after the
power cut invariant 11 describes, stamps current traffic a week back, lands it
in the previous billing period whenever the outage straddles a reset day, is
never reported because it is inside the window, and leaves the current period
reading empty while the cap is spent.

**The path id is dropped rather than clamped, and never acked.** It is one of
two fields that reach the database whatever else they say: `AddUsage` acks an id
it does not recognise on purpose, so deltas for a path the operator has just
removed stop being resent, and that ack is a row in `meta`, which has no
retention. Acking an id no configuration can hold is therefore a permanent row
per id with the key chosen by whoever is sending, so an id outside the range
`web.validate` allows is dropped before anything is read or written for it.
Clamping it onto a valid id would be worse than dropping: that bills one path's
traffic to another.

**The sequence is the other, and it is the field that does the most damage per
byte sent.** It is a per-path dedupe watermark: `applyUsage` skips anything not
strictly newer, writes the accepted value into `meta`, and acks it so the
backend may drop its buffered copy. All three are permanent. One delta carrying
a sequence near `MaxUint64` therefore parks the watermark where no honest delta
can ever follow, so every later delta for that path is skipped in silence, the
ack tells the backend its entire buffer is applied so the bytes are gone, and
the `meta` row survives every restart. That path is never billed again, the
quota never trips, all three paths go on measuring perfectly, and only editing
the database clears it. It is the one direction that is both silent and
unrecoverable, which is why `maxDeltaSequence` refuses rather than clamps and
does not ack: the resulting stall is deliberate, because a sender emitting such
a sequence has lost its meter state and there is no correct value to clamp to.
A sequence counts samples, so at the ten-second cadence the bound is about three
hundred thousand years of continuous sampling.

**An absolute bound alone does not close that, and reading it as though it did
is the trap.** `maxDeltaSequence` rules out only the top of the range. A
sequence of `1<<39` is comfortably inside it and just as far past an honest
counter of a few million, so it parks the watermark exactly as permanently, with
every consequence in the paragraph above intact. The damage is not a function of
how large the number is, it is a function of how far past the watermark it is,
so that is what `maxSequenceJump` bounds. Both are needed and neither subsumes
the other, though not in the way the first version of this assumed. It guarded
the relative check with `last > 0`, reasoning that a path with no watermark had
nothing to measure from, which handed a fresh database the absolute bound as its
only protection: one first-contact delta at `1<<40` was billed, became the
watermark, and left the path unbillable for good. Zero is a perfectly good base.
The relative bound applies to every delta, and `maxDeltaSequence` is what it
always should have been described as, a pre-filter that saves a database read
for a value no bound could accept. The slack is generous for one reason: the backend keeps sampling while the frontend is
unreachable and its sequence keeps advancing after `maxBuffered` has dropped the
oldest deltas off the front, so a legitimate jump is elapsed samples rather than
buffered ones. A bound derived from the buffer would refuse exactly the delta
that exists to survive a long outage. Forty years of continuous sampling is
still four orders of magnitude tighter than the absolute bound beside it.

**And the reference it is measured against has to be the watermark the batch
began with, not the running one.** The first version compared each delta against
`watermark[pathID]`, which `applyUsage` advances after every acceptance, so a
thousand deltas each sitting exactly at the limit were each admissible against
the delta before them: one frame walked the watermark a thousand jumps, and
eight frames reached `maxDeltaSequence`. A bound measured against a value the
thing being bounded moves is not a bound. `base` never moves for the life of the
batch and is what the jump is taken from; `seen` is the running high-water mark
and does only what it always did, deduplicate resends inside one frame.

**A refusal stalls one path, and that only holds because the backend's batch is
shared out.** `Meter.pending` is a single FIFO across every path, and
`PendingBatch` took a flat prefix of it. A delta the frontend refuses is never
acked, so it stays buffered and another arrives every sample interval: after
about five hundred samples the oldest of them fill a whole batch, every batch
from then on is deltas that will be refused again, and no delta for *any* path
reaches the ledger until `maxBuffered` evicts them days later. Every metered
byte in that window is lost and no quota can trip, which is the deployment-wide
version of the outcome the per-path stall is meant to be a recoverable
alternative to. `PendingBatch` now takes an equal share per path first and fills
the remainder from the front, so a single-path backlog still drains at the full
rate and the ordinary site is unchanged.

**The jump bounds one frame, and that is where the line is drawn.** `base` is
re-read from the database at the top of every batch, so a peer sending frame
after frame can advance the watermark by a jump each time and reach
`maxDeltaSequence` in about eight thousand of them. That is deliberate rather
than overlooked, and it is the same line already drawn for `maxDeltaBytes`: what
keeps a hostile peer away from the ledger is `KnownBackend`, not these. These
exist for a meter that has lost its state, and a corrupted `meter-state.json`
emits one wrong sequence, not eight thousand escalating frames. Closing the
cross-frame direction means anchoring to elapsed monotonic time the way
`plausibleDecisionSeq` does on the backend, with the re-anchoring hazard
invariant 11 spends four paragraphs on. Not done, and not an oversight.

**One transaction per path per batch, not one per delta.** SQLite defaults to
`synchronous=FULL`, so every commit fsyncs the WAL, and `Store.Open` holds
`MaxOpenConns` at 1: a five hundred delta backlog was five hundred fsyncs with
every other reader in the process queued behind them, the portal's own API calls
included. A backlog is drained exactly when a failover has reconnected the
control channel, which is when somebody is most likely to be looking at the
portal. `store.AddUsageBatch` writes the rows and the watermark in one
transaction, which also replaces the `stalled` map the per-delta loop needed: if
one delta in a path's batch cannot be written, none of them is and the watermark
does not move, so the backend resends the lot.

`Store.AddUsage` is a batch of one rather than a second copy of that SQL, and
that is a testing property as much as a tidiness one. For one commit it held its
own copy, which made it the method every test in `internal/store` drove and the
method nothing in production called: the saturating upsert, the floor under it
and the `usage_samples` insert the portal's graph reads back were all pinned on
a dead path, and dropping any of them from the live one left the suite green.
`addUsageBatch` is unexported because `usageSample` is: an exported method
taking a type no other package can construct advertises a boundary that does not
exist. There was an exported single-delta wrapper beside it for one commit, kept
on the store's reasoning, and that reasoning did not transfer - nothing called
it and no test drove it, so it was a dead method carrying a claim about coverage
it did not have.

**The zone is resolved once per batch, and not by a process-wide cache.**
`time.LoadLocation` does not cache: it re-opens and re-parses the zoneinfo entry
every call, about fifty microseconds. That was invisible at once per path per
quota refresh and stopped being invisible the moment a batch became one
transaction, because `PeriodBounds` is called per delta - five hundred tzdata
parses on the control read loop, which cannot answer a ping while it works. It
was by a wide margin the most expensive thing left in a loop the batching change
had just hoisted the cheap thing out of.

The first fix for that was a memo inside `Location`, and it bought the saving by
pinning every zone's rules for the life of the process, which is worse than it
sounds in one specific way: it also masked the silent fallback below. A frontend runs for
months under `Restart=always`; a tzdata update carrying a rule change would then
never be picked up, and the billing boundary would go on being drawn with the
old offsets until somebody restarted the unit, with nothing reporting it. The
problem is per-batch, so the fix belongs there: `quota.PeriodBoundsIn` takes the
zone, `addUsageBatch` resolves it once, and every delta in a batch shares one
path and therefore one zone anyway. `PeriodBoundsIn` takes the reset day rather
than the whole `Quota`, so there is no `Timezone` in the signature for it to
ignore: written the other way, a caller resolving one zone outside a loop over
paths would draw every boundary in somebody else's, with the rows landing under
a `period_start` up to eleven hours off and nothing reporting it.

**`internal/quota` carries its own copy of the timezone database.** `quota.Location`
answers a zone it cannot load with `time.UTC`, silently, and that answer decides
which billing period every metered byte lands in. A host whose
`/usr/share/zoneinfo` goes away mid-life - a rebuilt image, a minimal container -
therefore starts drawing the boundary eleven hours from where the carrier draws
it, reads the current period as empty because the rows are under a different
`period_start`, and never trips a quota again. `web.validate` cannot catch it,
because it runs at save time on a host that still had the file. `time/tzdata`
costs about 405 KB in an eleven megabyte static binary, and the standard library
prefers the system copy whenever there is one, so a host with tzdata behaves
exactly as it did. It is imported in `quota` rather than in
`cmd/failover-frontend`, where it went first: the thing that degrades is
`Location`, so the guarantee belongs beside it rather than at whichever binary
happens to import the package today, and at the caller it did not cover this
package's own tests or `web`'s. It costs nothing elsewhere, because the backend,
the linker and `failoverctl` do not link `quota`.

Embedding it removes one of the three routes to that fallback, a host with no
database at all. The other two are a stored blob nothing re-validates on load: a
zone name this build cannot resolve, which is a rename between tzdata releases or
a typo saved before `validate` checked, and a blank, which `validate` fills with
the deployment's own zone on save but which `Location` reads as UTC.
`Engine.reportQuotaSubstitutions` reports both, beside the two quota multipliers
it already covered and for the identical reason.

It reports only metered paths, and that is what keeps it worth reading rather
than a refinement. Every value it looks at is read by `quota.Metered` and
`quota.PeriodBounds`, and `addUsageBatch` returns before any of them for a path
that is not metered, so nothing is being substituted because nothing is billed.
`model.Defaults()` ships `main` unmetered with a zero-valued `Quota`, so its
blank timezone is a value nobody chose, and reporting it put a `Warn` on every
fresh install, on every start until somebody saved settings, telling the operator
to install a tzdata package the binary now embeds. That is how an operator learns
to ignore the one occurrence that means the ledger was written wrong, which is
the argument `maxDeltaSkew` carries for the same reason.

**The billing period is worked out once, inside `Evaluate`, and an `EvaluateIn`
taking pre-computed bounds is not worth having.** There was one for a commit,
because `Engine.refreshQuota` computes the same bounds on the statement before
and each pass is a real `time.LoadLocation`. The saving is about 150us per five
second tick, which its own comment then oversold as relief for a loop that has to
decide a failover every 500ms - that is the sample ticker, not the decide ticker.
And the signature could express a period belonging to a different path: a caller
hoisting one out of a loop over `cfg.Paths` compiles, and every path then gets
somebody else's billing window, with the wrong reset date on the portal card and
in the block reason. That is the same trap `PeriodBoundsIn` was reshaped to make
inexpressible, and 150us in five seconds does not buy it back.

What neither bounds is a sequence that has gone *backwards*, and that hole is
open. A backend that loses `meter-state.json` restarts at 1, every delta is at
or below the watermark, `applyUsage` skips them all, and the ack seeded from the
existing watermark tells the backend its buffer is applied, so `Meter.AckApplied`
drops them. That path bills nothing until the sequence climbs back past where it
was, which takes as long as the original run did. It is the same silent
under-billing reached from below, and closing it needs the backend to say that
its meter reset, which is a wire change.

**One usage batch is applied at a time, across every connection.** The
per-path watermark is memoised for the batch rather than re-read per delta, and
a memoised database read is only sound while this goroutine is the one moving
it. More than one connection from the backend is the ordinary case rather than
the exotic one: a silently dead session sits on its read deadline while its
replacement dials in, which is what `backendConns` and `maxPerSource` are both
written for, and the connection dies at every failover. The replacement resends
everything unacked, so two goroutines apply the same deltas, and the old one may
be several hundred transactions into a batch when the new one starts. Without
`ControlServer.usageMu` neither sees the other's commits and the whole batch is
billed twice. The per-delta read this replaced had the same race across one
delta; the lock closes it rather than narrowing it back.

**And the watermark read distinguishes a missing row from a failed read,
because a watermark that cannot be read is not a watermark of zero.**
`Store.Meta` folds every error into "", which parses as 0, so a transient read
failure at the top of a batch - or a corrupted `meta` value - handed the dedupe
a floor of nothing: every already-billed delta in a resent batch read as
strictly newer, and the memo held that answer for up to five hundred of them.
The batching change widened that from one delta to a whole frame, which is why
it was found there. `Store.MetaChecked` is the error-aware read, and
`applyUsage` holds a path's deltas back on a failed one - never acked, so the
backend resends them and they are billed once the read succeeds. `Meta` keeps
its fold for the callers that treat the value as a cache.

**A bound on one delta is not a bound on the column it accumulates into, and
that gap was reachable inside a single frame.** SQLite does not error on integer
overflow: `bytes + excluded.bytes` silently becomes a REAL, and from then on
every `Scan` into an int64 fails with "converting driver.Value type float64 to a
int64". It is permanent, because the column now holds a float, and
`Engine.refreshQuota` carries the previous verdict forward on a read error, so
that path's quota freezes where it stood and only editing the database clears
it. Thirteen deltas clamped to the ceilings above reach it, well inside one
accepted frame. `store.MaxLedgerValue` saturates the sum in SQL, at 2^60, which
is an exbibyte and therefore never bites anything honest while staying low
enough that one more bounded delta on top of it cannot overflow.

**And that column has a floor as well as a ceiling, which took a second pass.**
The ceiling was written first, which left `store.AddUsage` advertising a bound
of its own and enforcing half of it: `MIN(bytes + excluded.bytes, ?)` caps only
upward, and the parameter check tested only the high side, so a negative delta
decremented a column that accumulates. That does not record a wrong figure for
one sample, it erases usage already billed, which is the silent direction and
the one the carrier's invoice is the first news of. Nothing reached it, because
the engine clamps first, and that is exactly what made it easy to miss:
the guarantee was living in a caller three files away while this method looked
complete. `clampLedger` and `MAX(MIN(...), 0)` make it total, on the parameters
and on the sum, for the reason `quota.saturatingAdd` carries the same note.

`usage_samples` is the same hazard reached through a read, and fixing only the
write half missed it. Its rows accumulate inside `SUM(bytes)` rather than in a
column, and SQLite does not promote an overflowing `SUM` the way it promotes a
bare `+`: it fails the statement outright, so one bucket past an int64 takes the
portal's usage graph off the air for that path until the rows age out, which is
thirteen months. The sum is taken over `REAL` there, which is right for a graph
and would be wrong in the ledger: this feeds a picture rather than an
enforcement decision, and float64 is exact to about 9e15, four orders of
magnitude above any bucket a deployment produces.

**What these bounds do not do is worth stating, because the temptation is to
read them as more.** A delta clamped to `maxDeltaBytes` and `maxDeltaPackets`
still exhausts any real quota thousands of times over, and that is deliberate
rather than an oversight: the two directions do not cost the same. Over-billing
is visible, since the portal names the blocked path and puts an approve button
beside it, while under-billing is silent until the carrier's invoice. So the
negative direction is refused outright and this one is only kept away from a
number that would overflow the arithmetic downstream. What keeps a hostile peer
away from the ledger is `KnownBackend`, not these.

**And the batch is bounded in count as well as each delta in value.** The
backend caps its own at 500, and the frontend enforced nothing: a frame is
bounded only by `proto.MaxFrameBytes`, and a delta is about a hundred bytes, so
one accepted frame can carry ten thousand. Each is a `Meta` read plus a full
transaction, run inline on the control read loop, which cannot answer a ping or
read the next frame while it works.

**Every one of these reports goes through `ControlServer.throttle`, and there is
one counter per remediation rather than one per family.** The count is chosen by the
peer, so a line per clamped delta is hundreds per frame, repeated on every send
tick: the same unbounded peer-driven journal volume the throttles were added
for, arriving through a new door. The oversized-batch report needed it most,
because the excess is never acked, so the sender rebuilds the identical frame on
every tick and the line repeats with it forever.

The split is not tidiness. A shared window is won by whichever reason fires
first, and every other one is folded into a generic count for thirty seconds, so
an operator with a mismatched `overlay.backend_ip` *and* a mislabelled linker is
told about one of them and the second is a number with no hint attached. Nine
counters now (`notBackend`, `unknownIP`, `wrongIP`, `clamped`, `badPath`,
`badSeq`, `oversized`, `badFrame`, `tampered`), each with its own trailing edge
in `flushThrottles`. The backend carries the same shape for the same reason:
`internal/agent` had grown two fresh hand-rolled copies of the defective
count-and-reset throttle while this one was being fixed, so it now holds a
mirror of the type (`agent/throttle.go`, mirrored by hand because the engine
must not be linked into the backend binary), with
`Responder.flushThrottles` as the trailing edge for the responder's two
counters and the refused-decision counter beside them.

Remediation rather than reason is what draws the line, and the two places it
lands differently are worth naming. `badPath` and `badSeq` were one counter, and
they send an operator to different files with different hints, so a burst of
garbage path ids must not silence the line that says to go and look at
`meter-state.json`. `clamped` stays single although six conditions reach it,
because they all mean the same thing to whoever reads it and its line already
enumerates every one that fired for that delta: splitting it six ways would buy
nothing and cost the shape of the rule.

**The stamp window is deliberately asymmetric, and the future side is an hour
rather than five minutes.** What the window protects is which *period* a delta
lands in, and a period is a month, so an hour either side changes nothing except
within an hour of a boundary. Five minutes was too tight against the premise of
the past-side bound: a backend that may have no route to NTP, up for months,
drifts minutes. Every honest delta from such a host tripped the check and was
reported at `Error` with a hint saying no working backend emits this, which is
how an operator learns to ignore the one line that means the ledger was written
wrong.

`quota.Metered` is the second half and neither is redundant. It multiplies
every byte by two configuration values that had no ceiling of their own, and an
int64 that wraps does not announce itself: it produces a plausible number, or a
negative one that credits the month back. It now clamps both, saturates the
arithmetic and refuses a negative count outright. NaN is tested before the
ordered comparisons rather than after, because both of them are false for it:
a NaN calibration would sail through, stay NaN through the multiply, and reach
`int64(NaN)`, which on the deployment platform is `MinInt64`.
`Engine.addUsageBatch` clamps too, because `Metered` clamps only its own copy and the raw packet count
went on to the ledger's second column unchanged.

An out-of-range calibration falls back to 100 rather than to the nearest edge,
and the difference is the whole point of the floor. Clamping up to
`MinCalibration` left the case it was added for intact: a stored 1, a fraction
typed where a percent was wanted, became 10 and went on under-billing tenfold,
while a stored 0 took the neutral branch and billed correctly. Neutral is the
only fail-safe answer for a value that is not a calibration at all, and it errs
toward the visible direction.

The calibration is bounded on both sides, and only the ceiling existed at first.
That left the whole of the silent direction open: 100 typed as 10 bills a
gigabyte of LTE as a hundred megabytes, the ledger never approaches the cap, the
quota never trips, and the portal shows the path healthy and under quota
throughout. It is the same failure a negative byte count is refused for, reached
through the multiplier instead of the operand, so `quota.MinCalibration` refuses
it in the portal and clamps it at the boundary.

`web.validate` bounds the same values with a message an operator can act
on; the clamp is the boundary, for a value stored by an older build or arriving
from a socket, where there is nobody to tell.

Between those two sits the stored blob, and it is seen by neither.
`store.LoadConfig` unmarshals it, `model.Normalise` does not touch `Quota`, and
nothing re-validates it, so a config saved under a build whose only rule was
"above zero" carries a calibration the portal would now refuse. That is not
cosmetic, because `MinCalibration` is newer than the field it bounds: a site
storing 5 billed at 5% before it existed and bills at 100% after, a factor of
twenty from one restart to the next. `Engine.reportQuotaSubstitutions` says so
at load. It reports rather than repairs, deliberately: `Metered` already
substitutes, so rewriting the blob would change no billing and would take away
the save-time error that is how an operator learns which figure to correct. A
zero calibration is not reported, because `validate` has always read it as unset
and filled in 100, so it is a value nobody chose rather than one being ignored. It keys on `quota.MaxCalibration`
and `quota.MaxOverheadPerPacket` rather than on a copy of the numbers, the way
the region checks key on `sysx.GeoSetName`: raise one alone and the portal
accepts a figure the clamp silently reduces, which under-bills every metered
byte with nothing anywhere saying so.

**Everything this key authenticates carries a label, because two of them used
to be the same function.** The probe MAC covers the first 50 bytes of the
packet; the handshake MAC covered a nonce string the peer supplied. Same key,
nothing to say which was which. So a peer that could get a challenge answered
could send a probe body as the nonce and be handed a valid probe MAC instead -
and a probe body is entirely reachable from a JSON string, because every field
can be chosen to land below 0x80, `DecisionSeq` included at up to
`0x7f7f7f7f7f7f7f7f`, which beats the millisecond wall-clock seed by six orders
of magnitude. The forged probe pins the backend's reply path to a tunnel of the
attacker's choosing and no later decision can move it. `probeLabel`,
`controlLabel` and `controlAckLabel` are the fix; `controlMAC` also refuses a
nonce that is not the exact shape `RandomNonce` produces, so there is no chosen
preimage to reason about in the first place. A new use of this key gets its own
label, and no label is ever a prefix of another.

Both changes are wire breaks, which is why `proto.Version` is 2. `Unmarshal`
reports a version mismatch as `ErrProbeVersion` rather than folding it into
`ErrBadProbe`, and the responder logs it separately: the two faults send an
operator to look at completely different things, and "check that the shared
secret is identical" during a staged upgrade is the one thing that is fine.

**Every operator string rendered into ruleset text goes through
`sysx.nftSafe`, because Go's `%q` was not the boundary it looked like.**
nftables' lexer reads a quoted string as everything up to the next double
quote with no escape processing at all, so the `\"` Go emits for a quote does
not neutralise it: the string ends there and the rest of the value is lexed as
rule text, loaded as root. Service names reach comments and interface names
reach `ifname` matches that way, and interface names were checked for nothing
but being non-empty. `web.validate` now holds an interface name to the
kernel's own shape (`ifaceName`: fifteen bytes, letters, digits and the five
punctuation marks real names carry, not one of the iproute2 read verbs, which
it takes from `sysx.IPReadVerb` rather than from a copy)
and refuses two paths on one interface, and the generators strip quotes,
backslashes, control and non-ASCII bytes and cap the length regardless of what
the blob holds, since a blob saved before the check is exactly what reaches
them. A clean ASCII name is not moved by a byte, which is what keeps every
existing ruleset identical; `sysx/hardening_test.go` pins both halves.

**The per-interface sysctl keys are in slash form.** `net.ipv4.conf.<iface>.rp_filter`
splits on every dot, so a VLAN sub-interface (`eth0.100`) named a device that
does not exist: the write failed on every reconcile tick, `rp_filter` stayed
at the system default, and the path read as dead for the §8 reason with the
sysctl error as the only clue. `sysx.rpFilterKey` renders
`net/ipv4/conf/<iface>/rp_filter`, where sysctl(8) takes dots literally.

**A network pushed down the control channel is re-parsed before it is written,
and what is written is what came back from the parse.** `sysx.EgressNetworks`
does it for `BuildBackendEgressRuleset` and `BuildLinkerEgressRuleset` alike.
`web.validate` already checks these, but that runs on a different host at save
time, so it cannot be the only check: what reaches the generator is whatever
the peer at the far end of a socket said. They were interpolated with `%s`,
unquoted, into a file loaded by `nft -f` as root, and a value carrying a
newline is not one bad rule but a free hand with the whole ruleset - a chain of
its own, a `dnat`, anything nft will load. Re-rendering rather than passing the
accepted string through is the half that makes it a boundary rather than a
filter: there is then no path by which an unexamined byte reaches the file.
`sysx.AddressLiteral` is the same treatment for the overlay address beside them,
which on the backend comes from the same pushed configuration and was the quiet
half of the same problem. It moves nothing for a configuration the portal
accepted, because `web.parseIPv4Network` already normalises to exactly this. A bad entry is
dropped rather than failing the batch, matching `mergeCIDRs`, because nft
rejects a whole table over one element and one unusable network must not take a
working ruleset down with it. The callers key their "nothing to install" branch
on what survives the parse, not on what arrived, or the mark rule goes in with
an empty ruleset behind it - which is the leak the rules-before-ruleset
ordering exists to prevent.

**And the third field on that message needed it too, which took a second pass to
notice.** `Overlay.Subnet` rides the same push as the networks and the address,
and it was still reaching the generated rules with a bare `%s` in
`BuildLinkerEgressRuleset` and, worse, reaching `nft insert rule` as an argv
element in `EnsureOverlayForwardExceptions`. A separate argv element is not the
protection it looks like: nft joins its own argv and re-lexes the result, so a
space in that value is a new rule token and a semicolon is a new rule, loaded
into `DOCKER-USER` as root. `sysx.NetworkLiteral` is the single-network half of
`EgressNetworks` and both now go through it. The two callers differ in what they
do with a value it refuses, and deliberately: the generator drops the subnet and
emits exactly what a site with no subnet gets, because one unusable value must
not reject a whole table, while the forward exceptions return an error, because
there is nothing left to install and the linker's control channel does not come
up without them. Host bits are masked rather than refused, matching
`web.parseIPv4Network` and the list beside it - nft answers `10.99.0.5/24` with
"Address has host bits set" and rejects the table with it.

The value is bootstrap-owned rather than operator-editable, so this is a
robustness boundary rather than a live hole once the handshake is mutual: what
reaches it is a typo, not an attacker. That is not a reason to leave it, because
the typo is the reachable case and `model.LoadBootstrap` was admitting it - see
§9.

**DNAT only, never SNAT.** Leaving the source address alone is the whole reason
srcds and the web server see real client IPs - for UDP as well as TCP, which no
proxy could do. The cost is that the backend must route replies from
`10.99.0.2` back out the tunnel (`ip rule from 10.99.0.2 lookup 100`) instead of
out pfSense. `sysx/nft_test.go` asserts the ruleset never contains a masquerade.

**The one source NAT is for traffic going the other way, and lives in its own
table.** `Frontend.BackendEgress` (off by default) makes connections the
*backend* originates from `10.99.0.2` leave by the frontend's public address.
That is not a weakening of the rule above: it applies to the opposite direction,
where there is no client address to preserve because there is no client. It
exists because a Source game server is listed in the server browser at the
address Steam observes its heartbeat coming from - there is no way to declare a
different one, deliberately, as anti-spoofing - so without it the server is
advertised at the house's own WAN address, which has no port forward behind it,
changes with the service, and is unreachable entirely while a CGNAT'd LTE path
is carrying traffic. Players who found it through the browser would bypass the
failover completely.

It is a separate nftables table (`failover_egress`) so the assertion on the
published ruleset stays literally true and the feature can be removed on its
own. The rule is scoped to `oifname <public>`: unscoped, it would also match
traffic leaving down a tunnel, which is a reply on its way to a player, and
rewriting that source is exactly what the rule above forbids. It is opt-in
because everything else the backend sends from the overlay address goes the same
way, and therefore through the LTE quota during a failover.

**The container half is selected by source network, because nothing else is
available.** Binding to the overlay address (`-ip 10.99.0.2`) is enough for a
service on the backend host, and needs no backend rules at all - the existing
`ip rule from 10.99.0.2 lookup 100` already puts that traffic on the tunnel. A
container cannot do it: the overlay address does not exist in its network
namespace. Nor can it be identified by process - `meta skuid` and cgroup
matching work on locally *originated* packets, and a container's are *forwarded*
through the host, so there is no local socket to inspect. What is left is the
bridge network's address range, which is what `Egress.Sources` configures.

**And only the internet-bound part of it.** Both egress rulesets qualify the
source match with `ip daddr != { … }` over `sysx.nonInternetDestinations` -
RFC 1918, CGNAT, loopback, link-local, `0.0.0.0/8` and `224.0.0.0/3`. Matched on
source alone the mark stamped everything a container sent: its DNS queries to
the LAN resolver, its traffic to the host's own LAN address, to a database on
the next bridge, to the panel that manages it. All of it went down the tunnel to
a frontend that can do nothing with a private destination, and the symptom was
the containers going offline the moment their network was ticked - unable to
resolve a name or reach their panel, while their internet traffic was fine. The
frontend's NAT is an internet address; only internet traffic should seek it out.
On the linker the same set qualifies the SNAT too, because its one interface is
both its way to the backend and its way to everything else on the LAN - and the
linker additionally marks and translates traffic to the overlay subnet, because
its main table has no route there (only its own table does, selected by the
overlay source or by this mark), so a container on a linker talking to a
service bound to the backend's overlay address has no normal route to be left
on. The backend needs no such rule: its main table carries the route to the
frontend overlay and a host route to every linker.

Two rules on the backend, doing two jobs (`BuildBackendEgressRuleset`). The
prerouting `meta mark` diverts the traffic - a forwarded packet is routed after
that hook, so the mark is what sends it to table 100 rather than out to pfSense,
and table 100 already tracks the active tunnel so it follows failover for free.
The postrouting `snat to 10.99.0.2` is what makes the frontend's rule match and
gives the reply somewhere to come back to. That SNAT sits at priority `-10`,
ahead of `srcnat` (100) where Docker installs its masquerade: allowed to run
first, Docker would rewrite the source to an address on the output interface,
and the tunnels have none.

**`BuildReturnRuleset` marks only `ct direction original`** because of this
feature. Egress connections have their replies arrive on a tunnel too. Without
the qualifier those replies would be stamped with `ReturnMark`, routed by table
100, and sent straight back out the tunnel instead of to the container waiting
for them. Only a connection whose *first* packet came from a tunnel is one whose
replies belong back down it.

**`Suspect` paths stay selectable.** A single lost probe demotes a path from
`up` to `suspect`. If suspect were ineligible, one dropped packet would abandon
the active tunnel - and LTE drops packets routinely. Sustained trouble is
caught two other ways: `FailThreshold` consecutive losses condemn the path, and
the loss/RTT thresholds block it as degraded. `Tracker.Usable()` is the
eligibility test; do not change it back to `Health() == HealthUp`.

**Failover is immediate, failback waits.** Moving to a worse path happens the
instant the current one is ineligible. Moving back to a better one requires an
unbroken clean streak of `HoldDownSec`. Any lost probe clears `cleanSince`, so a
marginal fixed line service that keeps half-recovering cannot drag traffic
back and forth.

**Quality selection only chooses between fallbacks, never against the preferred
path.** `Failover.Selection = "quality"` (off by default) changes exactly one
thing: once the preferred path is out, the replacement is the best-*measuring*
eligible path rather than simply the next one down the list - a clean LTE2 beats
an LTE1 dropping one packet in ten.

It is deliberately not "pick the best path". While the preferred path is usable
it keeps the traffic whatever the numbers say, and it wins the traffic back on
its clean streak alone. Priority order here is the *cost* order: the main link
is unmetered and the LTE services are capped, and LTE frequently measures better
than a congested fixed line. A selector that simply chased the lowest score
would park traffic on a metered link indefinitely and report itself as
optimising. `preferredPathID` is the guard; `qualityTarget` returns early on it.

Moving between two fallbacks needs both dampers, and neither is optional. The
candidate must beat the running path by `Quality.MarginPct` - measured against
the path actually carrying traffic, not against the one that is down, or a third
path could pull traffic off a second one it is no better than - and it must hold
that lead for `HoldDownSec`. Without the margin two similar links trade places on
measurement noise; every swap is a visible stall for connected players.
`Engine.beatenSince` times that hold-down against *the active path being beaten*
rather than against a particular challenger, because two candidates alternating
for the lead would otherwise restart the clock forever and the switch would
never happen however badly the active path was performing.

Because the margin applies in both directions there is a dead zone rather than a
threshold - moving A→B needs `score(B) < 0.75×score(A)`, moving back needs
`score(A) < 0.75×score(B)`, and both cannot hold at once - so oscillation on
noise is impossible rather than merely unlikely. What that does *not* bound is
how often a genuine alternation can switch: two links really taking turns being
much better, which is what a carrier working on a tower produces, would move
traffic every hold-down for as long as it lasted. `Quality.MinDwellSec` is the
floor under that, and it applies only to a choice between two working
fallbacks: it never delays leaving a path that has become unusable, nor a
failback to the preferred path.

The score is milliseconds-equivalent: `loss% × LossWeight + rtt × RTTWeight +
jitter × JitterWeight`. `LossWeight` defaults to 25 because for a game server a
clean 60ms link genuinely beats a lossy 30ms one. A flawless path scores zero
and cannot be displaced - the margin comparison is strict, so two idle tunnels
never swap.

**Detection speed is a portal preset, not a configuration field.** The
"Detection speed" dropdown (`model.DetectionPresets`: fast, standard, relaxed)
fills in four numbers, active interval, timeout, losses-before-down and window,
and the stored configuration carries only the numbers. The engine has never
heard of a preset, a site that never opens the dropdown is byte-identical, and
the numbers stay editable, so nothing new had to be validated or pushed. The
standard preset is pinned equal to `Defaults().Probe` so a fresh install reads
"Standard" and not "Custom".

Each preset carries its trade-off in `Note`, and the portal shows it beside the
choice together with the detection time the current fields give. That figure
is `ProbeConfig.DetectMs` in Go and a mirror of it in `app.js` (the page
recomputes as the operator types, and cannot call Go); keep the two in step.
That is the point of the feature, not decoration: a faster condemnation is
bought with false failovers on any link that drops bursts of packets, and every
false trip parks players on a metered path for the whole failback hold-down,
costs a visible switch each way, and counts towards quarantine. The fast
preset's 300ms timeout also has to stay above the worst round trip on the
slowest link or late replies are booked as losses, and since a reply slower
than the timeout is never measured, a Max RTT above it can no longer trip.
Probing at 100ms costs about 6.7 GB a month, both directions billed, while an
LTE path is the active one. Nothing else on the page says any of that, so the
dropdown has to. `DetectionPreset.Apply` (and the dropdown) lift the standby
interval to the new active one where needed, because validation refuses a
standby cadence faster than the active one and a preset the portal offers must
never produce a form it then refuses to save. The relaxed preset
exists for the opposite problem: a link that is condemned and recovers on its
own is one the standard tuning is too tight for, and the fix is a longer streak
and a longer timeout, not a lower loss threshold.

**The per-source limits carry the same kind of preset, for the same reason.**
`model.ProtectPresets` fills the five numbers under "Per-source limits"
(connection rate, concurrent connections, UDP packets, Source queries, block
seconds); the stored configuration carries only the numbers and the engine has
never heard of a preset. The figures are sized from what real clients send
rather than guessed, because a limit set from a guess produces "some players
cannot connect": a browser holds at most six connections to one host, a Source
client sends its commands at 30 to 66 packets a second capped by the tick
rate, the engine's own out-of-band throttle gives up near 60 queries a second,
and a carrier NAT routinely puts 16 to 64 subscribers behind one address, so
every figure leaves room for several clients sharing an address. The Off
preset is all zeros and is pinned equal to the shipped `ProtectConfig`, so a
fresh install reads "Off" and not "Custom". `Apply` writes the five limits and
nothing else: not the master switch, not the edge filtering, not the regions,
because a dropdown that armed the feature as a side effect would drop packets
nobody asked it to. The most generous preset parks a tripping source for the
shortest time, deliberately: on a shared address one park is every household
behind that NAT.

**A port is published by one enabled row per protocol, and `web.validate`
refuses the overlap at save.** A service row is a DNAT rule and DNAT is
first-match, so two enabled rows of one protocol sharing a port were never a
tie: the later row's overlap silently received nothing, which reads as the
service being down at the far end - and every per-row protect figure (a
ceiling, a lock, a connection override) was ambiguous about which row's
number governed the shared port. The allowances are as deliberate as the
refusal: a *disabled* duplicate row is a legitimate parked alternative (same
port, different target, flip which is enabled) and generates no rule to
conflict with - enabling it triggers the check at that save, which is the
right moment; the same port on tcp and udp is two ports to the kernel; and an
adjacent range shares no port. The portal also names the clash live
(`updatePortClashWarn`, the geo-warn pattern), because the validate refusal
lands only after Save is clicked and blocks every unrelated edit in the form
with it. That mirror holds three particulars deliberately: rows without a
usable port are skipped, because a cleared Port box holds 0 in the model and
validate refuses that row as an invalid port before its overlap loop runs -
scanned, a half-edited row announced a phantom clash against a row the
operator never touched; the scan runs in validate's order so two independent
clashes cannot have the banner and the refusal naming different pairs; and
the Add button seeds each new row with the first port from 5000 no existing
row covers, because a fixed seed meant two clicks of Add built the very form
this rule refuses, named "new and new". The refusal message identifies rows
by name alone and names are not required to be unique or non-empty, so a
blank renders as "(unnamed)" rather than as nothing.

What the rule deliberately removes is worth recording: a narrow enabled row
inside a wider enabled row's range used to work in two shapes - listed
first, it sent one port of a range to a different host (DNAT rules are
emitted in row order), and in any position its ceiling or region lock applied
to its sub-range regardless of which row's DNAT matched. Both were
order-dependent or invisible-by-inspection, and both are now expressed by
splitting the wide row so each port appears exactly once. The message warns
that disabling a row instead is only right for a true duplicate, because for
rows publishing to different hosts it silently moves the ports to the other
host - the very misdelivery the refusal exists to prevent. The generators
still tolerate an overlap (`mergePorts`, `sharedConnPorts`, and the `claimed`
dedupe in `model.QueryCachePorts`), because a blob saved before this check
can carry one and must keep loading; a site with one stored finds every save
refused until the overlap is fixed, with both rows named in the message.

**The two TCP connection limits can be overridden per service, and an override
replaces the shared rule for that row's ports rather than stacking on it.**
The shared figures have to be sized for the hungriest TCP service - a browser
holds six connections to one host, the panel more - while a game client holds
exactly one, so a single shared figure leaves a game port protected roughly
tenfold looser than it needs. `Service.NewConnsPerSec` and
`Service.MaxConnsPerSource` (zero meaning the shared figure, like every
per-service protect field) give the row rules of its own with its own numbers,
and its ports leave the shared rules, per limit, because a row may override one
figure and keep the other: a port left in both rules would face whichever limit
is tighter rather than the one chosen for it.

**"Leave" means subtracted as port intervals (`sharedConnPorts`), not skipped
as rows, and the first version got that wrong.** With the overriding *row*
skipped, any other row covering the same port put it straight back into the
shared rule, which sits with the shared figure while the override rule
carries the row's: a loosening override was silently dead, its clients
dropped (and parked) at the shared rate, with the drops attributed to the
bare shared counter. The overlap refusal above now keeps that state out of
the portal entirely, so through a save the subtraction only ever removes a
row's own ports - the interval arithmetic stays for the blob saved before
the refusal existed, which must keep generating the rules the operator
meant, never a rejected table. When no shared port survives the subtraction
the shared rule is omitted entirely, since its port set would render `{  }`
and nft refuses the whole table over it - and its *set* is gated on the same
condition, because a set nothing consults is dead weight the kernel holds
and a set list a reader cannot trust to mean the rule list.

Each override feeds a set of its own rather than the shared one, because the
threshold lives in the set's elements, not in the rule: an element is created
with the limiter of the rule that first added it, so one source touching two
services through a shared set would keep whichever threshold its first packet
happened to create. Set names fold from the service name exactly as region
names do (`foldSetName` is the one fold both use), with a numeric suffix on a
collision rather than a validate refusal, because unlike regions two services
may legitimately carry names one fold collapses. The two rule shapes have one
spelling each (`connRateRule`, `connCountRule`), written by the shared rules
and the overrides alike, and "this row overrides" has one definition
(`overridesConnRate`/`overridesConnCount`) consulted by the subtraction and
the emission alike - written out twice, a drift between them is a published
port with no connection limit at all, loading clean. The override rules are
emitted below the UDP limiters, deliberately: order changes nothing (their
ports are subtracted from the shared rules, and a tcp match cannot take a udp
packet), and a UDP flood is the highest-pps path through the chain, which
should not walk one TCP-only rule per override before reaching its own
limiter. The overrides are TCP only - they ride connection-state rules - and
validate refuses a nonzero value on a udp row rather than ignoring it, since
a limit the operator believes exists is worse than none; the portal hides the
two inputs on udp rows and clears them with the model when the protocol
changes, so a hidden value can never block a save naming a field nobody can
see, and the geo-warn banner now covers every per-row protect setting - a
lock, a ceiling, a connection override - configured while Protection is
disabled, because all of them live in the table the master switch removes.
The counters carry `:name` the way the ceilings do, so the portal attributes
the drops with no further work, and the presets are untouched: `Apply` still
writes only the five shared limits.

**No eligible path means keep the last route.** `selectPath` returns `0`, the
caller leaves `e.active` alone, and the installed route stays. Withdrawing it
would blackhole traffic; leaving it means a path that recovers finds the route
already pointing at it. This is the dead-man behaviour and it is intentional.

**Quota is a policy block, not a health verdict.** An over-quota path stays
`up` in the portal and is simply not selectable. That distinction is what lets
the system say "these links work, you just have not approved paying for them"
and offer the approve button. Merging the two states would lose that.

**Overage approvals are time-boxed.** `store.Grant` has `Until` and optional
`ExtraBytes`. A 2am click must not silently disable quota enforcement for the
rest of the month. The absolute `CeilingBytes`, if set, overrides even a live
grant.

**Packets are metered alongside bytes.** The carrier bills the encapsulated
datagram on the WAN, not the payload inside the tunnel. `quota.Metered` computes
`(bytes + packets × overhead) × calibration%`. Counting payload alone
undercounts by 5–15%, meaning the real cap is hit while the ledger still thinks
there is headroom.

**Usage deltas are buffered on disk when the control channel is down.** That
window is exactly when LTE data is burning hardest - a failover to LTE often
coincides with the frontend being unreachable. Dropping accounting then would
lose the usage that matters most.

**The portal lives on the frontend, not the backend.** When all three tunnels
are down, the backend is unreachable by definition - and that is precisely when
somebody needs to see why and click "use LTE2 anyway". The frontend is in a
datacentre on independent internet, so the portal survives a total path outage.

**A portal number field rounds unless its units are fractional, and clamps to
its declared range when the operator leaves it.** Every numeric
input coerces a cleared box to zero rather than to `NaN`, which JSON writes as
`null` and Go decodes as a no-op, and rounds unless the call site says
`float: true`. Both directions were reachable and neither was harmless: an empty
`overhead_per_packet` stored 0, which is a legal "no per-packet overhead" and
under-bills every metered byte by 5 to 15% in silence, while a decimal typed
into any of the thirty-four fields `model.Config` declares as an integer failed
the whole `PUT` with "cannot unmarshal number 90.5" and blocked every unrelated
edit in the form until the operator found a field they may not have touched.

Rounding is the default and the float is the opt-out, which is the way round it
has to be: thirty-four integer fields against eight float ones, and the first
version was opt-in and reached four, so it was an invariant stated in a comment
and held in four places. The opt-out is about the units the *input* carries
rather than the Go type behind it: the two quota caps are `int64` and are still
float here, because the box is in GB and its handler multiplies, so rounding it
turns anything under half a gigabyte into 0 and 0 is how a quota is disabled.
Where the units and the type disagree, the units win.

The range half was declared and not implemented for a commit, and then
implemented only where a call site happened to declare a bound. `min` and `max` on
the element are advisory: `saveSettings` posts with `fetch`, so the browser never
runs constraint validation, and nothing clamped - so typing 5000 into Calibration
stored 5000 and every later save was refused, blocking unrelated edits, which is
the exact failure declaring the bounds was meant to close. The clamp runs on
`change` rather than on `input`, because clamping every keystroke fights the
operator: typing "1" toward "100" in a field with a floor of 10 would snap to 10
under their cursor. An empty box still reads as 0, and a value that parses to
`Infinity` - a pasted 309-digit figure - goes to the field's ceiling rather than
to the end of the range it overflowed towards, because 0 in a quota box is how a
quota is disabled and a pasted `-1e400` sent to the *ceiling* is Calibration
1000, over-billing tenfold.

The bounds have to be the ones `validate` actually enforces, or the clamp is
decoration: the five probe inputs and the four quality weights declared none, so
typing 10 into "Active interval (ms)" or 150 into "Switch margin (%)" still built
a body the endpoint refuses. They carry `validate`'s own floors now, and the two
quota boxes carry a ceiling of 2^30 GiB, which is `store.MaxLedgerValue` and also
what keeps `v * GB` inside an int64. That one runs the other way too:
`validate` refuses quota caps past the same constant, because the ledger
saturates there, so a limit above it is one the recorded usage can never reach
- the quota never trips, silently - and a bound that lives only in the browser
is decoration for a hand-written PUT.

What none of this fixes is an empty box meaning zero. A cleared Overhead box
stored 0 before this change too, because JSON `null` onto a zero field and a
literal 0 are the same thing to Go's decoder - the comment claiming otherwise has
been corrected. What coercion buys is that the model always holds a number, which
is what stopped the detection hint quoting a figure for a form `validate`
refuses. The under-billing is a separate hole and is still open.

`web.TestEveryFractionalPortalInputOptsOutOfRounding` is what holds it, and it
takes the float list from `model.Config` by reflection rather than from a copy,
so a field added tomorrow is covered the day it is added. Both directions are
silent for a while: a float that loses its opt-out turns 0.4 into 0, and on a
quality weight that stops the selector counting latency with nothing in the
portal saying so, because `Normalise` repairs that group only when every weight
in it is zero.

**The portal must never be able to take the agent down.** It binds an address on
the admin tunnel, and that address does not exist until `wg-quick` has brought
the interface up - unit ordering asks for that but cannot guarantee it, and an
admin tunnel down for any other reason has the same effect. Returning the listen
error killed the process: probing stopped, the control channel closed, and
failover was gone until somebody noticed a restart loop. `Server.listen` retries
every 5s instead, warning once, and the failoverctl socket is opened *before*
the portal so the local fallback exists in exactly the situation it is for.

**A login attempt is counted before its hash runs, at most two hashes run at
once, and an unknown account costs the same hash a wrong password does.**
Each check is 600k PBKDF2 iterations in the process that also runs the
probers. Counted after the hash, a burst of concurrent requests all passed
the lockout before any of them had been counted; `loginSem` refuses what it
cannot run with the same 429 the lockout gives. `Store.CheckPassword` burns a
hash against a fixed salt on a missing row, because a response in
microseconds against hundreds of milliseconds was telling anyone on the admin
tunnel whether the shipped account name had been changed, and
`store.HashesSpent` exists so that is pinned structurally rather than by a
clock.

**A state-changing request a browser says came from another site is refused,
whatever cookie it carries.** `SameSite=Lax` on the cookie was the whole of
the CSRF defence, and it stops holding on an older mobile browser, which is
the lost phone the login is written for, while "same site" includes every
other port on the portal's address. `crossSite` reads `Sec-Fetch-Site` and
`Origin`, which browsers send on every POST; failoverctl over the socket and
curl from a shell send neither and are untouched. Two shapes the headers
alone admitted are refused as well, and the second is the one the check
exists for: `Origin: null` is an opaque origin (a sandboxed iframe, a
file:// page) and never this portal's own page, and a browser old enough to
send neither header on a cross-site form POST still sends the form's content
type, one of the three a form can produce and none of which this API
accepts. A shell posting JSON without naming its type still passes; one that
lets curl default to a form type is told why. Every API response also
carries `Cache-Control: no-store`, because two of them hold secrets.

**The notification target is validated, and alerts go through a client that
follows no redirects.** The URL names a host this root process posts a bearer
token to, and it used to go from the form into the request unchecked, with an
unrecognised kind silently meaning "webhook", which is the branch that sends
the token wherever the URL says. `validateNotify` requires one of the three
kinds, an http or https scheme and a host. `notify.client` is its own client
rather than `http.DefaultClient` because a Telegram bot token lives in the
URL path, and a redirect handed it to whoever answered.

**A pin cannot land on a path that is over quota or disabled.** A pin to a
path that is down is an operator override and stays one. Quota is a policy
block with a time-boxed approval beside it precisely so that a 2am click
cannot switch enforcement off for the month, and a pin has no expiry, so
honouring one there was that outcome by another button; `Engine.Pin` refuses
it and names the approve button. `handleApprove` bounds the grant's gigabytes
for the same family of reason: a negative, non-finite or oversized figure
landed outside int64 on the way to bytes, and a negative `ExtraBytes` is read
by `quota.Evaluate` as no byte limit at all.

**The first-run password has to be changeable, because of where it is written.**
It is generated on first start and logged in the clear, so it lives in the
journal for as long as the journal is kept. Without a way to rotate it, anything
that could read the journal held a permanent credential. `POST /api/password`
takes the account from the *session* rather than the request body, requires the
current password, and drops every other session for that account - the usual
reason to change a password is that somebody else may have had it. Over the
root-only socket (`failoverctl passwd`) no current password is required, because
the case that path exists for is not having one, and anyone who can reach that
socket can read the database anyway.

**The portal binds an admin WireGuard interface, not the public IP.** WireGuard
already provides encryption and peer authentication, so there are no
certificates to renew and no public TCP surface. The login is defence in depth
for a lost phone, not the perimeter. (It also sidesteps a real conflict: ports
80 and 443 are DNAT'd straight through to the backend, so the portal could not
have used them anyway, and ACME HTTP-01/TLS-ALPN-01 would both fail.)

**An extra host gets its own overlay address, not a second layer of DNAT.**
Publishing from a machine behind the backend could have been done by DNAT'ing
again on the backend and demultiplexing by port. Giving it `10.99.0.3` on its
own `dummy0` instead means no second translation, no port demux, and no port
collisions - two boxes can both run 27015. It also carries the stable-address
property one hop further, so the linker's replies survive a failover for the
same reason everything else does. The backend needs one route to reach it and
its existing connection marking handles the replies unchanged.

The bigger payoff is egress selection. On the backend, binding a service to the
overlay address *is* the selector for leaving via the frontend's public address.
That holds one hop down: `srcds -ip 10.99.0.3` gets the server-browser heartbeat
right for free, while everything else on that box keeps its normal route. The
`Egress.Sources` CIDR list is not needed and should not be used there - it
exists for containers, which cannot bind an address that does not exist in their
namespace, and it catches every packet from the network it names.

**A linker is never told which tunnel is active, because it does not need to
be.** Its whole job is to put traffic sourced from its overlay address onto the
backend, and the backend already tracks the active path in table 100. That is
why there are no probes, no `decisionSeq`, and no metering in
`internal/linker`: not an unfinished agent, a complete one for a job that is
genuinely this small. Adding decision handling to it would create a second thing that has to
agree with the frontend, which is the failure mode §8 warns about for pfSense.

**A linker has no observe mode, and that is a decision.** The other two agents
need one because their rules move published traffic the moment they exist. The
linker's rules match only packets sourced from, or addressed to, its own overlay
address - and nothing on the box uses that address unless a service was
deliberately bound to it, or the frontend's DNAT points at it. So on a host
where nothing has opted in they are inert. What actually directs traffic to a
linker is that DNAT, which has an observe mode and is where the decision belongs.

**A linker's routing table is configurable, and that is not a nicety.** The
number belongs to the host's own namespace, not to this system. `DefaultLinkerTable`
is 200; the first real deployment landed on a machine already using 200 for its
second ISP, under the name `isp2`, and the agent wrote its own default route
straight over that host's - sending the operator's other traffic to the backend
with nothing anywhere reporting it. `Linker.Table` is set in the portal row and
must also appear in that host's bootstrap file, because the rule it names is what
carries the control channel: the agent cannot be told a value it needs in order
to be told anything. The agent reports back what it actually used so the two
cannot drift unnoticed.

**The linker reports `rp_filter` and never sets it.** The other two turn it off
because their tunnels carry no address of their own, which makes even "loose"
mode drop probe replies - broken by construction, as §8 explains at length. A
linker has an ordinary interface with an ordinary address, and on a host with
one route to the internet the reverse lookup lands on the arrival interface and
passes. Silently changing a system-wide sysctl on a machine that is somebody's
game server first is not this agent's business, so it warns and says when to
suspect it.

**Egress networks belong to exactly one host.** `EgressSource.Host` is not
tidiness. Docker's default bridge is `172.17.0.0/16` on every machine and the
allocator walks `172.18`, `172.19` and so on in the same order on each one, so
several hosts routinely hold the identical subnet. A global list would have
every agent installing every row - pulling containers onto the tunnel on hosts
the row was never meant to touch, silently, and billing them to the LTE quota.
The matching rule is the opposite of the one for paths: the same CIDR on two
hosts is normal and must stay legal, while a repeat within one host is rejected.

**Shaping is at both ends because a queue only controls the direction it sits
in front of.** `Path.Shape.ToBackendMbit` is the frontend's queue on that
tunnel - the house's download - and `ToFrontendMbit` is the backend's, the
house's upload. Only the second is sent down the control channel, because the
first is none of the backend's business. Both are zero by default and a site
that sets neither issues no `tc` command that changes anything.

The value belongs slightly *under* the measured line rate. At or above it the
queue forms in the carrier's buffer instead of ours, which is the entire thing
being fixed: that buffer is enormous, serves in arrival order, and puts seconds
of delay in front of a game packet stuck behind a download. CAKE rather than
fq_codel because it does the rate limiting itself rather than needing an htb or
tbf parent, and because its flow isolation gives sparse flows priority - which
is what keeps a 66-byte probe every 250ms out from behind a bulk transfer with
no classification to maintain. `ShapeOverheadBytes` is 80 because the shaper
counts the payload it is handed while the carrier bills what leaves the WAN.

Being able to shape the *download* direction at all is a property of owning both
ends. An ordinary home router can only drop traffic that has already crossed the
bottleneck; the frontend is upstream of it.

**TCP MSS is clamped on every SYN that leaves by a tunnel, on both hosts.**
The tunnels run at WireGuard's 1420 and everything either side of them at
1500, so a *forwarded* TCP connection - a player to a containerised server, a
container to the internet through the frontend - depended on path MTU
discovery: the host in front of the tunnel sending ICMP "fragmentation
needed" and the far end acting on it. Plenty of far ends never see that ICMP,
and Valve's servers are the canonical case: steamcmd from a container routed
out through the frontend completed its handshake and sat at "Retrying…"
forever, the first full-size segment from Steam dropped at the tunnel and
nothing telling Steam to send smaller ones, while the same container was fine
by the house's 1500-byte path. `writeMSSClamp` puts a forward chain in the
frontend's `failover` table and the backend's `failover_return` table:
`oifname { tunnels } tcp flags syn tcp option maxseg size set rt mtu`. `rt
mtu` is the leaving route's MTU, so the number tracks the tunnel rather than
being written here. Forwarded packets only - a connection a host originates on
its own address already sizes itself from the route - and it rides in the two
mode-gated tables, so observe mode touches nothing.

**Protection is a separate nftables table, and everything in it is off.** Same
reasoning as `failover_egress`: `NFTTable` carries the published services and is
asserted to contain no translation, this can be removed on its own, and a reader
can tell which rules publish from which rules drop. Two chains, because they
need different information - `raw` (-300) runs before conntrack, so the
blocklist and the malformed packets cost nothing to discard, and `filter` (-150)
runs after conntrack and before `dstnat` (-100), the only window where a rule
can know a packet's connection state and still stop it before it is translated
and sent down a tunnel.

**Every protection rule is scoped to the public interface, and that is a safety
property rather than an optimisation.** The system's own traffic - probes on
51999, the control channel on 51998, everything between overlay addresses -
arrives on the tunnels. A limiter that could match it would let the frontend
condemn a healthy link because of its own firewall and move traffic to a metered
one. `web.validate` refuses to enable protection without a public interface for
exactly this reason, and `sysx/protect_test.go` asserts that neither port nor
either overlay address ever appears in the generated ruleset.

**There is no SYN-proxy option and its absence is deliberate.** SYN proxying
requires the handshake to be untracked (`notrack` in the raw hook), and this
frontend has to track every connection in order to DNAT it. The two cannot both
hold, so the switch would have broken every published service the moment it was
ticked. Per-source connection-rate and concurrent-connection limits cover the
same ground here.

**Source-engine limiting matches only connectionless packets.** `@th,64,32
0xffffffff` is the first four bytes after the UDP header, which the A2S queries
and connection attempts carry and an in-game client never does - its packets are
sequence numbered. That is what makes a tight limit safe for players already
connected: it cannot touch their traffic. Without the payload match the same
rule would throttle gameplay at a rate chosen for queries. Safe for connected
players is not the same as safe, though: one server-browser refresh sends the
three A2S queries at once, so a limit in the low single digits parks anybody
who refreshes twice inside a second - which is why the presets' floor is 10 a
second, and why the old shipped figures of 2 and 3 were raised.

**The legacy-query drop is edge hygiene, not a limiter, so it is a plain
toggle.** `Protect.DropLegacyQueries` drops the two deprecated Source
connectionless queries before conntrack: A2S_SERVERQUERY_GETCHALLENGE (0x57)
and A2A_PING (0x69). Both were confirmed against the live servers - ping
draws no reply at all, and GETCHALLENGE returns a 9-byte challenge to a
5-byte request, a 1.8x amplifier - and neither has been sent by any client
since the challenge was folded into the queries themselves and Valve removed
ping responses engine-wide. It matches the same way the query-rate limiter
does, the connectionless header then the type byte (`@th,96,8 { 0x57, 0x69 }`),
so the three live query types (0x54-0x56) and in-game traffic are untouched,
and it is scoped to the Source-engine ports like that limiter: with none
configured it activates nothing rather than dropping on every UDP port. In
the raw chain because junk must not cost a conntrack entry. This is the
complementary half of the query cache's choice not to answer these two: the
cache stays silent on them (answering 0x57 would make the frontend the same
1.8x reflector), and this drops them outright where the operator wants them
gone rather than merely unanswered.

**The query cache terminates A2S queries at the edge, and that is a carve-out
from "no userspace handling of published traffic", not a breach of it.** What
invariant 2 protects is the conntrack property of §3: a player's flow must
keep its 5-tuple across a failover, which no proxy can give it. An A2S query
is a stateless one-shot request with no flow to preserve, so answering it at
the frontend destroys nothing - and it is the one protection the per-source
limits cannot give. Those key on a source address being real: a hundred real
bots trip them and are parked, but a flood that randomises its sources never
trips a per-source limit, lands on the service ceiling, and the ceiling drops
legitimate browser queries with the flood, on a cheap VPS whose datacentre
only filters volumetric attacks. The cache does what a modern Source server
itself does: every source is challenged before it is served, the challenge
(HMAC over source and a time bucket, no per-client state to exhaust) is
never larger than the query that provokes it - strictly smaller for INFO,
byte-for-byte equal for the 9-byte PLAYER and RULES queries - so nothing
amplifies, and a spoofed sender never sees it, so a spoofed flood gets
nothing while challenged clients keep being answered from memory. Reflection
at 1.0 for the equal-sized queries is the floor any UDP responder has, and
`qcache_test.go` pins the ratio in both directions.

**The challenge bounds a spoofed source and says nothing about a real one,
which is why a verified source is paced by reply bytes.** An address that has
echoed its challenge could draw the whole cached reply, up to `maxFragments`
datagrams of 4 KB, for every 9-byte query it sent, from the frontend's
public uplink, paced by nothing in this package and only optionally by the
nft per-source limiter, which is sized for browsers rather than for 64 KB
replies. `qcache/pace.go` is a token bucket of reply bytes per source address
per port: a burst a server browser's first look never notices, a refill that
holds an abuser to 64 KiB/s, charged for the whole reply or not at all so a
browser is never handed half a multi-packet reply, and dropped rather than
re-challenged, since the source has already proved itself. The table is
bounded and pruned because its keys are chosen by whoever sends. The
`Paced` counter beside `Answered` is what a real address asking faster than
any browser looks like.

**RULES is refreshed at five times the INFO interval, and served under a
window stretched the same way.** It changes on a map change and not per
second, and it is by far the largest of the three replies: on a modded
server tens of KB a time, polled at INFO's cadence down the billed tunnel
twenty times a minute for as long as any real address kept asking, which
made the "25 MB a month" cost note false by an order of magnitude. The
staleness bound scales with it (`rules_stale_sec` in the snapshot) for the
reason the three-interval floor exists, or a reply being served perfectly
well would go dark between its own refreshes.

**All three query types are cached, and that is forced rather than chosen.**
The redirect is a NAT verdict, and NAT verdicts bind to the conntrack flow:
the chain is consulted for a tuple's first packet and never again, so the
`@th,96,8` type-byte match decides which *flows* are captured, not which
packets. A server browser sends INFO, PLAYER and RULES from one socket, so a
tuple that queried INFO first has its RULES packets delivered to the cache
whatever the match says - a type left out of the redirect list is not passed
through to the real server, it is silently dropped on every socket that ever
sent another query first. A game client's join and play ride a socket of its
own, whose first packet is not a query, so it binds to the dnat and is never
captured. `model.QueryCachePorts` is the one enumeration both halves share -
the nft redirects and the engine's responder sockets - because deriving them
twice is how a query gets redirected to a port nothing answers. The redirect
keeps the destination port (`redirect`, never `redirect to`), so the
responder binds the service port itself and no port mapping exists to drift.

Off by default, one switch (`Config.QueryCache`), independent of `Protect`
in both directions. The sockets follow the loaded rules, not the mode, and
"the loaded rules" is a persisted record, not the saved configuration:
`applySystemConfig` writes the enumeration it just loaded to `meta`
(`qcache_applied`) and `Revert` clears it, and whenever the mode is not
armed `startQueryCache` builds its sockets from that record. Both halves
took a failure to learn. A cache gated on the mode alone left every
redirected query pointing at a closed socket the moment the operator
disarmed, because invariant 13's disarm deliberately leaves the installed
ruleset - the redirects included - in the kernel. And a cache built from the
saved configuration reopened the same blackhole through two other doors: a
save that shrank the enumeration while disarmed stopped sockets the
still-loaded redirects kept delivering to, and a crash-restart while
disarmed (the gate first read an in-memory flag, and the unit runs under
`Restart=always`) started no sockets at all. Observe with nothing recorded
still starts nothing, which is what keeps observe's promise: the refresh
stream rides the active tunnel and must not be sent or billed.
The refresh is demand-driven, and demand is a *verified* query - one whose
source has echoed its challenge back. An unqueried port polls nothing, so a
backend full of Source servers costs only what is being asked about, and a
bare or wrongly challenged query stamps nothing, because demand drives the
refresh stream down the billed tunnel and must not be drivable by a spoofed
source: a trickle of bare queries costing the sender nothing would otherwise
keep every port's refresh running through an LTE failover indefinitely. What
that costs is one extra retry on the first query of an idle port, which a
real browser does anyway. A failed fetch is retried at the refresh cadence,
not the ticker's quarter-interval - pacing on last-success alone had a
crashed game server polled at four times the configured rate for as long as
it stayed down - and a cache past its staleness bound answers nothing rather
than advertising a server that may be gone. The refresh interval is `QueryCache.RefreshMs`, zero
meaning the shipped 3000; validate bounds it on both sides (500 to 30000),
because below the floor the refresher is a continuous poll of the operator's
own server over the billed tunnel, and above the ceiling every browser is
looking at counts half a minute old. The staleness bound beside it is
`QueryCache.StaleMs`, zero meaning automatic: the shipped 10 seconds, or
three effective refresh intervals where the refresh is slower. The relative
floor is the load-bearing one, and it is why empty means automatic rather
than a number: between polls every answer is served from the staleness
window, so a bound under three refresh intervals has a healthy port going
dark between refreshes with one failed fetch unretryable - validate refuses
an explicit value that does that, while an empty box can never be argued
into it, which is also what keeps a blob saved with a slow refresh under an
older build from being blocked on unrelated edits. Both defaults are
`qcache`'s exported constants (`DefaultRefreshEvery`, `DefaultStaleAfter`),
keyed on by validate and by `engine.queryCacheTimings`, which holds both
floors again for the blob validate never saw. The protect chains run before dstnat, so with
both features on the limits drop first and a parked source never reaches the
cache; the portal warns, without refusing, when the cache is on with
protection off entirely, because that is supported but leaves nothing else
in front of the published ports.

**The feed-driven blocklist is a table of its own, and that is the decision
the whole feature is arranged around rather than a filing choice.**
`BuildProtectRuleset` renders `delete table` followed by the whole table, so
every change to protection rebuilds it - which is why `Engine.protectApplied`
exists at all, to keep a save that touched nothing from resetting every
counter, unparking every blocked source and releasing every engaged region
lock. A list that refreshes several times a day cannot live inside a table
with that property: it would hand a flood a clean slate on its own schedule,
with nothing connecting the two. In `failover_blocklist` the refresh is one
`nft -f` carrying a `flush set` and an `add element`, which is a single kernel
transaction touching no rule, so the counters and everything the protection
table holds are untouched by it. It also means the list works with protection
switched off entirely, which is the ordinary case for a site that wants a
blocklist and no rate limiting, and it keeps `nft_test`'s assertion about the
published table literally true.

`applyBlocklist` reloads the table and then refills the set in the same
breath, and that pairing is not tidiness: a rebuild empties the feed set
whatever was in it a moment ago, so a save that changed an exception would
otherwise switch the list off silently for up to a refresh interval, with the
portal reporting it as on.

**And a refill the kernel refuses is retried by the refresher, because
nothing else here would.** The latch describes the table, and it is set
whether or not the elements went in - correctly, since the table is fine and
rebuilding it is not the repair - so a later save with nothing changed takes
the unchanged branch and skips the refill along with the reload. The refresh
does not cover it either: the feed republishes about daily against a four
hour interval, so nearly every attempt is a 304, which by design loads no
elements. Between them the table sat with an empty set, dropping nothing,
while the portal reported thousands of networks loaded, until somebody
happened to change a blocklist setting. `Engine.blLoadFailed` is what
`maybeRefreshBlocklist` comes back from, on `blocklistRetryEvery`. Only a
refused *load* is remembered: nothing usable surviving the parse is left
alone, because the parse of a fixed list is deterministic and the next
attempt fails identically, which is the reasoning the linker's refused egress
push already carries.

**And the refusal is on the card, because the figures beside it are not
about the kernel.** The refresh accepts a list, counts it and writes it to
the cache before the load runs, so a load the kernel refused read as N
networks, loaded, no error, while the set held the previous list or nothing
for as long as the retry kept failing. `BlocklistStatus.LoadError` carries
what the kernel said until a load succeeds, and the portal renders it ahead
of a failed fetch. The doc on that type says the same: `Networks` and
`UpdatedAt` describe the last list accepted, and only `Loaded` and
`LoadError` together describe the set.

**`blOn` is whether the table is in the kernel, not whether this process armed
it, and the difference is a disarm.** Invariant 13 leaves the rules loaded, so
the table goes on dropping - and recorded as unloaded, the portal said the
rules were not in the kernel and that this was expected in observe mode, which
is false in the one direction that matters, while the drop counter froze
because the sampler read the same field. The counter is the only thing that
would have said otherwise. So an unarmed apply leaves the record alone, and
`sampleBlocklistCounter` is what corrects it in both directions from the
kernel itself: the kernel saying the table is not there means the record
goes with the latch, and a reading means it is. That readback is also the
only thing that finds a table left behind by an armed process this one has
replaced, since the unit runs under `Restart=always` and a restart into
observe mode installs nothing - the hole `qcache_applied` is persisted for,
closed here by reading the kernel rather than by writing a record down. It
is why the sampler's blocklist half is gated on the feature being enabled
rather than on `blOn`: gated on what it sets, a cleared record would be
permanent.

**"The kernel saying so" is `sysx.TableMissing`, and the distinction from a
read that merely failed is load-bearing.** The first version cleared the
record on any error, reasoning that the next successful read would restore
it. It would, but that sampler runs only while somebody has the portal open,
and the loader trusts the record: one `nft` timing out under a large load
while the tab was open left `blOn` false once it was closed, and the next
refresh then accepted a new list, wrote it to the cache and the card, saw no
table to fill, loaded nothing and forgot the retry. Every 304 after that
loads nothing by design, so the kernel kept the old list until the feed next
changed with the portal open again, while the card read as fresh. A failure
that does not name the table now costs the latch and nothing else.

**`protectOn` carries the same shape, and it did not until the blocklist's
fix was read back against it.** `applyProtect` set it to `armed`, so a
disarm recorded the still-loaded protection table as off: the card vanished
and nothing was sampled, and a source parked mid-flood read as protection
being off. An unarmed apply now leaves it alone, `sampleProtect` is gated on
the record *or* the feature being enabled and sets the record from the
readback, and its failed-read branch drops all three samples whatever the
failure - the portal states them as live facts - while clearing the record
only on `TableMissing`, for the reason above.

**It is the one thing here that acts on data nobody in this deployment
reviewed, so every rule around it is about bounding a bad fetch.** Everything
else a packet is matched against was typed or pasted by an operator and saved
through `validate`. This arrives from a third party on a timer.

The geo fetch's design note refuses a schedule outright, and that argument
does not simply transfer, which is worth stating because reading it as though
it did would kill the feature. Whole-or-nothing exists there because a
truncated *allowlist* silently bars real players: the closed direction, and
unrecoverable without somebody noticing. A truncated *blocklist* drops less
than it should, which is open. A country list going stale costs a handful of
newly allocated networks, while a blocklist's entire value is freshness, so a
click-only one is a feature that quietly stops working the week after it is
set up. So the schedule is defensible here and what has to be defended instead
is every way this list could become wrong in the closed direction:

- **Whole or nothing**, exactly as `fetchCountry` is. The danger is not a file
  that fails to parse, it is one that parses into something plausible: an
  error page, a redirect body or half a list, every one of which yields a
  shorter perfectly valid list if bad lines are skipped.
- **A shrink guard**, for the failure the parse cannot catch: a short but
  syntactically perfect list, which is what a half-generated or partly
  migrated feed looks like. Nothing here can tell that from a genuine mass
  delisting, so the tie is broken towards keeping what works. The floor is
  measured against the *loaded* list, which does not move on a refusal, so a
  real collapse is refused every time until somebody looks rather than
  ratcheting the list down one refusal at a time - which is what measuring
  against the previous fetch would have given.

  A refusal is a state rather than a failure, and it is paced and reported
  as one. Retried at `blocklistRetryEvery` it was a full download (the ETag
  is deliberately not advanced on a refusal, since a 304 against a list this
  host never loaded would read as confirmation), an `Error` line and an
  event row every fifteen minutes for as long as nobody intervened - nearly
  a hundred rows a day pushing real events out of the Activity tab.
  `Engine.blShrinkRefused` marks the streak: the retry runs at the refresh
  interval, the `Error` and the event are written once per streak with a
  `Warn` on each later attempt, and the status carries the refusal
  throughout. The hint also has to be true: the floor is measured against
  the list in memory and the cache file is read once, at start, so deleting
  it on a running frontend changes nothing, which is what the first hint
  said to do. Accepting the feed's new list means stopping the unit,
  deleting `blocklist-cache.json` and starting it again.
- **A prefix floor and a coverage ceiling**, for the failure the entry
  counts cannot see. The parse and the shrink guard both count entries and
  say nothing about how much address space an entry covers: nine
  syntactically perfect lines (`1.0.0.0/8`, `32.0.0.0/3`, `128.0.0.0/3` and
  their like) cover half the routable internet, pass whole-or-nothing, and
  are nine entries against thousands. `sysx.CheckBlocklist` refuses any
  survivor shorter than `/8` as a bad line would be refused, and refuses a
  merged list covering more than 2^27 addresses (about three percent of
  IPv4, several times the honest level1 figure) the way the shrink guard
  refuses: a state, once per streak, retried at the refresh interval, with
  `Engine.blRefused` and `refuseBlocklist` shared between the two. The floor
  is applied *after* `dropNonInternet`, and that ordering is load-bearing:
  the honest feed carries `224.0.0.0/4` and `240.0.0.0/4` from its bogon
  source, which are stripped as reserved space and would otherwise refuse the
  real list every day. The cached list goes through the same check at boot,
  because a cache written by a build without it is exactly what boot installs
  with no fetch.
- **Carrier-grade NAT and private space stripped before anything is loaded**
  (`sysx.dropNonInternet`). This is the one filter that protects people rather
  than the ruleset: a feed that ever listed a slice of `100.64/10` would drop
  a large number of real mobile players at once, every one of whom sees the
  service as down. Private and reserved space is dropped beside it because a
  source in it arriving on the public interface is already what
  `Protect.DropSpoofed` exists for, and a second rule dropping it would make
  one counter mean two things. Overlap rather than containment, because the
  damage is done by any entry reaching into one of those ranges.
- **The last good list on disk**, so a restart with the feed unreachable still
  installs protection and boot never waits on somebody else's host.
- **A failure never empties anything.** An old blocklist beats none, which is
  the opposite of the query cache's rule about stale data and right for the
  same reason: there, stale means advertising a server that may be gone; here,
  stale means blocking a network that may since have been cleaned up. The
  portal says the age out loud, because a list that stopped refreshing six
  weeks ago keeps working and keeps dropping, and nothing else would say so.
  When it starts saying so is `blocklistStaleAfter`, and the status carries
  the verdict rather than the browser recomputing it: the threshold was
  written down in Go and again in `app.js`, and two copies of a number with
  nothing to fail between them is how the card starts disagreeing with the
  constant that claims to own it.

**The list never enters the configuration blob.** It would bloat every export,
bump `cfgVersion` on each refresh - which is what pushes configuration to the
backend - and ride the `PUT` body cap. It is agent state, like the backend's
meter baselines, and it lives in a file beside the generated rulesets.

**TCP only, and that is a choice about which false positive you can live
with.** A source this list gets wrong is a visitor who cannot connect, with
nothing on the box saying why. On a UDP game port that is a player dropped
mid-match; on TCP it is a connection that does not open, which is the
recoverable direction. The rule is stateless and matches every packet rather
than only a SYN, for the region locks' reason: the set answer is fixed per
address, so a source the list admits can never be newly caught, a listed flood
costs no conntrack entry, and a source appearing in the feed also ends flows
already in progress.

The chain sits at priority -310, ahead of the protection table's raw chain at
-300, so a listed source costs one set lookup and nothing else: no conntrack
entry, no limiter state, no region set walk. It is scoped to the public
interface for the same safety property the protection table carries, and
`web.validate` refuses to enable it without one - a third party's list able to
match a probe could condemn a healthy link and move traffic to a metered one.
One thing it structurally cannot do is lock the operator out of the portal,
which is worth knowing before enabling it: the portal binds an admin WireGuard
interface over UDP, so no rule here is even consulted for it.

**The feed is a built-in constant rather than a configurable URL, and that is
a security property.** The value would otherwise be an operator field naming a
host this root process fetches from on a timer and loads into nftables, which
is a far larger thing to get wrong than a country code - and `handleGeoFetch`
already refuses anything that is not a country code rather than escaping it,
for the same reason. It is fetched from `iplists.firehol.org` rather than from
the git repository the lists are built in, which is upstream's own request:
GitHub asked them to limit how often that repository is updated, so it now
lands once a day and the README points consumers at the distribution site. The
file is byte-identical and answers a conditional request with a 304 exactly as
the repository did, so the refresh cadence is unaffected. FireHOL level1
specifically, and not one of the larger
lists beside it: it is the conservative aggregate, and the aggressive and
proxy lists will eventually name a carrier NAT, which this deployment's own
per-source presets are already sized around (16 to 64 subscribers behind one
address).

**It ships present and disabled, which is what "included" has to mean here.**
`model/defaults_test.go` pins that nothing in the shipped configuration is
live, and this needs the rule more than the example service rows do: shipped
on, a fresh install would start dropping traffic on the strength of a list
nobody has looked at, and would make the running frontend depend on an
outbound fetch on a timer - the dependency `geofetch.go` says out loud it
never takes.

**The refresher re-reads its configuration each pass rather than capturing
it.** A minute ticker asks whether anything is due; the interval, the enabled
switch and the revert latch are read on every pass. That is what lets a
changed interval or the feature being switched on take effect without the
goroutine being torn down and restarted from a settings save, which is
invariant 9's whole family of bugs avoided rather than guarded against. It
runs on `baseCtx`. `installBlocklistElements` takes `Engine.blMu` rather than
`applyMu`, and that is a lock of its own for a reason: the element load
touches no route, and an interval set of tens of thousands of entries takes
nft seconds, so under `applyMu` a path condemned during a refresh waited
behind the load before `evaluate` could move traffic. What `applyMu` was
buying there was the runner - a swap to observe landing mid-load - so
`Reconfigure` takes `blMu` around the swap instead, and `applyBlocklist`
takes it inside `applyMu` (always in that order) and calls
`loadBlocklistElements` directly. `rememberBlocklist` counts the list before
it takes the state lock for the same family of reason: the count is the whole
parse, filter and merge, and under the write lock it stalled the decision
loop and every probe result for the duration.

**Region locks are operator-declared network lists, not a GeoIP database.**
`Protect.Regions` is named lists of CIDRs; `Service.GeoRegions` locks a port to
their union, dropping everything else in the raw chain. A GeoIP database would
be a second external dependency with a licence and an update cadence, and a
stale copy fails in silence in whichever direction it happens to fail. The
lists arrive two ways and land in the same field: the portal's Fetch button
(`POST /api/geo/fetch`) has the frontend download the aggregated lists for a
set of ISO country codes, or the operator pastes them (`deploy/geo-zones.sh`
prints the same files offline). The fetch fills the settings form, never the
configuration - what came back still goes through the operator's eyes and
then through `PUT /api/config` like anything typed - and it happens only on a
click, never a schedule: an automatic refresh that half-succeeds at 3am would
replace a working allowlist with nobody watching, while staleness only costs
a few newly allocated networks. It is also whole-or-nothing (`fetchCountry`):
a truncated download is valid CIDRs all the way to the cut, so any bad line,
an empty list, or a response over the size cap fails the entire request
rather than becoming a plausible fragment of an allowlist. The caps are one
ordered story (`geoFetchMaxTotal` < `maxRegionsBytes` < `maxConfigBytes`):
what a fetch fills in must fit back through a save, or the button hands the
operator a form the save endpoint refuses with "request body too large" on
every save until the list is trimmed by hand - and
`deploy/geo-zones.sh` buffers for the same reason, printing nothing unless
every country fetched, because a redirect holding half a region is that same
fragment made by hand. Country codes are
checked against two-lowercase-letters before they go near the URL - every
code, in a first pass, so a bad one behind a good one is refused with zero
requests sent - and the fetches then run concurrently (bounded, and tied to
the request context so a closed tab cancels them) rather than eating a
timeout per code in series. Validation refuses anything nft would choke on;
what IPv4 means is defined once (`web.parseIPv4Network`, mask width included,
because a bare `To4` test admits an IPv4-mapped IPv6 network that saves,
generates nothing, and then blocks every later save when its stored form
fails to re-parse). Region names are folded to nft
identifiers at generation (`sysx.GeoSetName`, which validate also keys its
collision check on, so the two cannot disagree about which names are one set)
and each folded set name is emitted once, because
two names the fold makes identical are one set to nft and defining it twice
rejects the whole table; validate refuses that collision at save, the build
survives it in an older blob. The lockdown sets share that namespace, so a
region name folding onto `geo_lockdown_tcp/udp` is refused as reserved at
save, and the generator shifts a stale blob's region set aside rather than
defining the lock set twice with two types. The rules are stateless
and per-packet, deliberately: the set answer is fixed per address so an
allowed player can never be newly caught, an out-of-region flood costs no
conntrack entry, and a lock engaging also ends flows already in progress. The
lists are merged in Go before they reach the file (`mergeCIDRs`), because CIDR
blocks either nest or are disjoint and nft rejects the whole table over one
contained duplicate - a generous paste must not take every limit down.
A region is direction-neutral: `Service.GeoBlock` chooses per service between
admitting only the named regions (the default, negated lookups ANDed into one
rule) and dropping exactly them (one positive-match rule per region, because
"inside any of them" is an OR and a single rule ANDs its matches - two blocked
regions on one rule would drop only their intersection and silently admit
both). A reference that resolves to nothing fails open, and the open answer
differs by direction: `web.validate` refuses the dangling reference at save,
so meeting one means an older or hand-edited blob, and the build must not
take a published service off the air over it. On an allow lock any dangling
reference means no rule for that service - the rule is one AND of negated
lookups, so emitting it for just the references that resolve would silently
bar every player the missing region was meant to admit, a stricter lock than
was configured. On a block lock the resolved regions keep their rules and the
dangling one simply drops nothing, because there each region is its own rule
and dropping less is the open direction.

**Export and import are the configuration blob itself, and an import fills the
form rather than the configuration.** The file is the shape `GET /api/config`
serves and a save `PUT`s back, so a restore puts the same system back rather
than a reconstruction of it: services, protection with its region lists, the
query cache, linkers, egress networks, notifications. It is deliberately not a
byte identity and must not be described as one, because `GET /api/config`
serves the stored blob raw and nothing re-validates that on load: what comes
back from an import is the file after everything a save would do to it, so an
older build's export returns with the fields that build never wrote filled in,
and a blob this build would now refuse - a stored service-port overlap, a
region-name fold collision, a calibration below `MinCalibration`, all of which
§6 records as legally storable - is refused on the way back in rather than
quietly restored. Import follows the geo fetch's rule for the same reason,
because it also arrives from outside and decides every published port and every
limit on a live host: what came out of a file goes through the operator's eyes
and then through `PUT /api/config` like anything typed.

It is checked on the host rather than in the browser, and by the same function
the save uses. `POST /api/config/check` and `PUT /api/config` both go through
`Server.decodeConfig`, and that sharing *is* the promise: a file the check
accepts is a file a save accepts, and one it refuses carries the message the
save would have given. Two hand-copied preambles is exactly how that stops
being true with nothing failing, and the two had already drifted by a line
before the feature was a day old. What the shared half does is bound the body,
refuse a field this build has never heard of, refuse anything after the end of
the configuration, pin the server-owned fields and run `validate`. That is also
what makes the result safe to bind a form to: a file written by an older build
is missing whatever has been added since, exactly as a stored blob is, and
`model.Normalise` is the one copy of the repair for that. Doing it in `app.js`
would be a second copy to keep in step, and the failure when it drifted is a
row builder reaching into a structure the file never carried. `validate` fills
an absent `services` list in for the same reason: it marshals back as JSON
null, the form binds a row builder straight to it, and a hand-trimmed backup
took the settings page down from Published services downward, with no Save, no
Discard and no Import left on it to get back from.

**A field this build cannot name is refused rather than dropped, which is the
opposite of the decoder's default.** Rolling the frontend back is a documented
flow (§2), and restoring that morning's export into the older build dropped its
query cache, its per-service connection overrides and every remembered country
code in silence, handed the result back as an unconfigured form, and wrote that
to the database on Save. Upgrading again does not bring them back, because
`Normalise` fills defaults rather than the operator's values. `proto` reports a
version mismatch separately from a bad MAC for the same reason: a build that
cannot read what it was sent has to say so, because the two faults send an
operator to different files. It costs the portal nothing, since what the page
sends is what this package marshalled.

**And `Decode` stops at the end of the first value, so what follows it has to
be refused separately.** Two exports concatenated, or a truncated file with
anything after the cut, were accepted on the strength of their first half.
That matters here more than on the save because this endpoint writes nothing,
which makes `curl --data-binary @backup.json` the obvious way to check a backup
from a shell - and there is no `JSON.parse` in front of it there to catch what
the decoder did not, so the operator learns the file is bad on the day they
need it.

Four fields stay with the host being imported into. Two of them are the ones a
save discards anyway, `pinServerOwnedFields`: the overlay addressing, which is
bootstrap-owned on both hosts, and the mode, so a file taken from an armed host
does not arm the host it lands on. The other two are `pinHostIdentity`, and
that one is import-only, because the settings form is where they are set and a
save has to keep accepting them. `Frontend.PublicIface` and
`Frontend.PublicIP` describe the machine rather than the deployment, and a
file's copy of them fails in the direction that hides best: published traffic
is translated only when it arrives on that interface, and the protection chains
are scoped to it as a safety property, so a name belonging to another box is a
table that matches nothing, with every published service dead behind a
configuration that saved cleanly and three paths still measuring perfectly.
`Frontend.BackendEgress` sits in the same struct and does travel: it is a
decision about how the deployment routes, not a fact about the hardware.
Restoring onto the host the file came from sees no difference either way, which
is the case a backup is taken for.

`pinHostIdentity` runs **after** `validate` and `pinServerOwnedFields` runs
before it, and that split is the parity promise rather than housekeeping. The
server-owned pair is discarded by a save too, so validating with them pinned is
validating what a save validates. The host-identity pair is not: a save keeps
whatever the form holds, since the form is where they are set. Pinned ahead of
`validate`, this host's blank public interface replaced the file's own good
value and `validate` then refused the file for it, naming a service the file
publishes perfectly well - and the host with a blank one is the half-configured
replacement box, which is exactly where a restore is being attempted and the
one place there is nothing to suggest what to fix. Validate therefore sees the
file as a save would see it, and the form is filled with this host's identity
afterwards.

**The browser's half is four rules, and each of them is a bound or a
commitment point.** The file is sized before it is read, because a picker
offers All Files whatever `accept` says and reading first is a bound on memory
already committed, which is the argument `proto.MaxFrameBytes` carries in the
other direction. The file's own bytes are posted rather than a re-serialisation
of the parse, so what the host validates is what is on disk and no number
`JSON.parse` cannot hold exactly is rounded on the way; the parsed copy is kept
only to tell "this is the wrong kind of file" from "the settings in it are
wrong". The export is compact rather than indented, because indenting is about
1.7x and carries a region-heavy export past `maxConfigBytes`: what this button
writes has to fit back through the endpoint that reads it, which is the
ordering `geoFetchMaxTotal < maxRegionsBytes < maxConfigBytes` already exists
for. And the imported configuration is committed to the page only once it has
rendered, because `renderSettings` empties the form as its first statement and
appends section by section, so a throw partway leaves half a form bound to a
configuration nothing else knows about - and a throw landing after the save bar
leaves a Save that posts a configuration the operator was never shown in full.

The file input's own events are kept off the form's delegated listeners, and
that is not tidiness either. Choosing a file fires a bubbling `input` before
`change`, which the form reads as an edit, so every import asked to discard
changes nobody had made: a guard that fires unconditionally is one an operator
learns to click through, and the edit it exists to protect is the half hour of
typing it will eventually be hiding. The relayed click from the button bubbles
for the same reason, and ran the whole `sameConfig` walk and all three banner
scans twice, undebounced, before the picker opened.

**The automatic region lock lives entirely in the kernel, like the parking
blocklist it copies.** `Service.GeoAutoPPS` makes the lock conditional: a
`limit rate over` trigger writes the port into a dynamic `geo_lockdown_<proto>`
set (timeout `GeoLockSeconds`, default 60s) and the drop rule matches only
while the port is in it - so the lock engages at line rate mid-flood with the
agent deciding nothing and polling nothing, holds while the flood lasts, and
releases on its own after it stops. The trigger rule runs *before* the drop
and takes no verdict, which is load-bearing: it must see the whole flood,
including the packets the drop is discarding, or the surviving in-region
traffic alone would fall under the threshold, the entry would expire
mid-attack, and a burst would get through every timeout. One lockdown set per
protocol, so a tcp flood cannot lock a udp service on the same port number.
The engaged locks are read back out of the kernel with the counters
(`ProtectState`) and said loudly in the portal, because an engaged lock looks
exactly like the service being down to everybody outside the region.

**A dynamic set that is full fails open, so nothing that can fail is allowed
to sit ahead of a verdict in the same rule.** A set at its `size` refuses the
add and the kernel answers NFT_BREAK, which abandons the rest of the rule and
moves to the next one. Every limiter here was a single rule shaped `add
@<limit> {...} add @blocked { ip saddr } counter drop`, so a full set skipped
the drop *and the counter behind it*: fail-open, with the portal reading zero
drops on that limit at exactly the moment it stopped being enforced, which is
also what a threshold nothing is tripping looks like. One blocklist is shared
by every limiter, so a full one did that to all of them at once.

NFT_BREAK ends a rule and not a chain, which is the whole of the fix. With
parking on, the limiter's rule now ends in `jump park_<counter>`, and that
chain is two rules: `add @blocked { ip saddr }`, then `counter drop comment
"<counter>"`. A full blocklist breaks the first and the second still runs, so
it costs the parking and nothing else. It has to be a jump rather than
statements appended to the limiter's rule, because a jump resumes at the *next
rule* of the calling chain and never at the rest of the calling rule. One chain
per limiter rather than one shared, because the counter and the drop must stay
in the same rule as the comment naming them: that is what `ProtectState` reads
back and what the portal attributes drops by, and one shared chain would give
every limiter a single counter and no attribution. With parking off there is no
add that can fail, so the counter and the drop stay inline and such a site
generates the table it always did, byte for byte.

The limiter's own add cannot be moved out, because it *is* the condition the
rule tests. There, headroom is the only defence: `sourceSetSize` (262144) and
`rateSetTimeout` (10s) are what provide it, and both are pinned by tests
because reverting either is silent. The rate sets take an element per source
*seen* rather than per source tripping, so occupancy is new sources a second
times the timeout, and the 65535/60s these started at filled in about 1100 new
sources a second. Read the arithmetic as time bought rather than a hole closed:
26k new sources a second is roughly 13 Mbit/s of small packets, and a
source-randomised flood is exactly what per-source limits cannot answer, which
is why the query cache exists. The cost is paid at both ends and the comment on
`sourceSetSize` carries both, because only one of them is obvious: a hash set
sizes its bucket table from `size` at load, so each set is 4 MiB before it holds
anything, and a *full* set is tens of megabytes of slab, which is the
attacker-driven figure.

`rateSetTimeout` is a timeout from element creation, not from the last packet:
the generator emits `add`, and `add` does not refresh an existing element's
expiration - only `update` does. That is what makes the occupancy arithmetic
hold, and it also means a flooding source is handed a fresh full token bucket
every time its element expires, at any value the constant could take. What
makes that survivable is parking rather than the number, since the trip puts the
source in `@blocked` and the raw chain drops it there on its next packet. The
leak is reachable only with `Protect.BlockSeconds` at 0. The lockdown sets keep
65535 and are not this number rounded down: their key is a port and `validate`
refuses port 0, so that is every value which can reach one.

**Counters exist because a limiter nobody can see is worse than none.** "Some
players cannot connect" and "that threshold is too tight" look identical from
outside. Every drop rule carries a `counter` and a comment; `sysx.ProtectState`
reads them back out of the kernel with `nft -j`, because the numbers live in the
rules and reloading the table resets them. That is also why a save that leaves
the generated protection ruleset unchanged skips the reload (`Engine.
protectApplied`): the reload resets the counters, unparks every blocked source
and releases every engaged region lock, and an operator saving a probe interval
mid-flood must not hand the flood a clean slate. The portal shows the numbers
beside the parked sources. Whether a counter's packets were dropped is the
API's `ProtectCounter.Drops` flag, read from the rule's own drop verdict in
the same `nft -j` readback - the auto-lock trip counter carries none - so
neither the portal nor the parser infers semantics from a counter's name,
where "geo" being a prefix of "geo-trip" is a trap waiting for a `startsWith`. The lockdown sets are read
back by their two exact names, never by the `geo_lockdown_` prefix, because
region sets share that namespace and an operator's `lockdown_eu` must not be
scanned as engaged-lock state for a protocol called "eu".

**That readback is narrowed twice over, because it runs every five seconds
for the life of the process.** It listed the whole table, which meant the
region allowlists came back with it - and those are the table's bulk by orders
of magnitude, since ten fetched countries is tens of thousands of interval
elements. Every sample had nft serialise megabytes of JSON and the frontend
unmarshal all of it, on the engine's `Run` goroutine, in front of probe
results and the decision loop, to read a few dozen counters and at most a
handful of set elements. `ProtectState` now lists the table terse (`-t`, which
omits set contents) for the counters and the set *names*, then lists only the
state sets the table declared - `blocked` and the two lockdown sets, by exact
name - for their elements. Region set elements never leave the kernel, and a
site with no parking and no automatic locks is one small command. Elements are
parsed only from the per-set listings and never from the table document, which
is what makes the flag safe to lean on: an nft old enough to ignore `-t` under
`-j` costs the saving and never a double-counted blocklist.

**And the parked list is bounded on the way out.** The `blocked` set is sized
for `sourceSetSize` entries, and a flood that parks a large share of that is
exactly when this runs every five seconds: the whole list was held by the
engine and serialised into every status poll, a multi-megabyte body per
second per viewer, while the engine was deciding failovers, and the portal
showed twenty of them. `ProtectState` hands back `maxBlockedReported`
longest-remaining sources and the total beside them (`ProtectStatus.
BlockedTotal`), and `ExecRunner` caps what any command may hand back at
`maxCommandOutput`, failing the read rather than growing the process.

**And it is skipped entirely when nobody has the portal open.** The counters
feed `Status` and nothing else - no decision, no alert, nothing written down -
and the kernel keeps counting whether or not the agent looks, so an unread
sample buys nothing and costs process spawns forever.
`Engine.Status` stamps `statusAt` and `sampleProtect` returns early once it is
`protectSampleIdleAfter` (30s) stale. The portal polls status every second, so
any live viewer holds it open with a wide margin, including a background tab
whose timers the browser has throttled.

**Stopping the sampling is not on its own stopping the serving, and that is
the half a gate like this forgets.** `protectStatus` hands back the last
sample with no freshness test, so the first request after an idle spell used
to render whatever the kernel said when the portal was last open - not one
tick old, as old as the idle spell - and the portal states those as live
facts: "N sources currently parked", "Releases in Ns", an engaged region lock
that looks exactly like the service being down to everybody outside it. That
is the reading `applyProtect` and `Revert` already blank all three samples to
avoid, arrived at through a third door. `Status` takes the stamp with `Swap`
so the gate opening is an edge and drops the samples across it, by the same
means and for the same reason.

**Dropping it is not enough on its own, because the gate stops the sampling
too.** The card would then be empty until the tick, which is up to five
seconds of blank protection panel on every load, so the same edge raises
`sampleWake` and `Run` samples at once rather than on its next 5s tick. The
edge is what triggers it, never the samples being empty: empty is also what a
*failing* readback looks like, so a fetch keyed on absent data would fire on
every poll of a broken table, at one `nft` per second on the request path,
which is worse than the tick the gate was added to remove. The request that
raises it still answers with nothing, since the sample runs on `Run`'s
goroutine and is not waited for - reading the kernel on an HTTP handler is
what the tick exists to avoid - so the panel fills on the next poll, a second
later, rather than on the next tick.

That wake is also what keeps the failed-read branch honest. Its job is to drop
the reload latch when the table has gone missing, and the only thing that
consumes that is a save, which comes from an operator whose status polling is
what holds the gate open - but the polling opens the gate and `sampleProtect`
is what acts on it, so waiting for the tick left a window where the latch had
not been re-tested since the portal loaded. A save landing in it took the
unchanged branch and skipped a reload the table needed, leaving protection
absent while the portal said it was on. Raised on the same edge, the re-test
happens as the portal opens.

**The path samples are one transaction per tick, not one per path.** Same
reasoning as `addUsageBatch`, reached on a loop that never stops: SQLite
defaults to `synchronous=FULL` so every commit fsyncs the WAL, and
`Store.Open` holds `MaxOpenConns` at 1, so three paths was three fsyncs every
five seconds with every other reader in the process queued behind them - the
portal's own API calls included. `store.AddPathSamples` takes the tick's rows
together under one timestamp, which is also the honest record: they are one
view of the system, and half of one is not a sample. There is no
single-sample wrapper beside it, for the reason `Store.AddUsage` records: a
method nothing in production calls is where the tests go and the coverage
claim stops being true.

**WireGuard handshake age never influences a decision.** It is collected and
displayed for context only. A WireGuard interface stays up long after the link
beneath it has died - catching that is the entire reason the probes are
end-to-end.

---

## 7. Invariants

Breaking any of these is a correctness bug even if the tests pass.

1. The overlay addresses live on `dummy0` and never change. Failover changes
   only `dev`.
2. No SNAT, no masquerade, no userspace forwarding of **published** traffic.
   The `failover_egress` table is the one source NAT, it applies only to
   connections the backend originates outbound, and it must stay in its own
   table and stay scoped to the public interface. The query cache is the one
   carve-out and it forwards nothing: it *terminates* stateless A2S queries
   at the frontend, which have no flow whose 5-tuple could be broken - see
   §6 for why that is not the proxy this invariant forbids.
3. Each path has a **unique** routing table and a **unique** fwmark. Two paths
   sharing either means both probe through the same tunnel and a dead link
   tests as healthy. `web.validate` rejects duplicates. The per-path fwmark
   rules also carry an **explicit priority** (`sysx.ProbeRulePrefBase`) so they
   outrank the backend's broader `from <overlay> lookup 100` rule. `ip rule
   add` without one takes the first rule's priority minus one, so each rule
   added lands *ahead* of the previous - and the backend adds the path rules
   first. That put the source rule on top and sent every probe reply down the
   active tunnel instead of its own: standby paths still got replies, so they
   read healthy while measuring a mix of two tunnels.

   **Both sides of that comparison must be pinned, not just one.** Fixing only
   the path rules leaves the same bug waiting for the next source rule anybody
   adds - which is exactly what happened when `overlay.subnet` introduced a
   second one. The path rules were correctly at 30001-30003, the new `from
   10.99.0.0/24 lookup 100` was handed 30000 by the kernel, and every probe
   reply went back to matching the wrong rule. Source rules now carry
   `sysx.ReturnRulePrefBase` (32500), behind the path band and ahead of main,
   and `EnsureReturnRule` moves any rule it finds at another priority rather
   than leaving it beside the correct one. Never add an `ip rule` here without
   an explicit `pref`.

   **And it happened a third time, in the two rules nobody had got to yet.**
   The frontend's control rule and the backend's return-mark rule were still
   being added bare, so the kernel handed both 30000, immediately ahead of the
   path band. They are now `sysx.ControlRulePref` (29999) and
   `sysx.ReturnMarkRulePref` (29998). Those values are deliberately where the
   kernel had been putting them rather than where they arguably belong: nothing
   sits between them and 30001, so pinning changed no ordering on any running
   host. Moving them behind the path band is a separate decision, not a
   side-effect of writing the number down.

   Ahead of the path rules was survivable only because no path shared their
   marks, which was a property of the configuration and not of this code, so
   `web.validate` now rejects a path mark equal to any of `ControlMark`,
   `ReturnMark`, `EgressMark`, `LinkerReturnMark` or `LinkerEgressMark`. Before
   that, typing `0x200` into the settings form was enough to make one tunnel's
   probe replies leave by whichever tunnel was active, and read healthy doing
   it.

   **Moving a rule adds before it deletes.** The gap only exists on an upgrade,
   which is the one time these run, but during it a marked packet matches
   nothing and falls through to main: a probe then measures whichever tunnel is
   active instead of its own, and in observe mode the control channel has no
   route at all. `ensureProbeRules`, `EnsureControlRoute`, `EnsureEgressRule`
   and `EnsureReturnMarkRule` all install the pinned rule first and clear the
   strays afterwards.

   **And a path's rules fail closed, because a lookup rule on its own fails
   open.** A rule whose table holds no route for the destination is skipped,
   not terminal, so with the tunnel absent `fwmark 0x101 lookup 101` sends the
   probe on to the next rule that matches - on the frontend that is main and
   the public uplink, on the backend it is `from 10.99.0.2 lookup 100` and the
   active tunnel. Each path therefore carries a second rule, `fwmark 0x101
   unreachable` at `sysx.ProbeDenyRulePrefBase + id` (31001–31003), behind the
   lookup and ahead of everything else, so a marked packet with no route in its
   own table gets ENETUNREACH. That is the failure `Prober.sendFailed` and
   `hold` were written for and had never actually been reached on a host with
   a default route.

   The reason this is an invariant and not a tidy-up is conntrack. A frontend
   that boots before `wg-quick` has no probe routes, and its probes used to
   leave the datacentre addressed to `10.99.0.2`. On a site with backend egress
   on they matched `ip saddr 10.99.0.0/24 oifname eth0 snat` on the way out. A
   source NAT binding belongs to the connection, not to the interface, and the
   prober keeps one socket for as long as sends succeed - so once the tunnels
   came up every probe from that socket still carried the public address, the
   backend answered to the public address from an ephemeral port that matched
   no conntrack entry, and nothing was listening there. (That was the second
   fault in the boot report; the first was the reconciler never installing the
   route at all, see the never-created-table trap in §8. Either alone was
   enough to keep a path dead for the life of the process.) The rules go in for every path
   whether or not its interface exists yet (`EnsureProbeRoutes`), because the
   interface-less case is the one they are for, and the route follows from the
   reconciler when the tunnel appears. It is a rule rather than an
   `unreachable default` inside the table so the table carries only the one
   route this system installs - the number belongs to the host (invariant 8).

   **The band is the ownership line, in both directions.** A fwmark is only a
   number, and a host that already policy-routes may refuse on the same value
   for its own reasons, so a `fwmark … unreachable` outside 31001–31099 is
   neither "already installed" nor a stray and is never touched. Inside it,
   everything is this system's: `EnsureProbeRoutes` sweeps any refusal whose
   mark no path carries - a mark edited in the portal, or the shipped defaults
   a backend runs on until its first push - because unlike an orphaned lookup
   rule, which selects an empty table and does nothing, an orphaned refusal
   blackholes that mark for good. `RemoveProbeRoutes` clears the whole band,
   not just the configured marks, for the mark changed while the agent was
   stopped. `web.validate` bounds path ids below `sysx.ProbeDenyBandSize`
   (100), because both bands are derived from the id: at 100 the lookup lands
   on the egress rule's priority, and a large one carries the refusal past
   the source rules, where a probe would be routed before it was refused.

   **The two egress lookups carry the same backstop, for a worse version of
   the same reason.** `fwmark 0x300 lookup 100` on the backend and `fwmark
   0x301 lookup <table>` on a linker fail open the moment the table loses its
   default - the active tunnel deleted, the LAN route bounced - and a marked
   container packet then leaves by the host's own internet, where Docker's
   masquerade gives it that address. The binding belongs to the connection, so
   once the route is back the same flow is sent to the frontend carrying an
   address its NAT does not match, dead until the entry expires - never, for
   a UDP flow that keeps sending - and a heartbeat sent in the gap lists the
   server at the house's address, which is the one thing the feature exists to
   prevent. `EgressDenyRulePref` (31100) and `LinkerEgressDenyRulePref`
   (32403) sit behind their lookups; each is owned by its pinned priority
   alone, installed by `EnsureEgressRule` / `EnsureLinkerEgressRule` and
   removed by their counterparts. The source rules, the control rule and the
   return-mark rule deliberately get none: observe mode depends on the
   backend's control dial falling through table 100 to the seeded main route.
4. Probe results reach the tracker in sequence order. Out-of-order delivery
   scrambles the consecutive-loss counts that condemn a path.
5. Every probe and control frame is HMAC-authenticated. Nobody outside can
   forge path health or steer traffic.
6. Backend reply routing must match the frontend's choice. Asymmetric flows
   break pfSense state.
7. Observe mode must not move traffic - but it must still measure. The split is
   deliberately not "changes nothing": the overlay address, sysctls, per-path
   probe tables, fwmark rules and the backend's route to the frontend overlay
   are installed for real in both modes, because without them the probe sockets
   cannot bind and every path would follow the single active route, making the
   observation worthless. None of that moves traffic. Observe mode suppresses
   the main-table route to the backend, the DNAT ruleset, the backend's
   reply-path default route, and - added with them, for the same reason - the
   shapers and the protection rules. A queue discipline does not misdirect
   traffic the way a route does, but it decides what is dropped and when, and a
   rate limiter plainly does; observe mode's promise is that nothing the agent
   has done can be felt by a player. See `Engine.applySystemConfig` and
   `Agent.ApplyConfig`; `realRunner()` is the escape hatch.

   The blocklist is on that list too, and needs no exception: its rule drops
   packets, so `applyBlocklist` goes through the gated runner, and
   `loadBlocklistElements` tests the table being loaded *and* the runner
   applying. Those read as one condition and are two, because the record of
   the table survives a disarm exactly as the table does: with no table there
   is no set to fill, and with a table loaded before the disarm a refresh
   would change what a live rule drops. So the list stops moving where it
   stands, and observe writes no feed file and loads nothing.

   **It also loads no nftables table, on either host.** The backend's
   connection-marking table (`failover_return`) was installed as plumbing on
   the strength of being inert - the mark it restores selects table 100, whose
   default route observe mode never installs - and it is inert, but it was
   also a table sitting in `nft list ruleset` on a host whose portal said there
   was none. It now goes through the gated runner with the rest of the data
   plane: the file is written in both modes, loaded only when armed. The `ip
   rule` beside it stays plumbing, exactly like the probe rules - a rule into
   an empty table is nothing - and that is what lets arming take effect with
   one reload rather than a rule add that can fail.

   **`sysx.isReadOnly` is the other half of that promise, and it fails in the
   dangerous direction.** A command it wrongly calls a mutation is not run and
   returns `("", nil)`, success with empty output, which every readback in this
   package reads as "not installed". So a misclassified *read* does not error;
   it tells the agent the opposite of the truth and the agent reinstalls what is
   already there. Three were wrong: `tc qdisc show` (live, because `EnsureQdisc`
   takes the gated runner), and `nft -a list` / `nft -j list`, which failed an
   `args[0] == "list"` test on the flag. When you add a command here, add it to
   `TestDryRunnerSuppressesMutationsButRunsQueries` in both directions: the
   read list and the mutation list.

   **And the verb is read by position, never by scanning the arguments.**
   The `ip` and `tc` branch used to call any command a read if any argument
   was `show`, `get` or `list`, and every one of those is a legal Linux
   interface name: a path whose tunnel was called `list` turned `ip route
   replace ... dev list` into a read, which observe mode then ran for real.
   `sysx.ipVerb` skips the leading option flags, takes the subsystem word,
   and reads the token after it. `web.validate` refuses those three names
   too, because a name that is also a command word is a name waiting for the
   next scan.
8. **Revert must remove everything the agent installed and touch nothing it did
   not**. In particular, never the WireGuard tunnels, never the overlay
   address (something may be bound to it), and never a queue discipline on a
   tunnel this system was not shaping. `Engine.Revert` removes a shaper only
   from paths that have a rate configured, because an interface the agent never
   shaped carries somebody else's.

   **The apply path has to hold the same line, and for a while it did not.**
   `EnsureQdisc` with a rate of zero is reached for every unshaped path on
   every settings save and every config push, and it removed any CAKE it
   found: an operator who had shaped a tunnel by hand, on a site that never
   set a rate in the portal, had it taken off on the next save with a
   "changed" line as the only trace. The agent's shaper is recognised by the
   exact parameters it writes, `overhead 80` and `besteffort`, read back from
   `tc qdisc show` (`sysx.qdiscInfo`); a cake without that signature is left
   alone by a zero rate and replaced by a configured one, since a rate is the
   operator asking for this shaper on this interface.

   **Two host-wide sysctls are set and deliberately never restored.**
   `EnsureSysctls` writes `net.ipv4.conf.all.rp_filter=0` and
   `net.ipv4.ip_forward=1`, and neither revert puts back what was there
   before. Restoring forwarding could take a host's own routing down with
   the agent, and `all.rp_filter` interacts with every interface's own
   value, so the previous figures are not safe to reapply blind. Both
   outlive an uninstall, and `uninstall.sh`'s summary should be read with
   that in mind.

   **It takes two commands, because there are two hosts.** `failoverctl revert`
   reaches only the frontend; the backend's half is `failover-backend -revert`,
   and it must be run second, with that host's unit stopped first (invariant
   12). Taking the reply path down while the frontend is still armed and DNATing
   breaks every published service on the spot: requests keep arriving down the
   tunnel and their replies leave by the LAN to pfSense, where the client's flow
   has no state.

   This was a gap for a long while and an invisible one: `RemoveReturnRoutes`,
   `RemoveOverlayLocalRule` and `RemoveReturnRuleset` were all written and none
   of them was called from anywhere, so a revert reported success while the
   backend kept its reply rules, its table-100 default route, its marking table
   and its routes to every extra host. If you add teardown for something new,
   grep for the call site; the compiler will not tell you it is missing.

   **A revert deletes what it installed; it never flushes a table.** The number
   belongs to the host, not to this system, and a backend that already
   policy-routes may keep its own entries in 100. `Agent.Revert` removes table
   100's default route specifically, and removes source rules by the priority
   it found them at rather than by selector alone. `ip rule del` given only a
   selector drops one arbitrary match, so a duplicate from an older build
   survives the revert.
9. **Never start long-lived goroutines from an HTTP request context.** It is
   cancelled the moment the handler returns. `Engine.Reconfigure` takes no
   context for exactly this reason; it uses `e.baseCtx`. Starting the probers
   from `r.Context()` silently stopped all probing on the first settings save.

   **And never start them twice from concurrent requests, which is the same
   fault from the other side.** `net/http` serves handlers concurrently, and
   both `PUT /api/config` and `POST /api/mode` call `Reconfigure`. Its
   `stopProbers` / `startProbers` pair is not atomic on its own, and the gap
   between them contains `applySystemConfig`, which shells out to `ip`, `nft`
   and `tc` - hundreds of milliseconds, wide open. Interleaved, the second
   caller's `stopProbers` found `proberCancel` already nil, cancelled nothing,
   and both callers then started a generation; the first `cancel` was
   overwritten and lost, and since the context descends from `baseCtx` that
   generation probed until the process was restarted.

   Nothing reported it, because every path went on measuring perfectly. The
   only symptom was a standby path on a 5000ms interval reporting every 2–3s -
   two tickers out of phase - with the metered quota billed twice for the
   privilege and `FailThreshold` consecutive losses reached in half the
   wall-clock time it was configured for. It compounded: each racing pair added
   another generation.

   Three things hold it now, and they are not redundant. `Reconfigure` takes
   `e.reconfMu` for its whole body - a separate lock from `e.mu` precisely
   because it must be held across `applySystemConfig`, which is far too slow to
   hold the state lock for. `startProbers` cancels any generation it finds
   still recorded rather than overwriting the handle, so no future caller can
   orphan one. And `stopProbers` **waits** on that generation's `WaitGroup`
   instead of merely cancelling: a cancelled prober still holds its marked
   socket and is still probing until its send loop reaches the select and its
   read deadline expires, so without the wait every settings save doubled the
   traffic on every path for a moment - briefly, but against the one
   measurement every failover decision is made from. Same reasoning as
   invariant 17.
10. **Commit state only after the system accepts the change.** Both
    `Engine.evaluate` and `Agent.SetActivePath` install routes first and record
    the new active path second. Recording first means a failed `ip route
    replace` is never retried, because the next pass sees the choice as already
    current - and the portal reports a path traffic is not using.
11. **`decisionSeq` must increase across a frontend restart.** The backend
    remembers the highest sequence it has seen and ignores anything lower. It is
    seeded from the wall clock in `New`; do not reset it to zero.

    **Seeded in milliseconds, and the backend admits an equal sequence.** To
    the second, a process that switched once and was restarted within that
    second handed its successor the same seed, and the successor's first
    switch the same number as the one it replaced, on a different path. That
    is reachable: `Restart=always` brings a crashed process back within the
    second, a fresh tracker is usable after one reply, and every prober sends
    on entry. `Agent.SetActivePath` refused to queue the equal number as a
    straggler, so the frontend routed down one tunnel while the backend
    replied down another, with no counter or log to show for it, until a
    later switch moved the number on. The guard is `>=`, matching
    `applyDecision`; a real straggler is always strictly lower.

    **And it is bounded above, because everything downstream compares
    sequences only against each other.** A number planted near the top of a
    uint64 is not a wrong decision that a right one corrects: it is a ceiling
    no honest decision can ever clear again, so the frontend routes down one
    tunnel while replies leave by another, all three paths go on measuring
    perfectly, and only restarting the backend clears it, because `lastSeq`
    lives in memory. It takes a peer holding the shared secret to send one
    deliberately; the cheaper reason to bound it is that no attacker is
    required, because the seed is a clock reading and a frontend booting with a
    wildly wrong clock plants the same ceiling by accident.

    **The backend's wall clock may widen that ceiling and may never narrow it,
    and getting the direction wrong is worse than the attack.** The first
    version of `plausibleDecisionSeq` compared against `time.Now()`
    on the backend and nothing else. A host whose clock is behind then computes a ceiling below
    every real sequence and refuses the lot - and such a host never installs a
    return path at all, because `active` is not persisted and
    `reassertReturnPath` returns early on zero, so the first accepted decision
    is what installs it. The route to a stale clock is the exact scenario this
    system exists for: the house loses power, comes back with every link down,
    so there is no route to NTP, so the clock stays stale, so the decision that
    would recover the site is refused. A hardening step must never be able to
    hold the recovery shut. `seqBase` is the frontend's own first sequence and
    `seqBaseAt` is a monotonic reading, so the ceiling grows at the rate real
    time passes whatever either host believes the date to be, and the anchor is
    never moved - re-anchoring on each decision would let a sequence walk the
    ceiling upward a step at a time. `decisionSeqHorizonMs` is the one bound that
    applies with no anchor yet, and it is deliberately absurd (the year 2100),
    because the unanchored case is the first decision a backend ever sees and
    refusing that one is refusing the thing that installs the return path.

    **The anchor alone cannot bound a frontend restart, and the second version
    found that out the hard way.** A sequence is `frontendStart << 16` plus one
    per switch, so it tracks when the frontend *started* rather than the
    passage of time, and a frontend that restarts reseeds by however long the
    previous process had been up. The anchor was stamped with that previous
    process's seed and this host has no idea how old it already was. So a
    backend restarting while the frontend had been running longer than
    `decisionSeqSkew` - which is `Restart=always` after a crash, and the
    documented "upgrade the backend first" order - anchored a fortnight behind,
    and when the frontend then restarted it refused every decision the new
    process ever sent. Permanently: the ceiling grows only at the rate real
    time passes, so catching up takes exactly the fortnight it is behind, and
    nothing re-anchors. `active` stays zero, the return path stays wherever
    `applyPlumbing` seeded it, all three paths measure perfectly, and one
    throttled log line every thirty seconds is the whole of the evidence -
    which is the failure this check exists to prevent, arrived at from the
    other side.

    The fix is to take the ceiling as the **higher** of two references: the
    anchor plus elapsed time, and the backend's own clock. A restarted frontend
    seeded itself from a clock no later than this host's, so the second
    reference covers it. Taking the maximum is what stops that reintroducing
    the fault it replaced: a clock that is behind loses to the anchor and can
    refuse nothing, and a clock that is ahead only widens, which at worst
    degrades the check to the horizon. There is no reading of this host's clock
    that makes the bound stricter, and that - rather than not reading it at all
    - is the property to preserve.

    One residual is open, named in `plausibleDecisionSeq` so it stays a
    decision rather than a surprise: "no later than this host's" is false when
    this host's clock is itself stale. A backend more than the skew behind
    real time, whose anchor was also stamped while the frontend had been up
    longer than the skew, refuses a restarted frontend's decisions until the
    ceiling catches up - staleness minus the skew, at the rate real time
    passes. Bounded, and self-healing in practice: probes arriving means a
    tunnel is up, which means a route to NTP exists again. Closing it outright
    needs the frontend's clock on the wire, which is a protocol change. Not
    done, and not an oversight.

    That reference is bounded by the same horizon the sequences are, because
    the shift into the sequence's units can overflow. Past about the year 10889
    `ms << 16` no longer fits in a uint64, and taking the maximum does not make
    that safe: a low wrap harmlessly loses the comparison, but a high one
    widens the ceiling by an arbitrary amount, and a clock at the year 300000
    wraps to 7.6e18 - a ceiling that admits the very pin this refuses. A
    reading outside the horizon is not a reference at all.

    The refusal log names that ceiling. It used to blame "this host's clock" and
    send the operator to compare the two hosts, which cannot be the cause and
    whose second branch sent whoever read it hunting a forged-probe attack.
12. **Revert must also disarm.** The decision loop runs every 500ms. Removing
    the rules without dropping to observe means the very next tick sees no
    active path, picks one, and reinstalls the route - leaving the host half
    reverted, routing restored and nftables gone.

    **And it must exclude a settings save, for a worse version of the same
    reason.** `Revert` reads the configuration, spends a few hundred
    milliseconds tearing down a dozen things, and records `dataPlane = false`
    only at the end. A `Reconfigure` landing in that window runs
    `applySystemConfig` and puts the DNAT ruleset and the route straight back;
    revert then finishes and reports the system reverted. Unlike the disarm
    case, nothing corrects it afterwards - the engine believes there is nothing
    installed, so nothing tries. The rules stay live while the portal says they
    are gone, which is invariant 13 failing in the one direction it must not,
    on the one command that exists to be trusted. `Revert` takes `reconfMu` and
    `applyMu`, in that order.

    **Only the frontend can disarm itself, and the other two need the unit
    stopped instead.** `failoverctl revert` runs inside the engine, so setting
    observe mode is enough - but observe mode alone was not: its whole point is
    to keep measuring, so the reconciler went on repairing probe tables and
    rp_filter, and put back within one tick what the revert had just removed.
    `Engine.reverted` is the latch that stops it: set by `Revert` before the
    teardown, it stops the probers and holds the reconciler, the decision loop
    and the sample writer down until `Reconfigure` clears it. Without it,
    uninstalling the frontend was a race - the script stops the unit moments
    after the revert returns, and a reconcile tick landing in that gap stranded
    rules the about-to-be-deleted binary was the only thing able to remove.
    The latch is persisted alongside being set, and `Run`'s startup both checks
    it and holds `reconfMu`, because the same race had two more entrances: the
    unit restarts itself (`Restart=always`), so a crash in that window brought
    up a process that reinstalled everything unconditionally - and the
    failoverctl socket opens concurrently with startup, so a revert served
    mid-startup could be followed by the startup sequence putting the plumbing
    back and starting probers on a latched engine.
    `failover-backend -revert` and `failover-linker
    -revert` are separate processes, and a running agent's reconciler reinstalls
    the probe tables and their rules, the overlay route, the routes to every
    extra host, and the return path if the cached mode is still armed, within
    one ten-second tick. The nftables tables and the source rules stay gone, so
    what is left is a host that is half reverted and says it is clean, and
    `uninstall.sh` then deletes the binary that could have finished the job.
    That script stops the unit first for those two roles; the manual commands in
    §2 say to do the same.

    **And it must never be handed a request context.** `ExecRunner` builds every
    command with `exec.CommandContext`, so a cancelled context does not abort a
    revert - it makes each command fail instantly while `Revert`, which checks
    none of their errors, goes on to record `dataPlane = false` and answer
    "reverted". That is the same corrupt state as above, reached from the other
    side. Waiting on the two locks is what made it reachable: the wait is
    longest when a settings save is stuck on a slow `nft`, which is exactly when
    somebody reaches for this button, and `failoverctl` gives up after 15s.
    `web.handleRevert` detaches with `context.WithoutCancel`, and deliberately
    adds no timeout of its own - `ExecRunner` caps every command at 10s, so the
    whole thing is bounded by construction, and a ceiling low enough to matter
    could truncate a slow revert and reintroduce the fault in miniature.
    `engine/revert_context_test.go` pins the hazard rather than the handler,
    because the hazard is what a future edit has to keep in mind.
13. **Disarming is not a teardown.** Going armed → observe stops further
    changes but deliberately leaves installed rules in place, because deleting
    the DNAT table would drop every published service instantly. `Status.
    RulesActive` exists so the portal says this out loud; `revert` is the way to
    actually take them down.
14. **Overlay addressing is bootstrap-owned, never portal-editable.** Both hosts
    must agree on it, and a change would tear down the channel the change has to
    travel over. `handlePutConfig` overwrites whatever the client sent.
15. **The backend installs its plumbing at startup, before the responder and
    control client start** - overlay address, sysctls, per-path probe routes,
    return rule and the seeded route to the frontend overlay. It cannot wait
    for the frontend's first push: the push arrives over a TCP connection
    sourced from the overlay address and routed down a tunnel, so a backend
    that waits deadlocks - the responder cannot bind, the client cannot dial,
    and both retry forever. `wg-quick` sets `Table = off`, so without the
    seeded route the kernel sends overlay traffic out the LAN to pfSense and
    the dial times out. `Agent.Run` calls `applyPlumbing` with the cached
    config, or with `provisionalConfig()` (bootstrap overlay + the shipped
    default paths) on a first-ever start. `ApplyConfig` re-asserting it
    afterwards is idempotent and is what installs the operator's real paths.
16. **Never block the probe read loop.** `Agent.SetActivePath` queues to a
    worker (`applyLoop`); only `applyDecision` shells out. Doing route work
    inline stalls replies on *every* path at once, so a slow `ip` looks
    identical to all three tunnels dying.
17. **A goroutine blocked on a socket must have that socket closed on
    cancellation.** A context does not interrupt a read in progress. Every read
    loop here sits on a connection with only a deadline behind it, and a silent
    channel is the normal healthy case - the frontend speaks only when it has
    something to say - so cancelling the context alone leaves the goroutine
    parked for up to `proto.ControlDeadline` (45s). `Agent.Run` waits on all
    four of its goroutines, the unit's `TimeoutStopSec` is 10s, and the result
    was that every backend restart ended in SIGKILL rather than a clean exit.
    The pattern is a `go func() { <-ctx.Done(); conn.Close() }()` beside the
    loop; `Responder.listen`, `Agent.runSession` and `ControlServer.serve` all
    carry it.

    **`Prober.loop` was the exception, and stayed one until something waited on
    it.** It relied on its one-second read deadline instead, which cost nothing
    while `stopProbers` merely cancelled. Once that started waiting - it has to,
    or a replaced generation goes on probing the same path as its replacement -
    the deadline became a second of latency on every settings save. It is
    invisible on a development machine, where the probe sockets cannot bind to
    the overlay address and there is no read loop to wait for at all, so
    `TestStopProbersDoesNotWaitOnTheReadDeadline` binds loopback sockets and
    points them at a listener that never answers. Every read loop here now
    carries the watcher; do not add one that does not.
18. **Per-interface state must be reconciled against the kernel, not just
    installed once.** Deleting an interface deletes every route that used it
    *and* resets its sysctls, and `wg-quick down` deletes the interface.
    Bringing the tunnel back restores neither, so `systemctl restart
    wg-quick@wg-main` leaves that path's probe table empty and its `rp_filter`
    back at the system default of 2 - either alone is enough to make the path
    read as down forever, while the tunnel recovers on the wire and never
    recovers in the portal. `Engine.reconcileRouting` and
    `Agent.reconcileRouting` re-read the kernel every 10s and reinstall only
    what is missing. Both run on the same goroutine as the code that installs
    routes (`Run`'s select, `applyLoop`), because a reconciler racing a switch
    in progress would read the kernel between the route going in and the
    decision being recorded, and undo it.

    **Sharing a goroutine only settles the writers that are on it, and there
    were others.** On the frontend, `applySystemConfig` re-asserts the route for
    the active path and runs on an HTTP handler's goroutine; `Revert` removes
    routes from another. On the backend, `ApplyConfig` re-asserts the return
    path from the control client's goroutine. Each is a third writer the
    same-goroutine argument never covered, and the collision is the one that
    argument describes: a settings save reads the outgoing path, `evaluate`
    installs the incoming one, and the save then writes the dead tunnel back
    over it - published traffic down a link that has just failed, portal showing
    the healthy one, until a reconciler notices up to 10s later. `Engine.applyMu`
    and `Agent.applyMu` serialise every route writer, so only one goroutine is
    ever inside `ip`. `internal/linker` had this from the start and is the
    model: one lock, taken by both the control session and the reconcile loop.

    **The runner swap is inside `applyMu` too, and that is not tidiness.**
    `evaluate` and `applyDecision` read the runner under the state lock at their
    start and then shell out for as long as `ip` takes. A swap outside the apply
    lock can therefore land in the middle of a decision that has already
    captured the previous runner - one route installed with the armed runner
    after the mode has gone to observe. `Agent.ApplyConfig` takes `applyMu`
    before the swap; `Engine.Reconfigure` takes it around the swap and releases
    it again immediately, because `applySystemConfig` takes it itself and these
    mutexes are not reentrant. A decision running in that gap sees the new
    configuration and is right to.

    **Frontend lock order is `reconfMu` then `applyMu` then `blMu`, never the
    reverse.** `Run`'s goroutine takes only `applyMu`, and the blocklist
    refresher only `blMu`, so there is no cycle. `applyMu` is
    deliberately not taken inside `applyActivePath` or `applyPlumbing`: their
    callers hold it across several groups of shell-outs precisely so a decision
    cannot land between them.

    **So are the `ip rule`s, though no interface takes them.** Another
    program managing the same rule list does - see the systemd-networkd trap
    in §8. `reconcileRules` on both agents costs one `ip rule show` per tick
    while the list is unchanged.

    **The queue discipline is on that list too.** A shaper belongs to the
    interface exactly as `rp_filter` does, so `wg-quick down` takes it with the
    device and the replacement comes back with the kernel default. Nothing
    reports it: traffic keeps flowing, unshaped, and the only symptom is that
    latency under load quietly gets bad again - the hardest kind of regression
    to attribute, weeks later. Both reconcilers call `sysx.EnsureQdisc` for any
    path with a rate, and neither runs `tc` at all for a path without one.
19. **Multi-host support must be invisible until it is configured.** With
    `overlay.subnet` empty - an older site, or one that opted out with
    `--subnet ''` - the generated rulesets and the `ip` commands must be
    byte-identical to a build with no linker support at all. This is a property
    of the code and does not change with what the installers write: they now
    default the field to the `/24` the overlay addresses sit in, because it
    cannot be set from the portal and a site without it has to be visited over
    SSH on both hosts before a linker can be added at all. The empty case stays
    supported, and stays tested. This is not neatness: a site with one
    host at the far end has no reason to have a range routed down its tunnel,
    its `DOCKER-USER` exceptions widened, or its egress NAT matching addresses
    nothing holds - and every one of those is a live rule on a working system.
    So nothing here is derived or inferred - not from whether any service names
    a target, not from anything else. `sysx/linker_test.go` pins the generated output; the real check is to
    diff it against the previous commit.
20. **`MatchPrefix` and `RoutePrefix` look redundant and are not.** nftables
    matched the backend on a bare address while `ip route` installed an
    explicit `/32`. Collapsing them into one helper changes whichever of the
    two you did not pick, on every existing deployment - equivalent to the
    kernel, and a diff in `ruleset.nft` on a host where nothing was meant to
    move. They return the same string once a subnet is set, which is what makes
    the duplication look pointless. Leave them.

    For the same reason, `sysx.RouteVia` takes the prefix that was **installed**
    rather than an address inside it. `ip route show` filters on an exact prefix
    - unlike `ip route get`, it will not report a `/24` when asked about a `/32`
    within it - so a caller that installs a range and reads back a host address
    sees "no route" on every tick and reinstalls what was already there. Each
    call site passes its own prefix so which one widens is visible where it is
    decided.
21. **A widened route must remove the one it superseded.** `ip route replace`
    writes the new prefix and leaves any other alone, so setting a subnet on a
    running site leaves both `10.99.0.2/32` and `10.99.0.0/24` installed - and
    the `/32` is more specific. The backend stays pinned to whichever tunnel
    was active at that moment while every later failover moves only the range.
    Nothing reports it: probes and the control channel are steered into their
    own tables by fwmark, so all three paths go on measuring perfectly.
    `Engine.dropSupersededHostRoute` removes it, on apply and on reconcile,
    and only in the widening direction - it has no record of a previous subnet
    to clean up in the other.

---

## 8. Traps

**pfSense will silently defeat the whole design.** Two settings matter, both
documented in `deploy/SETUP.md`:

- Each tunnel must be policy-routed to a *single* gateway, never a gateway
  group. Two systems making the same failover decision from different
  information will fight.
- Gateway monitoring **action** must be disabled per gateway. By default,
  pfSense removes policy-routing rules for a gateway it thinks is down, and the
  traffic falls through to the default gateway. The "LTE1 tunnel" would then
  ride the main link - three tunnels on one link, all probing healthy, no
  failover at all.

**`AllowedIPs` is asymmetric, and the backend's must be `0.0.0.0/0`.** It is a
filter as well as a route: WireGuard drops an inbound packet whose source falls
outside it. Published traffic carries the client's real address - the whole
point of DNAT without SNAT - so a backend peer limited to `10.99.0.1/32` drops
every request before it reaches the interface, and cannot send replies either.
Probes and the control channel keep working, because those genuinely do come
from the overlay address, so the portal shows three healthy paths while nothing
published works. `tcpdump` on the tunnel shows nothing at all, since the packet
never gets injected.

The frontend's side is `10.99.0.0/24` - the whole overlay range, not the
backend's `/32`. The `/32` is narrower and is what a backend-only site strictly
needs, but the default is the wider one because of the shape of the failure: the
day the site adds a second host at `10.99.0.3`, a peer pinned to the backend's
address silently refuses to transmit to it, and the only symptom is one
unreachable machine long after anybody last edited a WireGuard file. The range
is private, carries nothing but this system, and every channel on it is
separately authenticated - `Engine.KnownLinker` refuses an address that is not
configured whatever key the peer holds - so the wider filter gives away very
little. Deliberately narrowing it on a site that will only ever have one backend
is a reasonable hardening step and is documented as one.

**Docker rewrites the packet filter on whichever host runs it.** On the
frontend it sets the FORWARD policy to drop, which discards DNAT'd traffic; the
agent inserts exceptions into `DOCKER-USER` (`sysx.EnsureForwardExceptions`),
matched by destination and connection state, never by source - a reply's source
is rewritten back before the forward hook runs.

**The backend needs the same treatment the moment a linker exists behind it,
and for a long time it did not have it.** Until then the backend terminated
everything and forwarded nothing, so a drop-policy forward chain had nothing of
its to drop. With a linker, every packet in both directions is forwarded
through it, and on a backend that runs containers they were all dropped -
routing correct on all three hosts, `ip route get` answering perfectly, and the
linker's control channel timing out with nothing in any log.
`sysx.EnsureOverlayForwardExceptions` accepts the overlay range in both
directions, and both are needed: the request carries the linker's address as
the destination and every answer carries it as the source. Nothing here is
translated, which is why matching on source is right here and wrong on the
frontend. Installed only where linkers are configured. On the backend a container on a
bridge network defeats the source-based return rule, because the reply is
routed while it still carries the container's address; `sysx.BuildReturnRuleset`
marks connections arriving from a tunnel and restores the mark on replies only.
Restoring it in both directions sends incoming requests back out their own
tunnel.

**Restarting a tunnel silently empties its routing table.** `wg-quick down`
runs `ip link delete`, and the kernel discards every route pointing at that
device - the path's probe/reply route in table 10x, and, if it was the active
tunnel, the main-table route and the return-path default too. `wg show` looks
perfect afterwards (a handshake seconds ago) while the path probes as 100%
loss, because the packets have nowhere to go. The reconcilers exist for this;
see invariant 18. To confirm it by hand: `ip route show table 101` should name
the tunnel, and an empty result is the bug.

**systemd-networkd deletes every `ip rule` it did not create, and the
reconcilers used to have no answer to it.** Its default is
`ManageForeignRoutingPolicyRules=yes` (and `ManageForeignRoutes=yes`), applied
whenever it starts, and an unattended upgrade of systemd restarts it. On a live
backend that took every rule this agent installs at 06:12 one morning and
nothing said so for four days. The nftables tables survived, which is what made
it expensive: containers on an egress network went on being marked `0x300` with
no rule sending the mark anywhere, so they left by the house's own address;
replies to containerised services were marked `0x200` with the same result; the
probe refusals went too, so the one warning that had been logging every thirty
seconds simply stopped. The routes networkd also removed were back within a
tick, because the reconcilers repair routes. Rules were installed on apply and
never read again, on the reasoning that rules select on marks and addresses and
so are not lost with an interface. That reasoning is right about interfaces and
was the whole of the gap.

`Agent.reconcileRules` and `Engine.reconcileRules` close it. Each tick reads
`ip rule show` once and compares it as text against the listing the last
confirmed pass left; only a difference runs the full set of Ensure calls, so a
healthy host pays one command. The pass never removes a rule the
configuration wants: taking one away is a decision `applyPlumbing` and
`applySystemConfig` make, and the only deletions here are the strays inside
this system's own priority bands that the Ensure helpers sweep on apply too.
It names what it restored at `Warn` whether or not the rest of the pass
succeeded, logs a failed repair once per streak, and records the listing only
when every Ensure succeeded, so a refused repair is retried rather than written
down as the intended state. `applyPlumbing` and `applySystemConfig` clear the
recorded listing rather than set it, which makes the tick after every apply one
full check. Until some pass has confirmed the full set, a rule the pass adds is
reported at `Info` as the install being finished rather than at `Warn` as a
removal - a frontend booting ahead of `wg-quick` installs its control rule
exactly that way - and once one has, the confirmation stays across later
applies, because a flush landing in the ten seconds after a save is still a
flush. The linker runs the same pass, and it now puts back its egress lookup
and refusal too, which `retryEgress` never covered because that install had
succeeded. Its pass runs in full every tick rather than on a changed listing,
because `ensurePinnedRule` keeps a stray rule as the retry marker for an
abandoned table's cleanup and reports success: recorded as the confirmed
listing, that marker would stop the cleanup ever being retried.

Whether an egress rule is still wanted is asked of the kernel
(`sysx.TableLoaded`), never of the mode or the last push, and that is the half
most likely to be "simplified" back. The egress table outlives both: a disarm
leaves it loaded and marking (invariant 13), and so does a push the agent
refused. Decided from the mode, a flush on a disarmed backend left containers
marked `0x300` with nothing routing or refusing the mark, which is the original
leak again. So the backend restores that rule with the real runner even in
observe mode: it puts the host back as the disarm left it and moves nothing the
table was not already moving. With no table loaded the rule is never added. `Agent.ensureRules` repeats
`applyPlumbing`'s rule calls instead of being factored out of it, so the apply
path's command order (invariant 19) is not rearranged to suit the reconciler:
a rule added to one belongs in the other, and `agent/rules_reconcile_test.go`
measures the repair against what `applyPlumbing` actually wrote so that
forgetting fails a test. The backend and frontend installers also write
`/etc/systemd/networkd.conf.d/10-failover.conf` where networkd is enabled or
running, because
ten seconds of misrouted replies on every networkd restart is still a fault.
They never overwrite an existing file there, and `uninstall.sh` removes only a
copy carrying the installer's marker line, and keeps even that with
`--keep-config`. The linker's installer only warns,
for the reason the linker reports `rp_filter` rather than setting it.

The fingerprint: `ip rule show` listing only `local`, `main` and `default`
while `nft list tables` still shows the `failover` tables.

**A tunnel that was absent at startup is a different case, and it was not
repaired.** A table that has never held a route does not exist to the kernel,
and `ip route show … table 101` answers with `Error: ipv4: FIB table does not
exist` (exit 2) rather than an empty listing. A table emptied by a restart
still exists and lists as empty. `RouteVia` and `DefaultVia` used to pass that
error up, and both reconcilers skip a path on error - so a frontend rebooted
ahead of `wg-quick` never created the tables for the tunnels that came up
after it and never repaired them, every tick, for the life of the process. The
fingerprint: `wg show` with one tunnel carrying kilobytes and the others at 92
bytes sent - one handshake response and not a single probe - and a service
restart fixing it instantly, because by then every interface existed before
the routes were installed. Every route readback now goes through
`sysx.showRoutes`, which reports a nonexistent table as the empty listing it
is; any other failure is still a failure. It is one helper rather than a check
at each site because the answer was first missed in three: `RouteVia`,
`DefaultVia`, `LinkerRouteVia` (a linker whose LAN was down at agent start
never created its table and its reconciler returned on the error every tick)
and `cleanAbandonedTable`, where the error kept a stray rule into a table that
never existed as a "retry marker" forever, through the revert included.

**`Table = off` in every `wg-quick` config.** Otherwise wg-quick installs its
own route for the peer's AllowedIPs and the three tunnels fight over the same
destination.

**`PersistentKeepalive` on the backend side.** The LTE services are behind
CGNAT so the frontend can never initiate. Without keepalive the standby
tunnels' NAT bindings expire and failing over costs an extra handshake at the
worst moment.

**`rp_filter` must be OFF (0), not merely loose.** This one cost an entire
deployment evening. The tunnels have no IPv4 address of their own - `wg-quick`
with `Table = off` and no `Address =` - and on an address-less interface the
kernel's "loose" mode does not do what its name says. In
`__fib_validate_source`, if the reverse lookup resolves to a different device
than the packet arrived on, it checks `no_addr`, finds it true, and jumps to
`last_resort`, which drops for *any* non-zero `rp_filter`. The second,
device-scoped lookup that makes loose mode loose never runs.

And that reverse lookup can only ever name one tunnel: each path's forward
route lives in its own fwmark table, while an arriving packet carries no mark,
so the lookup falls through to `main`. Whichever tunnel `main` points at, the
other two paths have their probe replies dropped below the socket - no log, no
counter, indistinguishable from two dead links. `sysx.EnsureSysctls` sets both
`all` and each tunnel to 0, because the effective value is `max(all, dev)`.

**And setting it once is not enough.** The value belongs to the interface, not
to the name. `wg-quick down` deletes the device and `up` creates a new one,
which inherits `net.ipv4.conf.default.rp_filter` - systemd ships that as 2 -
rather than the zero the agent set on the device it replaced. So restarting a
tunnel silently re-arms the filter on it and every probe arriving there is
dropped, while `wg show` reports a handshake seconds ago. The fingerprint is a
tunnel whose `received` counter climbs at the probe rate while `sent` shows
only 32-byte keepalives. `sysx.RPFilterOff`, called from both reconcilers on
every tick, is what keeps it off; see invariant 18.

**The backend's return rule matches on source, and the overlay includes the
frontend.** Once `overlay.subnet` is set, `from 10.99.0.0/24 lookup 100` also
matches packets the *frontend* sends to a linker - and table 100's default points
back down the active tunnel, so the backend returns them to the sender. A
linker's control channel can never complete: its SYN goes up fine, and the
frontend's SYN-ACK is bounced straight back to the frontend.

Nothing reports it and published traffic is unaffected, because a client's source
address is public and never matches the rule. Only overlay-to-overlay traffic is
bounced, so every service keeps working while the hosts cannot talk to each
other. Routing reads as correct on every host individually; the fault is in the
combination. `sysx.EnsureOverlayLocalRule` is the exception that fixes it, at
`OverlayLocalRulePref` immediately ahead of the return rules, and it exists only
when a subnet does.

To see it directly, on the backend:

```sh
ip route get 10.99.0.3 from 10.99.0.1 iif wg-main
```

Answering with the tunnel rather than the LAN is the bug.

**And the same trap bit a second time, through Docker, because the exception
is by destination and DNAT rewrites destinations.** `EnsureOverlayLocalRule`
is `to <subnet> lookup main`, which covers the case it was written for -
overlay host talking to overlay host. A frontend-sourced packet to a
*containerised* service is DNAT'd by Docker in prerouting, so by the time
the rules run its destination is a bridge address, the to-subnet exception
no longer matches, and `from <subnet> lookup 100` bounces it back down the
tunnel it arrived from. Players never notice, because a client's public
source never matches the return rule: the one flow affected is
frontend-sourced traffic to a DNAT'd port, which in practice is the query
cache's refresh. The fingerprint, seen live on this deployment: the cache's
Problem column showing `i/o timeout` against ports players are happily
connected to, and `connection refused` for the host-delivered ports beside
them - refused proves the non-DNAT'd path works end to end, which is what
narrows it to the container path. `sysx.EnsureFrontendLocalRule` is the fix,
`from <frontend overlay IP> lookup main` at `FrontendLocalRulePref`
immediately ahead of the overlay-local rule: the source is the one thing
DNAT cannot have rewritten yet, and any packet the backend sees with the
frontend's own source arrived *from* the frontend, so routing it by a table
whose default leads back there is a bounce by definition. Gated on the
subnet exactly as the overlay-local rule is.

**An overlay address must exist on exactly one host, and a revert deliberately
leaves it behind.** Swapping two hosts' roles - the box that was the linker
becoming the backend, the old backend becoming the linker - leaves each one
holding the address it used to have. Neither `Revert` nor `uninstall.sh` removes
it without `--overlay`, and that default is right for the case it was written
for: something may be bound to the address, and on the backend binding to it is
the entire egress selector, so dropping it would take a running game server's
socket with it. The result of the swap is a new backend carrying `10.99.0.3` on
`dummy0` beside its own `10.99.0.2`, answering for a host it is supposed to be
routing to.

The displaced host then reaches nothing, and the error is a first-hop one:
`connect: no route to host` from the control channel, `ip neigh` showing the
backend's LAN address `FAILED`, and a tcpdump on the backend showing the ARP
requests arriving and never being answered. That is not a firewall. Linux
route-checks an ARP request before replying to it - `arp_process` calls
`ip_route_input`, which calls `__fib_validate_source` - and a request whose
*sender* address is one of the receiver's own resolves to `RTN_LOCAL`, which is
`e_inval` unless `accept_local` is set. That branch runs ahead of the rp_filter
branch, so `rp_filter = 0` does not rescue it as it does elsewhere in this
system: the backend will simply not answer ARP for a peer claiming an address it
holds itself.

Everything else reads healthy, which is what makes it expensive. The frontend
pings the linker and gets a reply - from the backend. Traffic published to the
linker is answered by the backend, because `local` is rule 0 and shadows the
`10.99.0.3 via <lan>` route the agent installed. All three paths measure
perfectly throughout. The only number that gives it away is the round trip: the
backend pinging the "linker" answers in about 0.02ms, which is not a LAN hop.

Two commands on the backend, and both are worth running after any role change:

```sh
ip -br addr show dummy0
ip route get 10.99.0.3
```

`dummy0` must carry this host's own overlay address and nothing else, and the
route must name the LAN neighbour rather than `local`. A `dummy0` address does
not survive a reboot, so this clears on its own and comes back the moment
somebody re-adds it by hand - which is not a reason to leave it. When a host is
changing role rather than leaving the deployment, `uninstall.sh --overlay` is
what takes the old address with it.

**`ip rule show` prints table *names*, and a readback that greps for the number
goes blind.** Wherever `/etc/iproute2/rt_tables` gives a table a name, the
kernel prints that name instead: a host that calls table 200 `isp2` - an
entirely ordinary dual-ISP setup - turns `lookup 200` into `lookup isp2`, and
every `strings.Contains(rules, "lookup "+table)` in this package stops matching.
The agent then cannot recognise rules it installed seconds earlier, re-adds them
on every tick and logs `File exists` forever, while the rules it is complaining
about are sitting right there. Read rules with `listRulesInTable`, which asks the
kernel to filter by number - the alias changes how a rule is *printed*, never how
it is *selected*.

Every readback in this package now does. That took two passes: the first
converted the return rules and the linker's, and left `ensureProbeRules`,
`EnsureControlRoute`, `EnsureEgressRule` and `RemoveProbeRoutes` still grepping
the full listing for a number. On the probe rules that was the worst of them -
a failed `ip rule add` is fatal for the whole batch, so one named table meant
the paths after it never got rules either. If you add a readback, filter by
number; if you add a *delete*, name the table by number too, which is always
accepted whatever the alias.

**A routing table number belongs to the host, not to this system.** The same
dual-ISP box was already using 200 for its own policy routing, and the linker
installed `ip route replace default via <backend> table 200` straight over the
top of it - so that host's second-ISP traffic went to the backend instead, with
nothing anywhere saying so. `Linker.Table` exists for this; the default is only a
default. The same hazard applies to the backend's 100 and the probe tables
101-103 on any host that already policy-routes, and `failoverctl revert` flushing
a shared table would take the operator's routes with it.

**Windows clock granularity in tests.** `time.Now()` can return identical values
for calls microseconds apart. Tests drive the trackers with explicit
timestamps (`base`, `feedAt`) rather than the wall clock. Keep doing that.

---

## 9. State and storage

**Frontend** - SQLite at `/var/lib/failover/failover.db`:

| Table | Contents |
|---|---|
| `config` | Single row, the whole configuration as JSON. The portal is the only writer. |
| `ledger` | Accumulated metered bytes per path per billing period. Authoritative for quota enforcement. |
| `usage_samples` | Per-sample usage for graphs. Retained 13 months. |
| `path_samples` | RTT/loss/jitter for graphs. Retained 30 days. |
| `events` | Switches, failures, quota events, approvals. Retained 90 days. |
| `grants` | Live overage approvals. |
| `users`, `sessions` | Portal auth. PBKDF2-SHA256, 600k iterations. |
| `meta` | Small key/value, e.g. `usage_seq:<pathID>` for delta dedupe. |

**The state directory is 0700, and the database is 0600 inside it.** Session
tokens are stored in the clear beside the password hashes, so a world-readable
database is a world-readable login to the thing that arms the data plane,
serves the shared secret over `/api/psk` and reverts the system: the credential
is not the database, it is every credential in the system. SQLite creates its
files honouring the umask, which under systemd is 022, so they landed at 0644
in a directory systemd had made 0755. The mode is set in three places and none of them
is redundant, because each covers a moment the others miss:
`install-frontend.sh` creates the directory 0700 and, because `install -d`
applies a mode to a directory that already exists, corrects an install made
before this was understood; `StateDirectoryMode=0700` covers a directory
systemd creates itself; and a `chmod` in `cmd/failover-frontend` covers every
start after that. Beside them `store.restrict` takes the bits off the database,
its WAL pair and its rollback journal, which catches a `db_path` pointed
outside the state directory - while the directory mode is what covers those
files whenever SQLite recreates them after a checkpoint. What it could not do
is reported rather than swallowed (`Store.PermissionWarnings`, logged by
`cmd/failover-frontend`): this is a security property, not a tidy-up, and a
`chmod` that silently did nothing - a filesystem that ignores it, an export
where this process does not own the file - leaves live thirty-day session
tokens world-readable while the journal says the frontend started normally. It
is still not fatal, because a database that opened is one the frontend can run
on and refusing to start over a mode bit trades the hardening step for the
outage it exists to prevent. `perms_test.go` runs on tmpfs, where the failure
cannot happen, which is exactly why the warning has to exist. The backend's and the
linker's state directories stay 0755 deliberately: they hold no secret, and
narrowing them would be a change to behaviour with nothing behind it. Nothing outside the process reads any of
it: the portal serves embedded assets, `ruleset.nft` is a record for somebody
who is already root, and the failoverctl socket has its own 0700 directory
below this one.

Also on disk: `ruleset.nft` (the generated DNAT ruleset, left in place as a
readable record), `egress.nft` (the source NAT for backend-originated traffic,
written only when `Frontend.BackendEgress` is on), `protect.nft` (the rate
limiting and edge filtering, written only when protection is on and something in
it is configured) and `ctl.sock` (the failoverctl socket, mode 0600).

The blocklist is three more, and they are three rather than one deliberately.
`blocklist.nft` is the table and `blocklist-feed.nft` is the set contents, kept
apart so what is on disk stays a readable record of what is in the kernel and a
reader can tell the rules, which change when the operator saves, from the list,
which changes on a timer. `blocklist-cache.json` is the last good list with the
time it was confirmed current and the feed's ETag: agent state, not
configuration, which is why it is here rather than in the database - it is what
the frontend fetched, not what the operator decided, and putting it in the
config blob would bump `cfgVersion` on every refresh. It is written to
`blocklist-cache.json.tmp` and renamed over the target, because it is
rewritten on every refresh, a 304 included, and it is what boot-time
protection installs when the feed is unreachable: written in place, a crash
mid-write left a truncated file the loader refused whole and a restart with
nothing to fall back on. All four names are removed by `uninstall.sh`, which
deletes by name rather than emptying the directory, so a new state file has
to be added there or it is left behind.

**Backend** - no database. `backend-config.json` (cached pushed config, so a
frontend outage does not leave it unable to route replies after a restart),
`usage-buffer.jsonl` (undelivered deltas), `meter-state.json` (counter
baselines and sequence numbers - persisting the baseline means usage during
agent downtime is still accounted for).

**Bootstrap files** (`/etc/failover/{frontend,backend}.json`) hold only the
shared secret, state paths and overlay addressing. Everything else is in the
portal, on purpose: there is one place to manage the system from.

**The shared secret is checked at load, in two strengths.** The example files
ship `CHANGE-ME-openssl-rand-hex-32`, and `LoadBootstrap` refuses anything
starting with `model.PSKPlaceholder` outright: nothing has ever legitimately
run on it, so no site is taken down by the refusal, and a host that starts on
it authenticates every probe, decision and control frame against a secret
printed in this repository. A secret shorter than `model.MinPSKBytes`, and a
file whose mode has group or world bits, are *reported* (`Bootstrap.Warnings`,
logged at `Error` by all three agents) rather than refused, because a site
already running on one must not be turned into an outage by an upgrade. The
length matters because `Key` is an unsalted `sha256(psk)`: fine for the 64 hex
characters the installers generate, brute-forceable offline from a single
captured probe for a short passphrase, and a linker's first hop is plaintext
TCP on somebody's LAN. `bootstrap_test.go` loads the example with the
placeholder substituted, so the example keeps carrying it.

**Linker** - no database and no state files at all. `/etc/failover/linker.json`
carries the shared secret, the overlay addressing, and the two things the
frontend has no way to discover: this host's own overlay address and the
backend's address on the local network. `LoadBootstrap` refuses a linker config
missing either, because an agent that starts with neither installs a rule for
traffic that will never arrive and reports itself perfectly healthy. It refuses
one that does not *parse* for a sharper version of the same reason: both
addresses end up in generated nftables rules, and a generator handed an address
it cannot use renders nothing at all. An empty ruleset is a zero-byte file that
`nft -f` loads without complaint, so a typo bought a linker that started, logged
its egress networks as installed, and had no table. The agents check the same
thing again where they build (`sysx.AddressLiteral`, and the empty-ruleset guard
in `Linker.installEgress`), because an empty file is not self-announcing and a
caller that passes one on reports success.

**"Parses" means what the generators can actually use, which is narrower than
`net.ParseIP`.** Every one of them is IPv4 only, so an IPv6 address parsed
perfectly, passed the check, and then rendered nothing - the check was catching
the typo that does not parse and missing the one that parses into something
unusable, which is the same silent-empty-ruleset failure it was written to
prevent. `model.ipv4Literal` and `model.ipv4Network` are what it uses now, and
the normalised form is stored back into the `Bootstrap`, so what the generators
see is what was checked. They mirror `sysx.AddressLiteral` and
`sysx.NetworkLiteral` by hand because `sysx` imports `model` and the dependency
cannot run the other way; if the rule moves in one, move it in the other.

**The marking table and its mark rule go in as a pair, in both writers.**
Nothing sets that mark unless the table is loaded, so the rule on its own
selects a table for traffic that can never carry it: plumbing that reads as
correct in `ip rule` while the thing it serves was never built. Guarding that in
`apply` alone was worth nothing, because `reconcile` installed the rule
unconditionally on its next tick, so the guard held for ten seconds. The inverse
was the worse half of the same gap: `reconcile` never retried the *table*, so a
load that failed at boot was never reinstalled while its rule was kept
perpetually fresh. `Linker.ensureReturnPath` is the single writer both call, and
`returnOK` is recorded only once `nft -f` has taken it, exactly as `egressOK` is
- so a refused load is retried rather than believed. `reconcile` reloads nothing
when that flag is set: an nftables table is not lost with an interface the way a
rule or a route is, so there is nothing to repair in the ordinary case.

---

## 10. Configuration model

**Adding a field to `model.Config` does not give existing deployments its
default.** The whole config is one JSON blob in SQLite, so a config written by
an older build unmarshals with every newer field at its zero value, and
`Defaults()` only ever runs on a first start. Shipping the quality weights
without accounting for that gave every upgraded system a scoring function where
all weights were zero and the portal a form full of zeros. `model.Normalise` is
where that is repaired, and it is called on load and on save. It fills in a
group only when every field in it is zero - which cannot be deliberate - so an
individually chosen zero, a margin or a dwell of none, survives.


**Five fields exist only for multi-host sites, and empty means "the backend"
for all of them.** That is what keeps them invisible: an older config
unmarshals with every one at its zero value and behaves exactly as it did.
`Normalise` deliberately leaves them alone - there is nothing to repair,
because zero is already the right answer.

| Field | Empty means | Owned by |
|---|---|---|
| `Overlay.Subnet` | one host at the far end, routed as a `/32` | bootstrap file, both hosts |
| `Service.Target` | published to the backend | portal |
| `EgressSource.Host` | the network belongs to the backend | portal |
| `Config.Linkers` | no extra hosts; the backend forwards to nothing | portal |
| `Config.BackendLAN` | no linkers to generate a config for | portal |
| `Path.Shape` | no shaping; no `tc` command changes anything | portal |
| `Config.Protect` | no filtering; the table is not loaded at all | portal |
| `Service.SourceEngine`, `Service.CeilingPPS` | an ordinary published port | portal |
| `Service.NewConnsPerSec`, `Service.MaxConnsPerSource` | the shared per-source connection limits apply | portal |
| `Protect.Regions`, `Service.GeoRegions` | no region locks; reachable from anywhere | portal |
| `Service.GeoAutoPPS` | a lock with regions set is unconditional | portal |
| `Config.QueryCache` | no query cache; A2S queries reach the real server | portal |
| `Config.Blocklist` | no feed, no table, and nothing is fetched | portal |

`Config.Linkers` is the topology the backend cannot work out for itself. An
overlay address says nothing about which machine holds it, so each row pairs one
with the neighbour the backend forwards to, and the list is pushed down the
control channel with the rest of the config. That is what makes the route an
agent-installed, reconciled thing rather than a static route somebody has to
remember to persist.

The list is **declared, never announced**. Letting a linker register itself would
let an unauthenticated box on the LAN claim any address in the overlay and move
the backend's routing from outside it. `web.validate` fails closed in both
directions: a linker must sit inside the subnet and not collide with the
frontend, the backend or another linker, and a `Service.Target` must name a
linker that actually exists - being inside the subnet only proves the *frontend*
can route it.

`Config.BackendLAN` routes nothing. It is the one fact a linker's own bootstrap
file needs that nothing else here carries, and holding it is what lets the portal
generate that file instead of the operator assembling it by hand.

`Overlay.Subnet` is bootstrap-owned rather than portal-editable for the reason
in invariant 14, plus one of its own: it has to be covered by `AllowedIPs` on
the frontend's peers, and the portal cannot edit a WireGuard config. The shipped
setup puts the whole range there from the start precisely so that this is
normally already true - see the `AllowedIPs` trap for why the narrower value is
the more dangerous default.

`model.Config` is the whole user-editable surface. The portal `PUT`s it whole;
`web.validate` normalises and rejects it; `Engine.Reconfigure` persists it,
restarts the probers, reapplies system config, and bumps `cfgVersion`. The
control server notices the version change within 2s and pushes the backend's
subset down.

Defaults (`model.Defaults()`) match the intended deployment: main/LTE1/LTE2 at
priorities 1/2/3, tables 101/102/103, marks `0x101`/`0x102`/`0x103`, 250ms
active and 5s standby probing, 8 losses to condemn (~2.6s detection), 90s
failback hold-down, 60 GB and 20 GB quotas resetting on the 1st in
`model.DefaultTimezone` (`Australia/Melbourne`), and **observe mode**. The six example services -
`http 80/tcp`, `https 443/tcp`, `pterodactyl-sftp 2022/tcp`, `pterodactyl-wings
8080/tcp`, `source 27015–27030/udp`, `minecraft 25565/tcp` - ship **disabled**:
a row is a DNAT rule, and a fresh install must not publish a port on the
strength of nobody having deleted it. Arming is when the shipped list would
have gone live, which is why observe mode is not the answer to this on its own.
A row added in the portal starts at the first port from `5000/tcp` upward that
no existing row covers - a port nothing here listens on, so a row saved before
it was edited publishes nothing that exists, and a port no row holds, so two
clicks of Add cannot build the overlap the save refuses.

The one shipped egress source, `pterodactyl` on `172.18.0.0/16`, is disabled
for the same reason and needs it more: enabled, it would pull every container
on that bridge onto the tunnel and bill them to the LTE quota. It is there
because it is the row this deployment adds by hand every time, and because a
CIDR somebody has to go and look up is a CIDR that gets typed wrong.
`model/defaults_test.go` pins both.

Ports in use: probe `51999/udp`, control `51998/tcp`, tunnels
`51820`/`51821`/`51822` (distinct so pfSense can policy-route by source port),
admin tunnel `51830/udp`, portal `10.98.0.2:8088`.

---

## 11. Testing

Tests are pure and fast - no network, no root, no sockets. They cover the parts
where a subtle regression would be invisible in production until an outage:

- `engine/select_test.go` - the whole selection policy: priority, immediate
  failover, hold-down failback, quota skip, held states, dead-man, pinning.
- `engine/quality_test.go` - quality selection: that it never displaces the
  preferred path however much better a fallback measures, that priority mode is
  untouched, that loss outranks latency, that the margin and hold-down both
  apply between fallbacks, that identical paths never swap, that a change of
  challenger does not restart the clock, and that the dead-man and pinning
  still win.
- `engine/tracker_test.go` - health transitions, the suspect-stays-usable rule,
  clean-streak reset, circuit breaker and its backoff, degraded thresholds.
- `quota/quota_test.go` - billing period boundaries including short-month
  clamping, metered-byte reconstruction, grants expiring by time and by bytes,
  ceiling overriding a grant.
- `proto/proto_test.go` - round trip, and rejection of wrong keys, tampering,
  wrong sizes and replayed challenges. Also the two properties the handshake
  exists for: that the dialler's proof and the frontend's are not
  interchangeable, so reflecting one back is not enough; and that the handshake
  cannot be talked into signing a probe, pinned twice over - the nonce shape is
  refused before the key is touched, and each MAC is checked against the bare
  HMAC it used to be. `agent/shutdown_test.go` holds the other end of it: a
  session is refused, and the hello never goes out, against a peer with no
  proof, a made-up MAC, a proof under the wrong key, and the dialler's own
  proof reflected back. And the session the handshake establishes: a relay that
  passed the handshake through, so it holds both nonces and no key, cannot write
  a frame either end will read; a frame cannot be reflected at its sender,
  replayed, reordered or relabelled; and a frame with no MAC at all is refused.
  `engine/linker_session_test.go` holds the frontend's end of that over a real
  socket, which is what proves the server actually reads through the session
  rather than beside it. Back in `proto/proto_test.go`, that every frame gets
  its own write deadline, which is what stops a writer queued behind a stalled
  one reaching the socket with the time already spent.
- `sysx/nft_test.go` - the published ruleset never masquerades; atomic replace;
  a pushed egress network carrying nftables syntax and a newline never reaches
  the generated file while the usable network beside it still does, a network
  the parse cannot use renders nothing at all rather than an empty ruleset over
  a table that is already loaded, and one the portal accepted is not moved by a
  byte; the overlay address beside them gets the same treatment, so a generator
  handed one it cannot parse renders nothing rather than a file with it in;
  `linker/linker_test.go` holds that a push with nothing usable in it leaves
  the working rules alone - it is a fault, not an instruction, exactly as the
  backend's `applyEgress` reads the same input, and for a while the linker
  read it as "feature off" and took a working ruleset down on the word of a
  push nothing honest produces - while an empty push still removes them and
  the refusal is remembered rather than retried, because the parse of a fixed
  list is deterministic; and that an install which
  would render no ruleset at all is not recorded as applied, so the retry that
  exists for a refused install still covers it;
  both mode-gated tables clamp the TCP MSS on SYNs leaving by a tunnel, scoped
  to the tunnels, and render no clamp with no tunnels;
- `linker/linker_test.go` also holds that the egress rules go in before the
  ruleset that starts marking packets, because the backend does it that way
  round for a reason: a marked packet with no lookup and no refusal leaves by
  the host's own internet and Docker's masquerade binds the flow there.
  the egress mark leaves private, link-local and multicast destinations on
  their normal route (and `sysx/linker_test.go` holds the same for a linker's
  mark and its SNAT);
  the egress source NAT stays in its own table, stays scoped to the public
  interface, and renders nothing at all when it is off; the two forward-exception
  comments cannot match each other; the backend egress SNAT stays ahead of
  Docker's masquerade and never fires off the tunnels; no two fwmarks collide;
  return marking is limited to connections that originated from a tunnel.
- `proto/proto_test.go` also holds the size bound: an oversized frame is
  refused rather than buffered, on the handshake reader and on the
  session's alike, and refused with a bounded amount consumed rather than
  merely refused eventually; the reader in that test is deliberately finite,
  so reverting the bound fails the test instead of hanging it. Beside them,
  that a full 500-delta usage batch - the largest frame this protocol
  produces - fits inside the bound with an order of magnitude to spare, and
  that a frame just under it still reads, because the check runs per chunk
  and an off-by-one there rejects frames that fit.
- `proto/proto_test.go` also holds the write side: a frame past the bound is
  refused by its sender, nothing partial reaches the buffer, and the session
  counter does not advance over the refusal - which matters because the peer
  checks that number exactly, so a gap there would be read as tampering.
- `engine/control_limit_test.go` - the connection limit admits to its bound,
  refuses past it, and gives a slot back when a connection finishes (a limit
  that never released one would refuse everything after the first sixty-four
  callers, which is a worse outage than the one it prevents). And that `listen`
  fills in a limit it was not given, driven through the real accept loop on
  loopback: nil there would have refused every connection rather than erroring,
  so this is pinned rather than left to the constructor. And that
  pre-authentication rejections are throttled, counted through a log handler
  rather than by reading the code, with the throttle proved to reopen after its
  interval so a standing misconfiguration is not reported once and never again.
  And its trailing edge: a burst that stops inside the window is still named
  rather than swallowed, a flush inside the window adds no line, and a flush
  with nothing owing is silent. And the per-address share: one address is
  admitted to `maxPerSource` and refused past it while a second address is
  unaffected, a finished connection gives its share back, and the map is empty
  again once they have - the keys are chosen by whoever dials.
- `store/perms_test.go` - the database and its journal carry no group or world
  bits. They hold live session tokens, so this is the file mode standing
  between a local account and the portal.
- `store/ledger_floor_test.go` - the SQL floor, reached the only way it can be:
  a ledger row seeded negative by hand, which is what a build predating
  `clampLedger` leaves behind, is lifted rather than left to under-report the
  period. It writes that row through the package's own handle because no
  exported method can produce one any more, and it lives in `package store` for
  that reason. Without it `MAX(..., 0)` could be deleted with the whole suite
  staying green, which is what the comment beside that SQL tells a reader not to
  do.
- `store/usage_saturation_test.go` - the ledger column survives at both ends:
  forty saturated deltas leave it readable and capped rather than promoted to a
  REAL, and a negative delta neither drives it below zero nor takes the packet
  column with it. The floor is pinned here rather than only in the engine
  because the engine clamps first, so an engine-level test passes whether or not
  this method holds its own bound. It also drives `AddUsageBatch` directly, with
  the ceiling and the floor in one transaction and the graph read back through
  `UsageHistory` - enough entries to overflow an int64 `SUM`, because three of
  them came to a quarter of that and pinned nothing. The other cases reach the
  batch path only while `AddUsage` remains a batch of one; for one commit it was
  not, and every bound in this file was being pinned on a method nothing
  called.
- `engine/quota_report_test.go` also holds the timezone, which has the worst
  outcome of the three values that function covers: a zone this build cannot
  resolve and a blank one are both answered with UTC in silence, and that decides
  which billing period every metered byte lands in. Exactly one path is reported,
  so the line names which one to correct.
- `engine/quota_report_test.go` - a stored calibration outside the range this
  build accepts is named at load, with the path in the line, and a configuration
  the portal would accept produces no line at all. Zero is pinned as one of the
  quiet cases: `validate` reads it as unset, so reporting it would fire on every
  path of any deployment predating the field and bury the line that matters. A
  negative value is pinned beside it for a sharper reason: `validate` normalises
  anything at or below zero to 100 before its range check, so it saves cleanly,
  and the first version of this report fired on it with a hint saying the form
  would refuse to save. And NaN, which is the trap that fix walked into: every
  ordered comparison against it is false, so tightening the guard from `!= 0` to
  `> 0` short-circuited before the `IsNaN` branch beside it and made the one case
  `Metered` silently turns into 100 unreportable.
- `agent/meter_buffer_test.go` also holds the batch's fair share: a path with
  thousands of unackable deltas at the front of the buffer cannot crowd two
  other paths out of a batch, the leftover is still filled from it so a genuine
  single-path backlog drains at the full rate, per-path order is preserved
  because the frontend's watermark requires it, and a buffer holding one path
  still comes off the front as the flat prefix it always was.
- `agent/decision_test.go` also holds the sequence bound: an implausible
  sequence is refused *and does not become the ceiling*, which is the half
  that matters, while a real one still lands; the ceiling grows with elapsed
  time from the anchor, so a frontend restart and a clock corrected days
  forward both pass while a month-sized jump in a minute does not; the very
  first decision is bounded only by the horizon, because there is nothing to
  measure from and refusing it would refuse the decision that installs the
  return path; that a frontend restarting after a fortnight of uptime is not
  refused as a pin, which the anchor alone could not do and which left a
  restarted backend unable to route a reply for as long as it ran; that a clock
  past the horizon is ignored rather than trusted, since the shift into the
  sequence's units wraps there and a high wrap would widen the ceiling to
  admit anything, while a clock inside it widens without lifting the horizon
  with it; and a wildly wrong wall clock cannot refuse a real decision,
  which is the property the first version of this check got backwards.
- `web/validate_test.go` also holds the public address: the wrong family is
  refused, an IPv4-mapped one is flattened rather than refused - matching
  `sysx.AddressLiteral`, since To4 on a bare address yields a usable dotted
  quad where a mapped *network* would not - and a valid one saves normalised.
- `web/portal_numeric_test.go` - every number input in the portal rounds unless
  the value behind it holds fractions, checked against `model.Config` by
  reflection rather than against a list kept here, and in both directions: a
  float field that lost its opt-out, an integer field that gained one, and the
  two quota caps whose boxes are in gigabytes while their fields are `int64`.
  It is the only thing holding a rule that spans thirty call sites in a file
  with no test framework of its own.

  Which is why it also asserts that it found anything. A text scan over a file
  with no parser behind it fails by matching nothing, and the first version did
  exactly that in three ways: it never saw the five probe inputs, because those
  are built through a wrapper whose own `num(` call carries neither the binding
  nor the options; renaming the helper made it scan zero calls and still report
  ok; and balancing parens without regard for string literals meant one
  unbalanced paren in a label would swallow the calls after it. It scans every
  name now (`num(`, and the `probeField(` and `protectField(` aliases of
  `presetPicker`'s field wrapper - a new alias must be added to its list),
  counts what it found, and requires every fractional field to have
  been matched by something, and `engine/usage_bounds_test.go` drives `clampStamp`
  from both directions including the two overflowing extremes, which is the case
  the `time.Time` shape gets backwards. The definition guard is `function num(` exactly, for
  the same reason: a forty-character lookback for `function`, `const`, `let` or a
  trailing `=` skipped real call sites, so `const autoPPS = num(...)` was
  silently outside the scan along with anything that had an unrelated `const`
  within forty characters ahead of it.
- `web/config_import_test.go` - the endpoint an imported file goes through:
  the file's region lists come back intact, a group an older build never wrote
  is filled in, an absent services list comes back as an empty one rather than
  as the JSON null the form cannot bind a row builder to, the mode and the
  overlay are taken from the running host rather than from the file, and so are
  the public interface and the address on it, while backend egress beside them
  still travels. That a file is *not* refused for this host's blank interface
  is pinned beside them, because pinning the host's identity before `validate`
  rather than after it refuses a good file on the one box a restore is aimed
  at. None of it reaches the running engine, and that is asserted on the store
  and the config version as well as the engine's own copy - the in-memory copy
  is the one place the handler structurally cannot reach, so a future edit that
  persisted the checked file would leave the test green while the next restart
  came up on a configuration nobody approved.

  The parity the endpoint exists for is driven through both doors rather than
  claimed: the same bytes to `POST /api/config/check` and `PUT /api/config`, an
  accepted configuration and three refusals (two paths on one fwmark, a setting
  this build has never heard of, two configurations in one file), with the
  error strings compared on every refusal. A stray `}` or `]` after the
  configuration is refused beside them and a trailing newline is not:
  `json.Decoder.More` peeks at the next byte and answers false for a closing
  delimiter, so the first guard refused a second object and passed the
  ordinary hand-edit corruption, and `Token` is what reads to the end. Without it the check can be given a
  guard the save has not - which is what happened, and what stayed green. The
  door is pinned too: an unauthenticated request is refused, because this
  endpoint hands back the whole configuration with the notification token in it
  and `POST /api/login` sits twelve lines above it registered without the
  wrapper that would have stopped it. And `MAX_CONFIG_BYTES` in `app.js` is
  held equal to `maxConfigBytes`, because the portal refuses an oversized file
  before it reads it and can only do that against a copy of this package's
  bound: drifted high, the mispicked file is read whole in the tab before the
  frontend could refuse it, which is the whole reason for checking there.
- `web/password_test.go` - a password can be changed, doing so logs out every
  other session while keeping the caller signed in, the current password is
  required, an unauthenticated request cannot change one, the local socket can
  reset a forgotten one, and a very short password is refused.
- `sysx/protect_test.go` - protection off generates no table at all, and the
  switch on with no thresholds generates none either; every chain excludes
  non-public traffic in its first rule; the system's own ports and overlay
  addresses never appear; the table never translates an address; the chains run
  before dstnat; sources are parked only when a block time is set; the blocklist
  is consulted first; query limiting matches only connectionless packets and
  needs a service to opt in; the legacy-query drop takes only the two
  deprecated type bytes before conntrack, leaves the live queries and game
  traffic alone, and needs a Source-engine port to scope to; every drop is
  counted; the blocklist set is dynamic and bounded; two services on one port
  still produce a set nftables will accept; and the counters and blocklist
  parse back out of `nft -j`.

  The fail-open shape is pinned there too, because none of it is observable
  without a kernel: every per-source set carries `sourceSetSize` and every rate
  set the short element timeout, so reverting either has to be a decision
  rather than a silent regression; the lockdown sets keep 65535 against a later
  pass at making these consistent; a limiter rule ends in its jump and carries
  neither the blocklist add nor the drop, and its park chain is exactly the add
  then the counted drop, in that order; and with parking off no park chain, no
  jump and no blocklist exist at all, which is what holds the promise that a
  site which never asked for parking generates the table it always did. The
  chain scoping test covers the new chains from the other side: a chain with a
  hook must exclude non-public traffic first, and a chain without one must be a
  park chain, since what keeps those safe is that nothing reaches them but a
  jump from a chain that has already run the guard. `ProtectState`'s fixture
  carries a counter in a park chain, because the portal reads drops from the
  rule's own verdict and moving that rule into a jumped chain must not turn a
  limit doing all the dropping into a card reading zero.

  The readback's shape is pinned there too, because its cost is the whole
  reason for it: the table is listed terse and only the state sets the table
  declared are then listed by name, so no region set's elements are ever
  fetched, a site with none of them is one command, and a listing that carries
  elements anyway - an nft ignoring `-t` under `-j` - does not double-count the
  blocklist against the per-set listing beside it. Both new command shapes join
  `TestDryRunnerSuppressesMutationsButRunsQueries` as reads, per invariant 7:
  the flags sit ahead of the verb, which is the shape `args[0]` misread.
  `engine/protect_test.go` holds the idle gate: with nobody watching no `nft`
  runs at all, a `Status` call resumes it on the next tick, and protection
  being off still samples nothing whether or not the portal is open. And the
  record's shape, mirrored from the blocklist's: a disarm leaves protection
  recorded as loaded and removes nothing, a failed read drops every sample
  and keeps the record unless the kernel says the table is missing, and a
  table left behind by a replaced process is found by the readback with the
  record cleared.
  `store/path_samples_test.go` holds that batching the tick's rows into one
  transaction did not cost the graph - every path's sample lands under the one
  timestamp and reads back per path - and that a tick with no paths writes
  nothing rather than committing an empty transaction.

  The per-service connection overrides are pinned in the same file: an
  override splits the shared rules rather than stacking on them - the row gets
  its own figures, sets and `:name` counters while its ports leave the shared
  rules per limit; the leaving is by port interval, so a plain row overlapping
  the overriding one cannot resurrect the shared limit on the override's port
  (the row-skipping first version's silent failure), and an override covering
  every shared port leaves neither an empty port set nor an orphaned shared
  set behind; an override alone activates the table with the shared figures at
  zero; a shared rule every TCP service overrides is omitted rather than
  emitted with an empty port set nft would refuse, and its set with it; the
  override sets keep the shared sets' shapes (the rate set ages, the count set
  carries no timeout, which is the connlimit refusal the shared test learned
  live, both sliced by one `setBlock` helper so the slicing cannot drift);
  colliding folded service names get distinct sets and distinct park
  chains, rather than one of either declared twice, and both suffix the
  collision the same way; and a udp row's overrides render nothing and activate
  nothing, because meeting one means a hand-edited blob.
  `web/protect_validate_test.go` holds the save side: the overrides save on a
  TCP row, are refused on a udp one with the reason in the message, and a
  negative one is refused with the other limits. The overlap rule is pinned
  there too: two enabled rows of one protocol sharing a port are refused with
  both rows and the port in the message (the fixture names share no prefix,
  because "gmod" beside "gmod-two" let a message naming only one row pass the
  check for both), a blank name renders as "(unnamed)" rather than as
  nothing, overriding rows ride the same refusal with the message checked so
  it pins the overlap specifically, and the three allowances all keep
  saving - a disabled duplicate, the same port on tcp and udp, and an
  adjacent range.

  The region locks are pinned in the same file: a lock alone activates the
  table, matches statelessly before conntrack, and its set carries `flags
  interval`; overlapping and duplicate networks in a pasted list are merged
  (nft rejects the table over one contained duplicate); several regions on a
  service AND their negated lookups into one rule, which is the union as an
  allowlist; the block direction matches positively and puts each region on
  its own rule, so several blocked regions drop their union rather than their
  intersection, with the auto variant conditional on the lockdown set like
  the allow one; a dangling region reference locks nothing rather than dropping
  everything, and a partly dangling allow lock locks nothing too while a
  partly dangling block lock keeps its resolved regions, because the open
  direction differs by rule shape; the automatic lock's trigger precedes its
  drop so a locked flood
  keeps refreshing the lock, its lockdown set is dynamic and per protocol, and
  the release lag is configurable with zero meaning the shipped minute; region
  names are folded to loadable set names whatever the blob holds, two
  names that fold together emit one set rather than a rejected table, and a
  region folding onto a lockdown set's name is shifted aside rather than
  defining that set twice; and engaged locks parse back out of `nft -j` with
  the rest, matched by the two exact lockdown names so an operator's
  `lockdown_eu` region is never read as lock state, with the trip counter
  flagged as observing rather than dropping.
  `web/protect_validate_test.go` holds the fail-closed half: a lock on an
  undefined or empty region is refused, so is an auto threshold with no
  regions, a network that does not parse, an IPv6 network in an ip-family
  table, an IPv4-mapped one whose stored form would fail to re-parse (for a
  region and for an egress source, which share the helper), a name outside
  the slug the set name needs, a name reserved by the lockdown sets, and two
  names that fold to one set - keyed on `sysx.GeoSetName` itself, so validate
  and generation cannot drift; while a valid lock saves with bare addresses
  widened to /32 and host-part CIDRs masked to their network.
  `web/geofetch_test.go` pins the fetch endpoint against a local fake host:
  the merged lists and per-country counts come back in request order whatever
  order the concurrent fetches finish in, a list
  with anything that is not an IPv4 network in it fails whole with no partial
  data, a missing or empty list is refused, a bad country code is refused
  before any request leaves - in any position, because the codes are checked
  as a whole first pass - an oversized response is a loud error rather
  than a silently shorter list, the endpoint requires a session, and a
  region's remembered country codes are validated to the same shape the
  endpoint demands.

  The last two are load failures, not cosmetic ones, and both were found by
  reading the generated ruleset rather than by any test passing. A set that is
  not `dynamic` refuses every `add` from the packet path, and a set literal with
  a repeated or overlapping element is rejected outright - in each case nft
  rejects the **whole table**, so one duplicated service port would have taken
  every limit down with it. A third joined them from a live journal: the
  `conn_count` set must carry no element timeout, because `ct count` is a
  connlimit expression and the kernel refuses one in a timeout-flagged set
  with "Operation not supported" - the conntrack table's own timers are what
  age a live count. The whole table was refused with it on every save, and
  because `nft -f` is atomic the *previous* table stayed live, so the portal
  accepted the limits while the kernel enforced none of them; only the ERROR
  line in the journal said why. `TestConnCountSetCarriesNoTimeout` pins the
  shape. Generated nftables is worth reading by eye before
  trusting: the tests can only assert what somebody thought to assert.
- `sysx/blocklist_test.go` - the table: off generates nothing, no public
  interface generates nothing, the chain's first rule is the interface guard,
  it never translates and never mentions the system's own ports or overlay
  addresses, the drop is TCP-only and counted, the exceptions are consulted
  ahead of the feed while a site with none declares no allow set and no rule
  consulting one, the feed set is a plain interval set (nothing writes to it
  from the packet path, so a `dynamic` flag or a `size` would be a ceiling on
  somebody else's list), and the chain's priority really is ahead of the
  protection raw chain rather than only claimed to be.

  The element file is pinned harder than the table, because it is what runs on
  a timer: one flush and one add and nothing that rebuilds a rule, the flush
  ahead of the add, nested and duplicate networks merged (nft rejects a whole
  set literal over one contained duplicate, which an ordinary day's feed
  produces), carrier-NAT and private space dropped including a network that
  merely *overlaps* one, an entry carrying nftables syntax and a newline never
  reaching the file while the usable entry beside it still does, and - the one
  that guards against the silent failure - nothing usable rendering nothing at
  all rather than a transaction that would flush the set empty. Plus that
  `CheckBlocklist`'s element count agrees with what the file actually holds, since the
  portal reports that figure and `len()` is not it.
- `engine/blocklist_test.go` - the feed: a netset parses with comments, blanks
  and bare addresses widened to /32; one bad line fails the whole file with
  the line named, and so do IPv6 and an empty feed. Then the four ways a bad
  fetch must not become a bad list: a failure keeps the loaded list and
  records the error, an implausible shrink is refused and does not become the
  list, five refusals in a row still leave the original loaded (the guard
  measures against the loaded list, so it cannot ratchet down), and an
  ordinary 20% shrink still goes through - a guard that refused normal churn
  would be a second way for the list to stop updating. A 304 keeps the list
  and moves its age forward, because the feed answering "unchanged" is as good
  a confirmation as re-sending the bytes and treating it as no answer would
  have a working list read as going stale. An oversized response is a loud
  failure rather than a shorter list.

  The scheduling: the feature off and a reverted engine both fetch nothing, a
  site with no list fetches at once rather than waiting out an interval, a
  fresh list is not refetched on the next minute tick, and a failure is
  retried inside the refresh interval. And the applying: observe mode loads
  neither table nor elements, disabling removes the table, arming loads both,
  an unchanged table is not reloaded, changing an exception reloads *and*
  refills (a rebuilt table has an empty set), and a refresh loads only the
  elements - which is the property the separate table exists for. Revert
  removes the table and drops the counter while keeping the list, since a
  fetch should not be needed to re-arm.

  Then the three ways the record of what is loaded goes wrong, none of which
  any of the above can see because every one of them leaves the portal
  reporting a healthy list. A refill the kernel refused is retried by the
  refresher with nothing else due and nothing fetched, and a retry that
  succeeds stops being retried; a disarm leaves the table recorded as loaded
  and does not remove it, while a disarmed refresh still fills nothing and
  writes no feed file - the two halves that used to be one condition; and the
  readback corrects the record in both directions, dropping it when the table
  cannot be read and restoring it when it can, which is what makes the first
  half safe. Beside them the staleness verdict, taken from the constant at
  both edges of the window and withheld for a list never fetched.

  Then what the first pass at that record got wrong. A readback that failed
  without naming the table keeps the record and costs the latch, and the
  refresh after it still loads; a load the kernel refused is on the status
  until a load succeeds; a shrink refusal is retried at the refresh interval
  rather than the failure cadence, writes one event per streak, and the
  streak ends when a list is accepted; the cache is replaced whole with no
  temporary file left beside it; and the refresher never waits on `applyMu`,
  while the runner swap does wait on a load in progress, which is the one
  thing `applyMu` was buying it.
- `web/blocklist_validate_test.go` - the save side: enabled with no public
  interface is refused with the reason in the message, the refresh interval is
  bounded at both ends with zero still meaning the default, an exception that
  nft could not load is refused (including an IPv4-mapped network, whose
  stored form would fail to re-parse), a bare address is widened and a
  host-part network masked, the count is capped, and the shipped configuration
  still saves with the feature off.
- `qcache/qcache_test.go` - the anti-spoofing property both ways: an
  unchallenged or wrongly challenged source gets a challenge never larger
  than its query (strictly smaller for INFO, equal for the 9-byte PLAYER and
  RULES queries, pinned as <= because one byte more would make the cache an
  amplifier) and never a payload, and a challenged client is served the
  upstream's bytes verbatim. RULES is cached beside the other two and pinned
  as such, because the redirect verdict binds to the conntrack flow and a
  browser's socket sends all three types: a type the cache could not answer
  would be silently dropped, not passed through. The caching property
  itself: fifty client queries cost the upstream a handful of fetches, and a
  port nobody queries polls nothing at all, which is what makes many Source
  servers affordable to cache. A multi-packet reply is replayed fragment for
  fragment; a stale cache answers nothing and says so in its counters,
  because serving stale forever would advertise a dead server indefinitely;
  cancellation returns promptly (invariant 17, the read loops sit on
  sockets); a port something else holds is reported loudly while the ports
  beside it still serve; and a port whose upstream never answers names the
  failure in the snapshot the portal renders - "never fetched" beside
  climbing counters cannot otherwise distinguish a down game server from a
  port only scanners query, and scanners complete challenges like anybody
  else. That case is also the port's first failure ever, which pins fetchOK
  starting true: begun false, the first failure is not an edge and the one
  journal line an operator most needs never prints.
- `model/qcache_test.go` - the enumeration both the redirects and the sockets
  are built from: only enabled, Source-ticked UDP services produce ports,
  duplicates across services collapse, the linker target is honoured, and the
  cap holds so a range typo cannot become forty thousand sockets.
- `engine/qcache_test.go` - the cache follows the loaded rules rather than
  the mode or the saved configuration: armed runs it, observe with nothing
  recorded starts nothing (the refresher would bill query traffic to the
  active path), disarmed it serves the recorded enumeration even after a
  save shrank the config - invariant 13's disarm keeps the redirect rules
  loaded, so stopping sockets on the saved config blackholed every query
  those rules still delivered - a fresh process on the same store starts it
  from the persisted record, which is the crash-restart the in-memory gate
  missed, and a revert clears the record so nothing restarts a cache for
  rules that are gone. Stop waits the generation out so a restart can rebind
  the same fixed ports.
- `sysx/nft_test.go` also pins the redirects: byte-absent with the cache off,
  ahead of the dnat rule and narrowed to the three query type bytes when on -
  all three, because the verdict binds per flow and a missing type is a
  silent drop, not a pass-through - only for opted-in services, and never
  `redirect to`, since the responder binds the service port itself and there
  is no port mapping to drift.
- `sysx/shape_test.go` - an unshaped path installs nothing, the configured rate
  reaches the kernel with the overhead, an intact shaper is left alone, one lost
  with its interface is restored, clearing the rate removes it, a queue
  discipline this agent did not install is never removed, and tc's units are
  read back whichever it chose to print.
- `engine/protect_test.go`, and the shaping cases in `agent/reconcile_test.go` -
  observe mode neither shapes nor loads a limiter, disabling protection removes
  the table, shaping lost with a tunnel is restored while an intact one is left
  alone, an unshaped site never runs `tc` in the reconciler, and revert removes
  only the shapers this agent installed.
- `sysx/route_test.go` - that a table with a name in `rt_tables` does not hide
  the agent's own rules from it, that the control and return-mark rules carry an
  explicit priority ahead of the probe band, that moving a rule to its pinned
  priority adds before it deletes, the control rule selects on mark not addresses,
  rp_filter is off rather than loose, the path rules are pinned ahead of the
  return rule, a purged table reads back as no interface rather than an
  error, and so does a table that never existed while any other `ip` failure
  is still one. Also that a path's rules go in without its interface and the
  unreachable backstop lands behind the lookup, that a backstop at the wrong
  priority is moved with the add before the delete, that a refusal for a mark
  no path carries is swept while a host's own refusal outside the band is
  left alone, that revert clears the band, and that the egress lookup carries
  its own refusal, owned by its priority alone and removed with the lookup
  (`sysx/linker_test.go` holds the same for a linker's).
- `engine/reconcile_test.go`, `agent/reconcile_test.go` - what a tunnel restart
  leaves behind gets repaired, a probe table that was never created (the
  tunnel absent at startup, which the kernel reports as an error rather than
  an empty table) is repaired too, an intact system is left completely alone, a
  tunnel that has not come back is skipped, and observe mode repairs
  measurement without installing anything that moves traffic.
- `agent/rules_reconcile_test.go`, `engine/rules_reconcile_test.go` - every
  rule the apply path installed comes back after the list is flushed the way
  systemd-networkd flushes it, measured against what `applyPlumbing` and
  `applySystemConfig` actually wrote rather than a list typed out here, and the
  journal names what was restored. An unchanged list costs one `ip rule show`
  and nothing else; a repair the kernel refused is retried on the next tick
  rather than recorded as done; observe mode is not given an egress rule by the
  repair while its probe rules still come back; and an agent that has applied
  nothing, or a frontend that has been reverted, issues no rule commands at
  all. The fake rule list is copied between the two packages because test
  files cannot be shared; keep them in step.
- `engine/detection_test.go`: a new prober generation sends at once and a
  decision change sends again at once rather than on the standby ticker, both
  proved from outside by watching a loopback socket; a nudge with no loop to
  receive it never blocks; a path being condemned wakes the decision loop
  exactly once while a loss that changes nothing does not wake it at all, with
  the channel drained between checks so the negative assertions can fail; a
  path recovering wakes it once too, as does a fresh tracker's first reply,
  while a reply on a path already up and a single loss demoting up to suspect
  do not; pin, approve, revoke, clear-quarantine and a settings save each wake
  it; and a send the kernel refuses is booked as a loss and held for one
  interval rather than spun on, proved with a udp4 socket pointed at an IPv6
  address so it needs no routing and fails the same way on every platform.
- `model/presets_test.go`: the standard preset applied to the defaults changes
  nothing, the presets are ordered by detection time and each note quotes the
  time `DetectMs` gives for its numbers, applying a preset lifts a standby
  interval the new active one would overtake and leaves a slower one alone,
  and `DetectMs` counts the streak plus the last timeout.
- `model/protect_presets_test.go`: the Off preset is the shipped all-zero
  state, so a fresh install reads Off rather than Custom, and choosing Off
  really disables every limit - pinned by applying Off to a config with every
  limit set, because applied to one already at zero an Apply that skipped a
  field passed unnoticed, and nothing in production calls Apply at all; the
  presets after Off are ordered tightest to most generous in every limit,
  none of them holds a zero, since zero is a limit turned off and that is the
  Off preset's job, and block seconds never grows down the list while the
  most generous preset parks for the shortest time, since it is for shared
  addresses where one park is every household behind the NAT; and `Apply`
  touches only the five limits, never the master switch, the edge filtering
  or the regions.
- `web/validate_test.go` also runs every preset through `validate`, on the
  shipped configuration and on one with a short standby interval, because a
  copy of the bounds would keep passing after the real rule moved. The
  per-source presets go through the same check with protection enabled, which
  is what brings the public interface rule and the threshold checks into play.
- `agent/decision_test.go`: a stale decision arriving after a newer one is
  queued cannot replace it, while a newer one still can; an equal sequence on
  another path, which is a restarted frontend's first switch, is still queued;
  and, with the worker actually running, the newest decision is applied, a
  straggler never reaches the kernel, and the equal-sequence decision lands.
- `engine/prober_lifecycle_test.go` - one generation of probers, always: a
  replaced generation is cancelled rather than orphaned, `stopProbers` returns
  only once the old goroutines are gone, and eight concurrent `Reconfigure`
  calls leave exactly one prober per path. These run the probers as real
  goroutines rather than stubs - their sockets cannot bind on a development
  machine, which is the intended shape, because `Prober.Run` then sits in its
  dial/`reportUnreachable` cycle holding a context exactly like a working one.
  `Engine.liveProbers` exists so this is assertable at all: from outside, a
  duplicate generation is invisible except as a path probing faster than its
  configured interval. On the original code the last of these reported 24
  goroutines where three were wanted.
- `engine/apply_serialise_test.go`, `agent/apply_serialise_test.go` - no two
  goroutines are ever inside a system command at once. Both drive every route
  writer concurrently against a runner that reports the peak number of
  overlapping calls, which is the property that matters: each fault in this
  family is two goroutines writing the same route, and which one lands last is
  a matter of timing. On the unguarded code they report four and three.
- `engine/revert_context_test.go` - a revert handed a cancelled context runs no
  commands at all and still reports the rules gone, which is why
  `web.handleRevert` detaches the request context; and the same revert with a
  live one does the work.
- `engine/revert_latch_test.go` - the revert latch survives a restart: a fresh
  process on the same database starts held, its startup installs nothing and
  starts no probers, and a settings save releases both the in-memory flag and
  the persisted copy.
- `sysx/linker_test.go` - that a site with no subnet generates byte-identical
  rules, that the two prefix helpers agree once one is set, that a service
  target moves only the DNAT, and that the source rules stay behind the
  per-path rules and get moved when found elsewhere. Also the ownership line
  the sweeps hold: a mark rule in another table is swept only when it sits at
  the pinned priority - the mark constants are this system's but a fwmark is
  only a number, and a host that already policy-routes may select on the same
  value for its own tables (invariant 8) - while the source rule may claim
  every match, because nothing but this system holds the overlay address. And
  that a table abandoned by a change of `linker.table` is relieved of this
  system's `default via <backend>` when its stray rule is swept, on ensure and
  on revert, gateway-qualified so a default the operator has put back is never
  the one removed - with the route deleted *before* the rule, and the rule
  kept whenever the table could not be confirmed clean. The stray rule is the
  only evidence the table was ever this system's, so it is the marker the next
  reconcile tick retries from; deleting it first would turn any failure in the
  gap into a permanent, invisible misroute. And the subnet's own re-parse: one
  the generator cannot use is dropped, leaving exactly the ruleset a site with
  no subnet gets rather than a table nft would reject whole, while one carrying
  host bits is masked so the overlay rules a linker needs are still emitted.
- `agent/revert_test.go` - the backend takes down what it installed: both return
  sources, the mark rule, the marking and egress tables, the routes to extra
  hosts, the probe tables and the overlay route; that it deletes table 100's
  default route rather than flushing the table; that it removes only the shapers
  it installed; that it acts in observe mode; and, the one guarding every
  existing site, that a site with no subnet and no linkers reverts nothing that
  mentions either.
- `linker/linker_test.go` - an egress install the kernel refused is not recorded
  as applied and is retried on the next reconcile tick, an unchanged push costs
  nothing, a host the frontend has never spoken to has its egress left alone,
  an intact linker is left alone, the route lost with
  the LAN interface is restored, revert leaves the overlay address in place, the
  agent writes no sysctls, and it loads exactly one nftables table of its own
  which never translates an address. Also that marking happens before dstnat and
  only in the original direction, which is what makes it match the overlay
  address rather than the container's. And the return path's pairing, in both
  writers: reconcile withholds the mark rule while the table it selects is not
  loaded, retries a table the kernel refused, and reloads nothing once one is
  in - the three cases that were a guard in `apply` undone by `reconcile` a tick
  later, and a refused load nothing ever came back for.
- `engine/linker_registry_test.go` - each linker receives only its own networks,
  an unowned row never leaks to one, nothing is pushed while the egress master
  switch is off, only configured linkers are accepted, and a configured host
  that has never connected still reports as down rather than vanishing.
- `engine/linker_session_test.go` - the control channel end to end over a real
  socket: authentication, the first push, liveness registration, a linker
  claiming an address nobody configured being refused, and a roleless hello
  still being understood as the backend.
- `engine/control_identity_test.go` - which half of the protocol a peer is
  served is decided by where it connects from, not by what it says it is: a
  configured linker sending a roleless hello is refused rather than served as
  the backend, a linker naming another linker's address is refused rather than
  handed that host's networks, and the real backend dialling from the overlay
  address with no role at all is still served exactly as it was. Plus
  `KnownBackend` itself, so an unset address cannot become a wildcard.
  A refusal is asserted as a *closed connection* rather than as a read that did
  not finish, and that distinction is the test: `pushLoop` has no immediate
  push the way `pushLinkerLoop` does, so a served backend sends nothing for two
  seconds, and any deadline near that passes against unguarded code on a busy
  machine. A timeout is reported as inconclusive rather than as success.
- `engine/usage_bounds_test.go` - the ledger is not writable to arbitrary
  values by whatever reaches this socket: a delta past the ceiling is clamped
  rather than billed as sent, a negative one cannot credit the ledger, a
  stamp in the future is pulled back to now while a backdated one keeps its own
  billing period, and a clamped delta still advances the watermark, because a
  refusal would have the backend resend it forever and stall that path's
  accounting for good. The one that guards every working deployment is that an
  ordinary delta is not moved by a byte, including the single large one a
  restart after a long outage legitimately produces. Then the four the first
  version of the bound missed: a stamp before the window is billed to the
  current period rather than into 1970, which is where a backend with a stale
  clock puts a month of LTE; both overflowing stamps are clamped and
  named for the direction they came from; a path id
  outside any valid configuration never touches the database, since acking one
  is a permanent `meta` row keyed by whatever the sender chose; and an
  oversized batch is truncated, because a frame bounded only by
  `proto.MaxFrameBytes` can carry ten thousand transactions onto the read loop.
  Then the one that outranks all of them, because it is silent *and*
  unrecoverable: an implausible sequence cannot become the watermark, since one
  that did would end that path's accounting for good and survive every restart,
  with the companion case pinning that an ordinary sequence, ten years of
  sampling deep, is still accepted. Then the same hazard measured the way it
  actually bites: a sequence well inside the absolute bound but hundreds of
  millions of samples past the watermark is refused and does not become it,
  while the path still bills the next honest delta - and a jump of a year's
  sampling, which is what a backend that kept metering through a long frontend
  outage produces, is billed rather than refused. Beside them, that the same
  batch applied on four goroutines at once is billed once: two backend sessions
  is what a failover produces, and the per-batch watermark memo is a database
  read held across five hundred transactions. Then the two the bound itself got
  wrong: a frame of deltas each sitting exactly at the jump limit cannot walk
  the watermark past one jump, which is what measuring against a running
  reference allowed, and a first-contact delta on a path with no watermark is
  bounded too rather than falling back on the absolute limit, with the companion
  case pinning that a backend four years deep still bills against a fresh
  database. And that a batch interleaving three paths acks each at its own
  high-water mark, which is what the per-delta `stalled` map used to hold. Then the two the pass after that found: a
  frame of clamped deltas cannot overflow the ledger column into a SQLite REAL,
  which no per-delta bound could have prevented and which breaks every later
  read of that row; and both overflowing stamps are clamped *and named
  correctly*, `MaxInt64` as the future and `MinInt64` as the past, which a
  `time.Time` comparison gets wrong in exactly one of the two directions. Beside them, that every clamp reason reaches
  the log rather than only the last, that the reporting is throttled like every
  other peer-driven line in that file, and that `quota.Metered` saturates rather
  than wrapping, since an int64 that wraps here credits the month back.
- `web/validate_test.go` also holds the high side of the two quota multipliers,
  and it has to: the reason validate keys on `quota.MaxCalibration` and
  `quota.MaxOverheadPerPacket` is that the portal's refusal and `Metered`'s
  clamp must not drift, and without a test here loosening either leaves the
  suite green. The clamp's own boundary still saves, so the message cannot be
  reached by a value the clamp would have left alone, and a NaN calibration is
  refused rather than saved: every ordered comparison is false for it, so it
  slips past the low check and the high one alike and is then silently turned
  into 100 by the clamp. Nothing can deliver one today - JSON has no NaN
  literal, so neither a PUT body nor the stored blob decodes into one, and
  `json.Marshal` refuses to write one - and the guard is kept for the shape of
  the comparison rather than for a reachable input, which is what the next float
  bound added beside it will inherit.
  The backdated case anchors its stamp an hour before the current period's own
  boundary rather than reaching a fixed span into the past, so it is a
  different billing period without sitting on the age bound and becoming a
  question about the calendar.
- `sysx/forward_test.go` - the Docker forward exceptions widen when the overlay
  subnet is set, leave an already-correct chain alone, and never touch a rule
  they do not own. Also that the prefix is re-parsed before it is handed to
  `nft`: a value carrying a second rule, a bare address or the wrong family is
  refused with nothing inserted, while one that is a network written untidily is
  normalised and installed. nft joins its own argv and re-lexes it, so a
  separate argv element is not the protection it looks like.
- `model/bootstrap_test.go` - an address that is present but is not an address
  is refused at load: a hostname, a typo, a network where an address belongs.
  And the narrower rule the generators actually impose: an address that parses
  but is not IPv4 is refused too, for the overlay pair and the linker pair
  alike, because that one used to pass and then render nothing; a subnet
  carrying host bits is masked rather than refused, since nft rejects the whole
  table over the unmasked form; and an absent subnet is still left empty, which
  is invariant 19.
  The linker's two, and the overlay pair on every role, since all of them reach
  a generator that answers an unparseable address with an empty file. A config
  naming none of them still loads on its defaults, so the check cannot become a
  reason to write them out.
- `web/linker_config_test.go` also covers the routing table: out of range,
  colliding with a table this system uses at the far end, and zero meaning the
  default.
- `engine/superseded_test.go` - the `/32` a widened route replaced is removed
  once, not repeatedly, never without a subnet, and never in observe mode.
- `engine/egresshost_test.go` - each agent receives only its own egress
  networks, and an unowned row still means the backend.
- `agent/linker_test.go` - the backend installs a route per linker, repairs one
  lost with the LAN interface, corrects one pointing at the wrong host, leaves
  an intact one alone, withdraws one that was removed, and - the one that
  guards every existing site - issues no `via` route at all when no linker is
  configured.
- `web/linker_config_test.go` - the fail-closed rules: no linkers without a
  subnet, no two on one address, none outside the subnet or colliding with the
  frontend or backend, no publishing to an address no linker holds.
- `engine/linker_push_test.go` - only enabled linkers reach the backend, and a
  site with none sends nothing.
- `agent/agent_test.go` - an overlay address the generator cannot use leaves the
  egress rules alone rather than removing them, because an empty ruleset means
  two different things and only one of them is an instruction; an empty network
  list still removes them, which is the case that branch must not break. The
  same fault reached through the other input: a push where no network survives
  the parse renders that same empty ruleset, and it leaves the rules alone too,
  while one usable entry beside a bad one is still installed. Also
  observe mode loads no nftables table: the marking
  table's file is written, `nft -f` is not run, the return-mark rule still goes
  in as plumbing, and arming loads it.
- `model/defaults_test.go` - the shipped service rows are this deployment's
  ports, and nothing in the shipped configuration is live: the
  mode is observe, no example service is enabled, backend egress is off and the
  shipped egress row is disabled. A fresh install must not publish a port or
  divert a container network because nobody deleted a row.
- `web/validate_test.go` - a path mark colliding with any of the five the system
  reserves, duplicate marks/tables, contradictory ceilings,
  unknown timezones, and a blank timezone taking the deployment's own zone
  rather than UTC, which would draw the billing boundary ten hours from where
  the carrier draws it.

- `sysx/hardening_test.go` - the generator boundary: a quote, backslash,
  newline and semicolon in a service or interface name never leave a quoted
  token, a clean name is not moved by a byte; two paths on one interface
  render one set element on both hosts; a dotted interface name keeps its
  whole name in the sysctl key; the parked-source readback is bounded with
  the total beside it; and command output past the cap fails the read.
  Beside it in `route_test.go`, the positional verb: `dev list` and `dev
  show` are mutations, `ip route get` and `ip -o addr show dev get` are
  reads. And in `shape_test.go`, a CAKE without this agent's signature is
  left alone by a zero rate and replaced by a configured one.
- `sysx/blocklist_test.go` and `engine/blocklist_test.go` also hold the
  prefix floor and the coverage ceiling: a `/3` beside good entries refuses
  the whole list with the entry named while the honest feed's `224.0.0.0/4`
  and `10.0.0.0/8` are stripped rather than refused, a `/8` exactly passes,
  coverage at 2^27 passes and one more `/8` does not, a coverage refusal is
  a state (one event per streak, retried at the refresh interval, ended by an
  accepted list), and a cached list that would be refused is not installed
  at boot.
- `qcache/pace_test.go` - a verified source is paced by reply bytes and
  refused past its burst, a reply the bucket cannot cover is dropped whole
  rather than sent in part, budgets are per source and refill exactly when
  they cover the reply, the table is bounded and pruned, and RULES is polled
  at a fraction of the INFO cadence while staying served across its longer
  window.
- `engine/prober_replay_test.go` - a reply with the wrong nonce, another
  path id, or captured from a previous generation on the same sequence is
  not resolved, an honest one still is, each generation seeds its own
  sequence, and a seeded sequence still delivers results in order.
- `engine/pin_test.go` - a pin to an over-quota or disabled path is refused
  naming the button that does the job, and a pin to a down path is honoured
  as held.
- `web/hardening_test.go` - interface names are held to the kernel's rules
  and cannot be shared by two paths, the notify target is bounded and the
  shipped configuration still saves, an unbounded approval is refused, a
  cross-site state change is refused while same-origin and headerless
  requests pass, API bodies are `no-store`, concurrent logins are bounded
  and a burst is counted before any hash finishes, and an unknown account
  costs a hash. `notify/notify_test.go` holds that a redirect is not
  followed. `model/bootstrap_test.go` holds the placeholder refusal, the
  short-secret and readable-file warnings, and that the example still
  loads with the placeholder substituted.

When you add behaviour to the selector or the trackers, add a test that states
the *reason* in its name and comment. The existing ones do; that is how the
next agent learns which behaviours are deliberate.

---

## 12. Known gaps

- IPv4 only. The nftables table is `ip`, not `inet`, and the overlay is v4.
- No TOTP on the portal. The admin WireGuard tunnel is the real control.
- The frontend does not verify that the backend actually applied a decision; it
  assumes the probe reply implies it. A mismatch would show as asymmetric
  routing and is not currently detected.
- A recreated interface is noticed by polling, not by netlink. The reconcilers
  read the kernel every 10s, so a restarted tunnel is unusable for up to that
  long after it comes back - on top of the probes needed to prove it healthy.
  Subscribing to `RTM_NEWLINK` would make it immediate, at the cost of the
  first netlink dependency in a codebase that deliberately shells out.
- Egress selection is by overlay source address (host services, via `-ip`) or by
  source network (`Egress.Sources`, for containers). There is no per-process
  selector. A host service that opens an unbound socket - a Lua `http.Fetch`, a
  workshop download - picks its source from the route to the destination and
  still leaves via pfSense, and `-ip` does not change that. Covering it would
  mean `meta skuid` or cgroup matching in an output chain, which is not built.
  The container case has the opposite property: the network match catches
  every internet-bound packet from that network, wanted or not. Only the
  destination is considered, never which process sent it.
- The reconcilers repair routes and `rp_filter`. Anything else the kernel
  attaches to an interface - a queue discipline, an nftables device set - would
  be lost on a restart with nothing to notice.
- Metering trusts the WireGuard interface counters plus a calibration factor
  rather than reading pfSense's WAN counters. It should land within a few
  percent, but the calibration exists because it might not.
- No Prometheus endpoint. The portal owns observability.
- **The blocklist is one built-in feed, IPv4 and TCP only, and each of those
  is a decision rather than an unfinished edge.** The URL is a constant
  because an operator field naming a host this root process fetches from and
  loads into nftables is a much larger thing to get wrong than a country code;
  adding a second source means deciding what happens when they disagree and
  when one of them is the one that failed, which the single-list shrink guard
  does not cover. TCP only keeps a false positive off the UDP game ports,
  where it would drop a player mid-match. IPv4 because the table is `ip`, like
  everything else here.

  What bounds upward drift is address *coverage*, not entry count: the
  prefix floor and the 2^27 ceiling in §6 catch a feed that has absorbed a
  slice of the internet, however few lines it took. Growth in entry count is
  still unbounded above `blocklistMaxNetworks`'s kernel cap, deliberately: a
  growth bound picked from one deployment's numbers would refuse the
  legitimate day a feed absorbs another source, and a list of many small
  networks is what that day looks like. A sequence-style anchor is the wrong
  tool here, since the list has no monotonic quantity to anchor to.
- **A linker's control channel is minimal on purpose.** It reports liveness,
  hostname and build, and receives the egress networks for its own address. It
  reports no usage - a linker meters nothing, because the tunnels it would be
  metering are not its - and it is told no path and no mode, because it makes no
  decisions.

  Liveness deliberately does **not** reach the trackers. A second box being down
  is not a path problem, and feeding it to `engine/tracker.go` would make
  rebooting a game server look like a failing tunnel and move traffic to LTE. It
  sits beside the paths in the portal, never among them.

  **Liveness and last contact are two different questions and the portal asks
  only one at a time.** `LinkerState.Since` is how long the current session has
  been up, which is worth nothing once there is no session; `LastSeen` is when a
  frame last arrived and is deliberately kept afterwards, because a card that
  went blank on disconnect said exactly what one for a host that had never
  connected said, and those are different faults. It is stamped on every frame
  rather than at connect - a pong answering the keepalive is the only thing a
  healthy linker ever says - and persisted to `meta` under `linker_seen:<ip>`,
  throttled to `linkerSeenPersistEvery` and forced at connect and disconnect, so
  a host that was already silent before a frontend restart still reports how long
  it has been silent.

  **A linker's teardown is keyed to its session, not just its address.** Same
  fault `backendConns` exists for: a linker whose TCP connection dies silently -
  which is what a failover looks like from the frontend - redials and
  authenticates while the old session is still parked on its read deadline, and
  an unkeyed `SetLinkerDown` then deletes the entry the new session just made.
  The portal shows a healthy host as disconnected indefinitely, because that host
  has a working channel and no reason to dial again.

  The direction the declaration flows is load-bearing: the operator states the
  topology in the portal and the agents are told. A linker announces which
  address it believes it holds, and `Engine.KnownLinker` checks that against the
  configured list before anything is pushed - the shared secret proves a peer
  belongs to this deployment, not that it is entitled to any particular address.
  A linker that could name itself could be handed another linker's networks, or
  take over the traffic published to one.

- **A linker handles containers in both directions.** Publishing to one works
  through `BuildLinkerReturnRuleset`, which marks connections addressed to the
  overlay address so their replies route back to the backend whatever source
  address they are carrying at the time. Container-originated traffic works
  through `BuildLinkerEgressRuleset`, which is the backend's egress feature
  reshaped for a host with no tunnels: mark into table 200, SNAT to this
  linker's own overlay address, scoped to the LAN interface rather than to
  tunnels it does not terminate. The SNAT sits at priority -10 for the same
  reason the backend's does, ahead of where Docker installs its masquerade.

  The outbound half installs only when `Frontend.BackendEgress` is on, the same
  gate the backend's has: without the frontend's source NAT waiting at the other
  end, pulling a network onto the overlay sends its traffic somewhere it cannot
  be answered. A network assigned to a host that is not a configured linker is
  rejected by `web.validate` rather than filtered out in silence.
