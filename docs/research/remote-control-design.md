---
status: current
last-verified: 2026-12-16
verified-by: web research — 60+ sources, 2026-12-16; local grounding at f8bda3f
task: tsk_6976abdc-1af5-4d5f-bc1d-d1f8a2b416b1
---

# Remote control design — lever's side

**Evidence base:** [`remote-control-topology-and-authorization.md`](remote-control-topology-and-authorization.md)
— the cited report this design is derived from. Read that first for any claim's source; this file is
the decision record, not the argument.

**Scope of this document: lever only.** The Archimedes desktop half is a companion card, filed
because that repo has **no lever client at all** — `grep` over `src-tauri` finds none, and the only
"lever" hits are the physical-lever metaphor in unrelated code. Every statement below about what the
Target *does* is an assumption about the companion card's output, marked as such.

---

## Settled terminology

Written in Archimedes' and lever's existing language, so a later session does not have to invent
nouns. lever's `CONTEXT.md` bans *client, node, agent, host, machine* for a device; Archimedes'
`CONTEXT.md` already owns *Client* (the desktop app itself), *Supervisor*, *Worker process*,
*Permission prompt*, *Boundary*, *Beyond-boundary policy* and *Session*.

**Controller**:
A signed-in party driving a Session on another machine. Two kinds, and the distinction is load-bearing
rather than descriptive: a **human Controller** (a browser holding a **human session**) and a
**device Controller** (an Archimedes install holding a device token). Only the first may answer a
**Permission prompt** — see *Authority*.
_Avoid_: peer, remote, operator (OpenClaw's word for a human client, and it collides with lever's
*beyond-boundary* vocabulary), client (taken by Archimedes' `CONTEXT.md` for the desktop app itself).

**Target**:
The Archimedes install whose Session a Controller is driving. It is a **Device** in lever's sense
once paired, and the word *Target* names only its role in a control session, never its credential.
_Avoid_: host, machine, node, agent (all banned by lever's `CONTEXT.md` for a device), server
(ambiguous — lever is also a server).

**Control session**:
The live connection between a Controller and a Target, carrying commands one way and events the other.
Its defining property is that it is **bounded in time by construction**: there is no queued-command
table behind it, because the owner's constraint is that the full capability ladder is available *only
while connected*. Authority expires with the connection rather than being revoked from a store.
_Avoid_: tunnel, relay session, channel (the last is what carries it, not what it is), remote session
(reads as a session running remotely, which is the opposite of the truth — the Session runs on the
Target).

**Presence lease**:
Lever's record that a Target is reachable, refreshed by heartbeat. **Online means "there is recent
evidence", never "proof of absence"** — a Target whose process died looks identical to one whose
battery ran out until the lease expires. The detection window is bounded and stated, not hoped for.
_Avoid_: online status, connected flag, last seen (that is the *other* field, and Tailscale splits
them for exactly this reason), heartbeat (that is the mechanism that refreshes it).

**Decision** (in the approval path):
A Controller's answer to a Permission prompt that was **raised on the Target**. The word is
deliberately narrow: a Controller sends *decisions*, and never anything that changes what the Target
would have asked about. See *Authority* for why this is a hard rule rather than a convention.
_Avoid_: approval (ambiguous between the prompt and the answer), grant, permission (the Target's
**Beyond-boundary policy** owns that word and a Controller must never reach it).

---

## The approach, and why

**Three tiers, in preference order.**

### 1. LAN-direct — opportunistic, never load-bearing

Two desktops on one subnet need no STUN, no TURN, no hole punching and **no lever in the data path at
all**: ICE ranks host candidates 126 against relay 0 (RFC 8445 §5.1.2.2), and there is no NAT to
traverse. iroh states the consequence plainly — "if two devices are on the same network, hole punching
isn't needed."

Addresses to use, in order: IPv4 RFC 1918 host candidates; IPv6 link-local `fe80::/10` (RFC 4291
§2.5.6 — routers must not forward it, which is a feature here); IPv6 ULA `fd00::/8` for a routed
single site. **Do not build on IPv4 link-local `169.254/16`** — RFC 3927 restricts it to where stable
addresses are unavailable.

The LAN path is an **optimisation that may silently not happen**, and the design must treat that as
normal rather than exceptional. Three independent silent failures compound on an ordinary home
network: IGMP snooping on consumer mesh hardware (a NETGEAR Orbi report captured **zero** of 31,463
multicast packets to 224.0.0.251), client/AP isolation on a guest SSID, and a different subnet. None
of them is detectable from the app.

### 2. Lever-relayed control messages — the load-bearing default

This is the tier the design is built around, and it is *not* a fallback. Two measured facts make it
the primary path:

- Conditional hole-punch success is **70% ± 7.1%** (arXiv:2604.12484, IMC 2026 — 4.4M attempts,
  85,000 networks, 167 countries).
- **~36% of peers never secure a relay reservation at all**, and without one a punch cannot even be
  *attempted*. The relay is the precondition, not the alternative.

Vendor figures of "90%+" (Tailscale's internal metric, iroh's repeated doc claim) have no published
methodology and are not planning numbers.

**Lever relays control messages, and explicitly does not relay bytes in v1.** This is the decision
that protects lever rather than a scope cut: `MaxConns = 10` (`internal/store/store.go:142-152`), so
any relay that holds a database connection per session caps lever at ten concurrent sessions
regardless of hardware. Control messages are small, sparse and orderable; streamed output is
continuous and backpressure-critical. The notification queue's existing rule is the precedent — never
hold a transaction or a pool slot across a slow operation
(`0009_notification_queue.sql:296-309`).

### 3. mDNS / lever-free discovery — **stubbed, not built**

Recorded as an owner decision (2026-12-16): *"we should probably have mDNS for people who don't want
to connect to lever… probably best to design around that and leave some stubs in."*

So the design **leaves a seam** rather than an implementation. What that means concretely:

- **Discovery is an interface with two declared implementors and one shipped.** The shipped one is
  lever-mediated (each Target advertises its addresses to lever; a Controller asks lever who is in
  the account and dials them). The declared-but-unbuilt one is local-link discovery. A planning
  session must not implement it, and must not make the shipped one's *shape* depend on the missing
  one.
- **The seam is drawn where the two genuinely differ: who vouches for an address.** lever vouches
  with an authenticated API call; local-link discovery cannot vouch for anything, because RFC 6763's
  records are unauthenticated by design and an IETF draft states the consequence for agent discovery
  outright — any host "can publish an agent service instance, including one that impersonates another
  agent… unauthenticated hints and cannot be treated as proof of an agent's identity."
  **Therefore: no code path may treat a discovered address as authoritative, on either implementor.**
  The address is a dialling hint; the *credential* is the authorisation. This is OpenClaw's rule
  ("TXT values as UX hints only") and Syncthing's (beacons from unknown devices are noted and
  ignored, then identity is confirmed by handshake).
- **The macOS cost is recorded so the stub is not built naively later.** Local Network privacy (macOS
  15 Sequoia) gates **all Bonjour operations** and **outbound** connects, but *not* an inbound TCP
  listener (TN3179). Denial has no detection API (FB8711182) and `NWConnection` surfaces it as
  `localNetworkDenied`, which "looks exactly the same as if the permission was not given." The system
  may **deny before the user answers**, so any implementation needs retry logic or it looks broken on
  first run. Grants are reported dropped by OS updates, and there is no reset path before macOS 27.2.
  **A future mDNS card inherits that list, and it is the reason this is a stub.**

---

## The channel

**SSE downstream, POST upstream. No new dependency.**

This is the single cheapest option available and it is the only one that keeps lever at its settled
**four** direct dependencies (`AGENTS.md:123-151` reserves a fifth as a board decision; River was
already refused on that ground, `0009_notification_queue.sql:29-39`). `net/http`'s `Flusher` plus
`Content-Type: text/event-stream` is ~50 lines of stdlib; commands ride ordinary POSTs.

Rejected alternatives, with the reason each loses:

| Option | Why not |
|---|---|
| `coder/websocket` | Fifth direct dep; actively maintained (v1.8.16, 2026-12-07) but adds a proxy contract lever cannot enforce — Upgrade headers, HTTP/1.1 upstream, and nginx's default `proxy_read_timeout: 60s` drops an idle connection every minute. Plus `http.Server.Shutdown` does not wait for hijacked connections, so graceful shutdown becomes hand-rolled. |
| `gorilla/websocket` | Fifth dep on a project archived in 2022 and revived by volunteers, with two historical advisories, and no context API. |
| `golang.org/x/net/websocket` | Deprecated; "does not implement ping/pong and chokes on them." |
| HTTP/2 CONNECT (RFC 8441) | **Not viable on lever's Go 1.27.4** — net/http disables extended CONNECT by default and it is GODEBUG-only until Go 1.28. |
| gRPC bidi streaming | protoc/codegen toolchain plus end-to-end HTTP/2 through every proxy hop. Most machinery for this problem. |
| Long-poll | Pure stdlib and never breaks, but per-message RTT. Keep it as the *degradation* mode of SSE, not the primary channel. |

**Three mechanical consequences to design around:**

1. **`WriteTimeout: 90s`** on the one `http.Server` (`internal/server/server.go:348-360`) cuts any
   response that outlives it. The file already anticipates this — "a later card that streams will
   want to set it per handler" (`:345-347`) — so this card is that card.
2. **Ordering across the two connections is ours.** A command POST and the event stream are separate
   TCP connections; nothing guarantees which arrives first. Commands therefore carry a client-issued
   id that the stream echoes, and a Controller must not infer ordering from arrival.
3. **`LEVER_SHUTDOWN_TIMEOUT` (default 10 s) bounds an open stream**, and after that systemd SIGKILLs.
  The notify worker already got bitten by this class of bug (`cmd/lever/notify_worker.go:352-361`),
  so the drain-on-the-way-out pattern with an explicit deadline is the precedent to copy.

**Heartbeat.** 30 s application-level beat, ≤45 s to declare a Target offline (MQTT's 1.5× rule).
**TCP keepalive is not the mechanism** — RFC 1122 §4.2.3.6 requires it default to off at an interval
"no less than two hours," and all three OSes implement that (Linux `tcp_keepalive_time=7200`, macOS
`keepidle=7200000`, Windows `KeepAliveTime` 2 h). It probes only idle connections and proves the
*kernel* is alive, not the application. Set Go's `Dialer.KeepAlive` as belt-and-braces; detect with
application beats.

**Last Will.** A Target declares, when it connects, what its disappearance means — offline, with a
reason. Lever applies it on beat expiry rather than guessing. This is MQTT's LWT and it is the
direct answer to "stale online state after an ungraceful disconnect," which is the failure mode a
`connected` boolean has.

**Rate bounding needs no new dependency.** `x/time`'s `rate.Limiter` is already lever's settled
vocabulary (`internal/ratelimit/limiter.go:145`), and `AllowN(t, n)`'s drop semantics fit "reject
excess commands." Two caveats: a token bucket bounds *rate*, not *outstanding commands* — that is an
ack-tracking field, ~20 lines of stdlib — and `Wait` is the wrong call; `Allow` plus explicit
rejection is the lever-shaped choice, which the existing `Decision{Allowed, RetryAfter}` already
encodes.

---

## Authority

**Evaluation stays on the Target. Always.** No product in the survey moves the gate, and this design
does not either. OpenClaw: "Exec approvals are **enforced locally on the execution host**." Codex:
"The sandboxing settings, security controls, and action approvals still apply to the connected
session."

What makes this cheap on the Archimedes side is that **ADR 0025 already built the seam**: the
Supervisor is "the response side of the permission/interactive gates (relays the user's answers back
over the protocol)," and the Worker sends `permission-request` / `interactive-request` over stdio
JSONL. **Remote approval is therefore the same relay with a different answer source, not a new
gate.** That is the single most useful thing found in this research, and it belongs to the companion
card to verify — but it means the desktop half is a plumbing change, not an architecture change.

Four rules, in the order they bind:

### R1 — A Controller sends decisions, never policy

**Hard rule, not a convention.** The sharpest documented attack in this evidence base is not prompt
injection; it is **policy drift**. A remote answer to a permission prompt carried a *deny-rule
deletion*, and the consequence is attribution loss: "the deletion leaves the same records as a local
edit by the operator, so Claude Code cannot tell who wrote a rule" (arXiv:2611.32195). CSA's
remediation is exactly this line — replace such relays with one that "sends decisions only" — and
its inventory found five of seventy surveyed relays forwarding remote-side deny-rule removals.

Concretely: the wire vocabulary of a control session contains **no** operation that writes a rule,
edits a **Beyond-boundary policy**, changes a **Trusted Space** flag, or alters an allowlist. Not
"restricted" — absent.

### R2 — A dropped connection is a deny

ACP v2's normative MUST, and the only normative rule in the entire evidence base:

> "An error response is not approval, and **neither is a connection that ends before the Client
> answers. The Agent MUST NOT treat either as approval.**"

This is what makes the owner's "only while connected" constraint mean something rather than being a
vibe. It converts a drop into a **deny**, which is fail-closed, and it is the reason lever does not
need to track in-flight work it cannot cancel.

**Recorded as a deliberate departure.** The strongest precedent argues the other way: OpenClaw states
"**Disconnecting the socket alone does not cancel an admitted request**… A verdict that already
committed remains recorded and settles its waiting action," and resolves in favour of durability.
This design chooses presence-bounded authority over durable authority, on the owner's instruction.
The cost is stated honestly: a Controller whose connection blinks after answering has answered
nothing, and must answer again.

### R3 — Only a human session may answer a Permission prompt

A device token proves a machine, not a person, and **lever has no way to tell them apart today** —
`auth.Device` carries `{ID, Name, Scope, UserID}` and nothing about who is holding it. So a device
Controller may send prompts and stream output, and may **not** answer a gate; anything requiring
approval escalates to a human's own surface.

This follows OpenClaw, which is blunt that a protocol role field "does not authenticate a human user…
**There is no peer command opt-in**" — and note that was a *reversal*, not an original design: commit
`a3a99cb` added an `allowCommands` opt-in for trusted peers and `1facc53` replaced it "following the
explicit maintainer decision that only users may issue commands."

It also has a lever-side consequence worth naming now rather than at implementation time: **this rule
is only enforceable if lever can distinguish the two Controller kinds on the wire**, which today it
cannot beyond "which middleware authenticated me." That is a scope-model question, and it is one of
the three board decisions below.

### R4 — Commands are at-most-once, keyed, and never auto-retried

Key every command with a client-issued id; record the key **before** dispatch; treat an
unacknowledged command as **unknown**, not failed; never auto-retry an irreversible one.

The alternatives are all worse: fire-and-forget cannot answer "did it happen?", which leaves the
audit trail unable to close its own loop; at-least-once without dedupe double-executes shell
commands. OpenClaw's `chat.send.idempotencyKey` is the shipping precedent (durable across restart,
conflict on same-key-different-content), with one caveat worth carrying forward: "A duplicate
acknowledgment confirms **acceptance, not successful completion**."

---

## Consent on the Target

**Off by default. Per-machine. Not forceable-on by a checked-in file.**

The asymmetry is Claude Code's and it is the right one: a project's `.claude/settings.json` is
**honoured for `false` and ignored for `true`** — "you can't use a checked-in file to turn on Remote
Control for everyone who opens the repository." A repo the Target has never seen therefore cannot
enrol it.

The reason to be strict here is not theoretical. Cursor ships RC on by default for non-Enterprise
individuals; Claude Code documents opt-in but users report it effectively on — "I never enabled the
feature, yet the session reports Remote Control as available. I did not choose this, and I would not
have" (anthropics/claude-code#90179) — and the compliance objection in that thread survives any
identity argument: "**Some environments prohibit remote control of developer workstations.** A
feature that is on unless discovered and disabled makes it difficult to enforce such policies." The
adjacent feature, Claude Dispatch, was criticised as a design flaw and **retired rather than fixed**.

Enrolment is a deliberate act on the Target, and revocation is immediate — which lever already has,
since verification is a fresh SQL read per request with no positive cache anywhere in the tree
(`internal/store/store_device_lookup.go:84`).

---

## Audit

Fields per NIST IR 8587 Table 6 — token type, issuer, scopes, client/user identifier or hash,
audience, and timestamped issuance/acceptance/rejection/revocation — plus the bastion precedent: who
requested, who approved, when it started, when it ended, which Target it reached.

**What is never logged**, following OpenClaw's ledger, which "stores identity, ordering, provenance,
action, status, and normalized outcome codes. It **never** stores prompts, message bodies, tool
arguments, tool results, attachments, filenames, URLs, command output, or raw error text." Retention
30 days, matching it.

**The cost, stated rather than hidden.** Metadata-only audit is a liability as well as a privacy
feature. Wayfindr names its own consequence — its approval queue holds arguments "in memory only…
never stored and never logged," so once an entry drops "the owner can see that an approval was asked
for, **not what it covered**." A trail that cannot say what was approved cannot answer "did the
attacker get to run `rm -rf`?" This design accepts that trade because the alternative is a log as
sensitive as the transcript, and lever's whole E2EE posture (ADR 0007 Decision 1: "the server holds
ciphertext and cannot read any of it") does not survive a plaintext command log.

---

## Boundaries and interfaces

**Two halves that cannot share a handler.** `internal/web` may import `internal/config` and
`internal/oidc` only — "web → store is forbidden" (`internal/web/device_lister.go:19-27`). So:

| Surface | Lives in | Authenticated by | Seams |
|---|---|---|---|
| Human Controller (browser) | `internal/web` | `RequireHumanSession` | Declared in `internal/web`, adapted in `cmd/lever` — the existing five-adapter pattern |
| Device Controller (Target/peer) | `internal/server` | `RequireDeviceToken` | `routeScopes` entry required, or the route answers 503 to everyone |

**Presence** is an in-memory lease registry, not a `connected` column. A Postgres `last_seen_at`
stamp is right as *bookkeeping* and wrong as the liveness mechanism — it "breaks the first time a
client disappears without disconnecting." Tailscale splits the pair (`Online *bool`, `LastSeen
*time.Time`) because they are different facts.

**Reconnect storms** are the Target's problem to solve, with capped exponential backoff and full
jitter. Lever should also shed deliberately, using the standard close vocabulary: 1012 Service
Restart (reconnect with a randomised 5–30 s delay) and 1013 Try Again Later.

**One cautionary case for two Targets behind one router:** five devices behind one office router all
using Tailscale's default UDP port stayed relayed for **27 of 29 days** — the gateway can only give
one of them a stable external port, and the failure is silent (peira.dev, 15 Oct 2026, n=1). If
Archimedes installs default to a fixed listen port, this reproduces. Worth a note to the companion
card.

---

## Open questions — what planning must decide

Three of these are **board decisions, not implementation ones**, and this design deliberately does
not resolve them. Each is a fork lever's own `AGENTS.md` reserves.

### 1. Reopen ADR 0005 — scope, and what a held connection means for revocation

A remote-control route is ADR 0005's **own stated reopening trigger**: "the first non-self-scoped
protected route, or `devices` gaining its first row, whichever comes first"
(`docs/decisions/0005-device-token-scope.md:197-203`). Every protected route in the tree is
self-scoped by construction today.

And a second scope value **cannot be issued**: `MintPairingCode(ctx, userID, deviceName)` has no scope
parameter (`internal/auth/service.go:135`), `store_pairing.go:79` hard-codes `defaultDeviceScope`, and
`0005_devices_scope.sql:50-51` pins the column default. So declaring a narrower scope on a route is
"a live lockout, invisible to the middleware's own tests" (`internal/server/scope_resolver.go:75-94`).
Widening means "a parameter on `MintPairingCode` and a column on the pairing codes table."

Two sub-questions planning must answer:
- Does a control route get its own scope value, and if so does R3 (human-only approval) become
  enforceable in the scope model rather than in middleware ordering?
- **What does `revoked_at` mean for an already-open control session?** lever's guarantee today is
  per-*request*: the next read fails. A held connection authenticated at T0 has no mechanism in the
  tree to notice a stamp at T1. Immediate cutoff on revoke is a done-when criterion on this card, so
  this must be answered — and ADR 0002's note that `LISTEN`/`NOTIFY` is per-session while `pgxpool`
  retires connections at `MaxConnLifetime: 1h` is the constraint that makes the naive answer wrong.

### 2. Amend ADR 0006 Decision 10 — the no-push-channel decision

"No push channel, and that is not a gap. Zero websocket or SSE anywhere in the tree"
(`docs/decisions/0006-settings-sync.md:137-142`), and ADR 0007 relied on it twice
(`0007-total-sync-e2ee.md:211-216`, `:467`). Accepted ADRs are history and are not edited, so this is
a **new ADR** that supersedes that decision for control sessions specifically.

The amendment should carry Decision 10's own reasoning forward rather than ignoring it: it argued
every surveyed system with a push channel *also* has a poll or relist fallback, because the channel's
history is bounded. That argument still holds — so the amendment should keep a **relist** primitive
(a plain GET returning current Target/session state) alongside the stream, and the stream should be
additive over it rather than a replacement.

### 3. Device identity — keypair or keyless

lever mints a 32-byte random token with no keypair (`internal/store/store_pairing.go:410-427`), and
ADR 0005 rejected sender-constraining on topology grounds ("there is no TLS topology of lever's own to
hang client certificates on," `0005-device-token-scope.md:120-132`).

**Over a relayed path lever can re-check every message. Over a direct peer path there is nothing to
sender-constrain *with*.** RFC 5128 §6.3 is the standing warning: "The client cannot protect itself
from this attack by authenticating its source IP address to the rendezvous server… **This appears to
be an inherent security weakness of the NAT paradigm.** The only defense… is for the client to
authenticate and potentially encrypt the actual content of its communication using appropriate
higher-level identities." RFC 8844 names the cost of the fix: peers must share the same view of
identities, which forbids a server that picks the peer.

If any LAN-direct path ships, this becomes the binding constraint on identity rather than a detail.
The generalisable mitigation from smaller projects is worth carrying regardless: **do not cache a
peer's authorisation after the first check** — re-validate per command, so rotation actually cuts
anyone off.

### 4. The desktop half — the companion card

This design assumes a Target that can be driven. **Nothing in the research establishes that an
Archimedes install can be driven at all**, and the assumption could invalidate the capability ladder
outright. The companion card must establish, before anything here is built:

- A lever client on the desktop side — pairing, device token, heartbeat. **None exists today.**
- Whether a remote driver can reach the Supervisor's session-control surface. The ADR 0025 seam
  ("the response side of the permission/interactive gates") is the candidate and is **unverified**.
- Whether R1 (decisions only, never policy) is enforceable there — i.e. whether the Supervisor's
  relay can be given a vocabulary that structurally excludes rule writes, or only one that is
  conventionally polite.
- The fixed-listen-port caution above.

---

## Next step

**Plan from this design in a session started from the card** — but the first task is not code, it is
the companion card's grounding, because decisions 1–3 above are cheap to make and expensive to
unmake if the Target turns out not to be drivable.

If the desktop half lands, the order the evidence implies is: **R1, R2 and R4 first** (they are
constraints on the wire vocabulary, and a vocabulary that ships without them cannot acquire them
later without a breaking change), then the ADR 0005 reopening, then the channel, then LAN-direct as
the last tier rather than the first.

Do not build the mDNS stub. It is a seam for a card that does not exist yet, and its macOS cost list
is recorded above so that card starts from the evidence rather than from surprise.