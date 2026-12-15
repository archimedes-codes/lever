---
status: current
last-verified: 2026-12-16
verified-by: web research — 60+ sources, 2026-12-16; local grounding at f8bda3f
task: tsk_6976abdc-1af5-4d5f-bc1d-d1f8a2b416b1
---

# Remote control: topology, authorization, and the four decisions this card forces

## The settled question

Can a human — or another Archimedes install — see which of a user's paired devices are online and
drive a live agent session on one of them, and if so over what path, under what authority, and with
what on the target machine? Scope is the **full capability ladder** (presence, answering pending
questions, sending prompts, starting/stopping sessions, streaming live output), gated on an **active
connection to the target**; the owner's stated preference is **real peer-to-peer so archimedes-to-
archimedes can happen on the local network**, with routing through lever deferred.

## Executive summary

1. **No shipping product does this.** Every remote-control feature surveyed — Claude Code Remote
   Control, GitHub Copilot CLI remote control, Cursor Remote Control, Codex remote connections,
   Devin Local Hands — is human→own-machine or human→cloud-session. Not one lets install A drive a
   live session on install B over a LAN. The nearest precedents are read-only (OpenClaw's Session
   Share, explicitly "no steering or other mutation operation") or SSH. This card is not
   extending a pattern; it is picking one apart from four adjacent ones.

2. **The owner's P2P-first preference is right for the data path and unsupported as a discovery
   path.** On one LAN two desktops need no STUN, no TURN and no lever in the path at all — ICE
   ranks host candidates highest by construction (RFC 8445 §5.1.2.2, preference 126 vs relay 0),
   and hole punching is *irrelevant* on a LAN because there is no NAT to traverse. But discovery is
   where P2P-first falls apart: mDNS is unauthenticated by design, is blocked by IGMP snooping on
   consumer mesh hardware, is off by default in systemd-resolved, and on macOS 15 is gated by a
   Local Network permission that is **indistinguishable from a network fault to the app** and is
   silently dropped by OS updates. **Discovery must come from lever; the LAN fast path should be
   opportunistic and never gate anything.**

3. **A relay is not optional, and the economics invert lever's usual reasoning.** The most recent
   measured number is 70% ± 7.1% conditional hole-punch success (IMC 2026, 4.4M attempts), but
   ~36% of peers never secure a relay reservation at all — so the relay is the *precondition* for
   the punch, not the fallback. That said, lever relaying **control messages** is cheap and relaying
   **bytes** makes it a capacity component. This matters because lever's constraint is not CPU, it
   is `MaxConns = 10` (`internal/store/store.go:142-152`): a relay that holds a database connection
   per session caps lever at ten concurrent sessions regardless of hardware.

4. **Three of lever's own settled decisions are load-bearing obstacles, and they are board
   decisions, not implementation ones.** ADR 0006 Decision 10 says "no push channel, and that is not
   a gap" and ADR 0007 relied on it. ADR 0005 names as its own reopening trigger "the first
   non-self-scoped protected route" — which a remote-control route *is by definition*. And a second
   scope value cannot be *issued* today: the mint path has no scope parameter, so declaring one on a
   route is a live lockout. The saving grace is that **SSE + POST needs no new dependency** — the
   fifth-dependency question only arises if the channel is WebSocket.

5. **Every product keeps the approval *evaluation* on the target and forwards only the *decision*.**
   None moves the gate. Three refuse remote answers outright — Devin ("A browser cannot run tools on
   your machine"), OpenClaw's A2A plugin (peers "cannot change session settings or resolve
   approvals… There is no peer command opt-in"), and Wayfindr (loopback-only answer channel). The
   sharpest documented attack is not injection but **policy drift**: a remote answer carrying a deny
   -rule deletion, which "leaves the same records as a local edit by the operator, so Claude Code
   cannot tell who wrote a rule."

6. **"Only while connected" has no precedent, and the strongest one argues against it.** No product
   stops in-flight work when a remote disconnects. OpenClaw is explicit that "disconnecting the
   socket alone does not cancel an admitted request" and resolves in favour of durability. The one
   *normative* rule available is ACP's: a connection that ends before the answer **is not approval**.
   Adopting it makes the owner's constraint fail-closed and is the single highest-value line in this
   report.

7. **A stolen device token cannot bound the damage today, and remote control is the first route that
   makes that matter.** ADR 0005 rejected sender-constraining on topology grounds, but lever mints a
   32-byte random token with no keypair (`internal/store/store_pairing.go:410-427`). Over a direct
   peer path there is nothing to sender-constrain *with*. This is the one place where the P2P
   preference and lever's existing credential model actually conflict.

---

## Findings

### Q1. What do comparable systems do, and is there a precedent for install-to-install?

**There is no archimedes-to-archimedes precedent.** The four shapes that exist:

| Shape | Products | Coordinator always in path |
|---|---|---|
| Human → own machine, via cloud | Claude Code RC, Copilot CLI RC, Cursor RC, Codex remote | Yes |
| Human → cloud session | Copilot cloud agent, Devin, Cursor Cloud Agents | Yes (it *is* the session) |
| Cloud session → own machine | Devin Local Hands | Yes |
| Agent → agent | A2A protocol | **No** — direct HTTP, no coordinator |

Claude Code RC is the closest on capability and the furthest on topology: "Your local Claude Code
session makes **outbound HTTPS requests only and never opens inbound ports**… registers with the
Anthropic API and **polls for work**," and while connected the transcript "is stored on Anthropic
servers" (https://code.claude.com/docs/en/remote-control). No mDNS, no LAN bind, no peer addressing.
Cross-*session* messaging on one machine uses a per-session Unix socket — the only "local" transport
in the feature (https://code.claude.com/docs/en/cross-session-messaging).

Copilot CLI is the cleanest documented relay loop and worth quoting because it is exactly lever's
shape minus the P2P: "Session events… are sent from your local machine to GitHub.com. **Remote
commands are polled by Copilot CLI from GitHub.com and injected into your local session.**" Note the
direction — the CLI polls, it does not hold a socket
(https://docs.github.com/en/copilot/concepts/agent-capabilities/agent-powered-workflows-and-operations/about-remote-control).

**OpenClaw is the one product with a documented LAN-direct path**, and it is the pattern to borrow
from — with one important negative finding. Its discovery is mDNS (`_openclaw-gw._tcp`, with TXT
keys carrying `lanHost`, `gatewayPort`, `gatewayTlsSha256`) and it is explicitly *not* trust:
"Bonjour/mDNS TXT records are unauthenticated. Clients must treat TXT values as UX hints only… A
TXT-advertised TLS fingerprint must not override a previously stored pin"
(https://docs.openclaw.ai/gateway/discovery). Its auth on the direct path is a shared secret **plus
a device keypair signing a server-issued nonce challenge**, and — the line that matters most for
lever — "**Same-host tailnet or LAN connects are still treated as remote for pairing and require
approval**" (https://docs.openclaw.ai/gateway/protocol/auth).

The negative finding: **OpenClaw's maintainers have repeatedly declined gateway federation.** The
role set is closed to `operator` and `node`; a proposed `role: "gateway"` "is not implemented"
(github.com/openclaw/openclaw#46724, citing `src/gateway/role-policy.ts`); cross-gateway federation
#87733 was **closed as not planned**; and #43605 states that "the only working cross-gateway
communication method is SSH." So the strongest LAN-direct precedent deliberately stops at the
machine boundary.

**Two specs are better templates than any product.** The **Agent Host Protocol** models
lever's five verbs almost exactly: a `SessionStatus` bitset including `InputNeeded = (1<<3)|(1<<4)`
described as "a turn is in progress but blocked waiting for user input or tool confirmation";
`SessionInputRequestKind.ToolConfirmation` ("a tool call awaiting parameter- or result-
confirmation"); and `SessionState.inputNeeded` aggregated "so a client can discover and answer it
from the session channel alone, without subscribing to individual chats"
(https://microsoft.github.io/agent-host-protocol/reference/session.html). Its hosting story is
lever's shape in one paragraph: bind a token-authenticated listener on the LAN **and/or** register
with a cloud relay, publish a catalog of live and dormant sessions, "No listener is implicit,"
"Direct listeners always require sealed, connection-bound authentication"
(https://github.com/microsoft/copilot-sdk/blob/main/docs/runtime-supervised-host.md).

**ACP** supplies the normative rule for pending approvals (see Q4). **A2A** is the outlier and the
warning: its `TASK_STATE_AUTH_REQUIRED` *delegates* the approval outward to the client, and there is
no spec construct for "the approval stays on the target"
(https://a2a-protocol.org/latest/specification/).

### Q2. Does P2P-first work, and what does it cost?

**On a LAN it works trivially and needs nothing.** Two desktops on the same subnet need no STUN, no
TURN, no hole punching. RFC 8445 §5.1 says an agent SHOULD obtain a candidate on each address the
host has, and §5.1.2.2 ranks `host 126 > prflx 110 > srflx 100 > relay 0` — host↔host wins by
construction. iroh states it plainly: "If two devices are on the same network, hole punching isn't
needed — each side just needs to learn the other's local address" (https://docs.iroh.computer/what-is-
iroh). Addresses to use: IPv4 RFC 1918 host candidates, IPv6 link-local `fe80::/10` (RFC 4291
§2.5.6 — routers must not forward it), and IPv6 ULA `fd00::/8` for routed-within-site. Do **not**
build on IPv4 link-local `169.254/16`: RFC 3927 restricts it to "where stable, routable addresses
are not available."

**Off the LAN, the measured number is 70%, not 90%.** Trautwein et al., "Large-Scale Measurement of
NAT Traversal for the Decentralized Web: A Case Study of DCUtR in IPFS," arXiv:2604.12484, accepted
to ACM IMC 2026: **4.4 million traversal attempts, 85,000+ networks, 167 countries; conditional
hole-punch success 70% ± 7.1%**; **97.6% of successes establish on the first attempt**; and TCP and
QUIC are statistically indistinguishable, empirically refuting "UDP is inherently better" *when the
punch is RTT-synchronised through a relay*. The vendor figures circulating instead — Tailscale's
"well north of 90%" and iroh's "roughly 9 out of 10" — are internal metrics with no published
methodology (see Unresolved Contradictions).

**The relay is the precondition, not the fallback.** ~36% of DCUtR-advertising NAT'd peers never
secure a relay reservation at all, and without one the punch cannot even be attempted. Per-NAT-class
(port-restricted cone 82.9%, symmetric ~40% and the report's own authors doubt those successes):
probe-lab/dcutr-project final report, May 2026 — **[C], not peer-reviewed**, but it reproduces the
IMC aggregate and describes its methodology.

**The widely-quoted "22% need a relay" family is 9–11 years old and browser-only.** 22% (callstats,
Jan 2015–Feb 2016), 24% (Twilio Signal, May 2016), 17.7% of P2P calls (Hancke/appear.in, 10M records,
Aug 2017). A 2026 writeup states the gap directly: the dataset is "a decade old… No comparable
public dataset has been published since, which means every current-sounding figure is an
extrapolation."

**LAN discovery is where P2P-first is unsupported.** Four independent blockers, none of them
exotic:

- **Unauthenticated by design.** RFC 6763's Security Considerations add nothing over DNS and point
  at DNSSEC, which has no on-link deployment. An IETF draft states the consequence for agent
  discovery outright: "any host can publish an agent service instance, including one that
  impersonates another agent… unauthenticated hints and cannot be treated as proof of an agent's
  identity" (draft-jakab-dawn-agent-discovery-mdns). RFC 8882 exists because DNS-SD leaks to
  "anybody passively listening."
- **Consumer multicast is broken.** A NETGEAR Orbi report: "Wi-Fi clients receive no inbound
  multicast addressed to 224.0.0.251… zero packets captured, out of 31463 received by the filter,"
  against RFC 4541 §2.1.2 which says that range "isn't supposed to be filterable." TP-Link Deco and
  UniFi "Multicast & Broadcast Control" reproduce it. **No study measures how often client/AP
  isolation is enabled** — that base rate does not exist.
- **Linux has no default.** mDNS "will only be activated… if the configuration for the currently
  active network manager enables mDNS," and `MulticastDNS=` defaults to disabled. Debian Trixie
  ships a drop-in that globally disables it in systemd-resolved (Debian bug #1091864).
- **macOS 15's Local Network permission is a support cliff.** It landed in macOS 15 Sequoia
  (iOS 14 in 2020). It gates **all Bonjour operations** and **outbound** connects, but *not* an
  inbound TCP listener (TN3179's table). Denial is undetectable as such — "There's no general API
  that returns whether the current process has local network access (FB8711182)" — and
  `NWConnection` surfaces it as `localNetworkDenied`, which "looks exactly the same as if the
  permission was not given." Worse: the system "may deny the operation immediately, **before the
  user has responded**," so a raw-socket app with no retry logic looks broken on first run. And
  reports across 15.0/15.1/15.2 describe grants silently ignored after reboot and **all grants
  removed by an OS update**. There is no reset path before macOS 27.2 (FB14944392).

**Verdict.** The owner's instinct is right about the *path* and wrong about the *introduction*. The
defensible shape is lever-mediated discovery + server-issued short-lived credentials, with LAN-direct
as an opportunistic fast path that is attempted in parallel and never gates. Tailscale's own ordering
is the precedent: "A connection does not wait for the punch to succeed or fail. It starts on DERP so
that packets flow immediately, while path discovery runs in parallel."

### Q3. Where does it live in lever, and what does that cost?

Grounded at `f8bda3f`. Four levers already exist:

1. **Bearer token → one SQL read → `(deviceID, name, scope, ownerUserID)` on the context**
   (`internal/auth/pairing.go:266-342`, `internal/store/store_device_lookup.go:84`). Verification is
   a fresh `SELECT … WHERE token_hash = $1 AND revoked_at IS NULL` per request with **no positive
   cache anywhere in the tree** — so "immediate cutoff on revoke" is already true for HTTP.
2. **The owner-scoped SQL predicate rule** — `AND user_id = $n` first in the statement, with "not
   yours" collapsed into "not found" (`internal/store/store_users.go:263-277`, cited from nine
   files). There is no helper function; the rule is applied per statement by convention.
3. **A durable outbox + lease + single-worker + retention machine** (`0009_notification_queue.sql`,
   `internal/store/store_notify_queue.go:131-145`, `cmd/lever/notify_worker.go:232-392`) — the shape
   a command path would reuse, including its rule that the claim commits *before* the send.
4. **A signed-in browser front door with a devices page** (`internal/web/routes.go:276-353`,
   `internal/web/handlers_devices.go:46-78`).

**And four obstacles, in order of how much they hurt:**

- **ADR 0006 Decision 10 already decided against a push channel**, and ADR 0007 relied on it twice:
  "No push channel, and that is not a gap. Zero websocket or SSE anywhere in the tree"
  (`docs/decisions/0006-settings-sync.md:137-142`; `0007-total-sync-e2ee.md:211-216`, `:467`).
  Accepted ADRs are history and are not edited — contradicting it is a **new ADR**.
- **A remote-control route is ADR 0005's own reopening trigger**: "the first non-self-scoped
  protected route, or `devices` gaining its first row, whichever comes first"
  (`docs/decisions/0005-device-token-scope.md:197-203`). Every existing protected route is
  self-scoped by construction.
- **A second scope value cannot be issued.** `MintPairingCode(ctx, userID, deviceName)` has no scope
  parameter (`internal/auth/service.go:135`); `store_pairing.go:79` hard-codes `defaultDeviceScope`;
  `0005_devices_scope.sql:50-51` pins the column default. So "declaring a narrower scope on a route
  would make `DELETE /v1/devices/current` answer 403 for every real caller — a **live lockout**"
  (`internal/server/scope_resolver.go:75-94`). Widening means "a parameter on `MintPairingCode` and a
  column on the pairing codes table."
- **`MaxConns = 10`** (`internal/store/store.go:142-152`), with `statement_timeout` as "the ONLY
  BOUND ON A STALLED QUERY." A long-lived connection that holds a pool slot caps lever at ten
  sessions. The notification queue's own rule is the precedent to follow: never hold a transaction
  across a slow operation (`0009_notification_queue.sql:296-309`).

**Three mechanical facts that shape any transport:**

- **`WriteTimeout: 90s` on the one `http.Server`** (`internal/server/server.go:348-360`), and the
  file already anticipates this: "There is no `WriteTimeout` ceiling tight enough to be interesting
  yet — a later card that streams will want to set it per handler" (`:345-347`). Graceful shutdown
  is bounded by `LEVER_SHUTDOWN_TIMEOUT` (default 10 s), and `http.Server.Shutdown` **will not wait
  for hijacked connections** — so a WebSocket design must track and drain its own.
- **`internal/web` may import `internal/config` and `internal/oidc` only** (`AGENTS.md:17-19`,
  `ARCHITECTURE.md:51-53`). The website cannot import `store` or `auth` — "web → store is forbidden"
  (`internal/web/device_lister.go:19-27`). So a browser-driven control surface and a device-driven
  one **cannot share a handler**; each side needs its own seam, adapted in `cmd/lever`.
- **Direct dependencies are four** and "a FIFTH direct dependency is a board decision, not an
  implementation one" (`AGENTS.md:123-151`). River was already refused on exactly this ground
  (`0009_notification_queue.sql:29-39`).

**The dependency question dissolves if the channel is SSE + POST.** `net/http`'s `Flusher` plus
`Content-Type: text/event-stream` is ~50 lines of stdlib; commands ride ordinary POSTs. There is no
stdlib WebSocket, and the realistic libraries each cost something: `coder/websocket` is actively
maintained (v1.8.16, 2026-12-07, zero transitive deps) but is a fifth dep plus a proxy contract
(Upgrade headers, HTTP/1.1 upstream, and nginx's default `proxy_read_timeout: 60s` which will drop
an idle connection every minute unless the operator raises it). `gorilla/websocket` was archived in
2022 and revived by volunteers, with two historical advisories. `golang.org/x/net/websocket` is
deprecated and "does not implement ping/pong and chokes on them." HTTP/2 CONNECT (RFC 8441) is
**not viable on lever's Go 1.27.4** — net/http disables extended CONNECT by default and it is
GODEBUG-only until Go 1.28.

**One place the existing footprint is exactly right:** per-device command rate bounds need no new
dependency. `x/time` is already there for `rate.Limiter` (`internal/ratelimit/limiter.go:145`), and
`AllowN(t, n)`'s drop semantics fit "reject excess commands." Two caveats: a token bucket bounds
*rate*, not *outstanding commands* (that is a semaphore or an ack field, ~20 lines of stdlib), and
`Wait` is the wrong call — `Allow` plus an explicit rejection is the lever-shaped choice, which the
existing `Decision{Allowed, RetryAfter}` already encodes.

**Presence.** Every source converges on one principle: **model liveness as a lease refreshed by
heartbeats, never on the disconnect event.** A `connected` boolean "breaks the first time a client
disappears without disconnecting." Tailscale's own data model splits it into two fields — `Online
*bool` and `LastSeen *time.Time`, with LastSeen "not updated when Online is true"
(`tailscale/tailcfg/tailcfg.go`). Detection latency is bounded and must be stated: MQTT's rule is
1.5× the keepalive interval, so a 30 s beat detects a dead peer in ≤45 s. **TCP keepalive is useless
here** — RFC 1122 §4.2.3.6 requires it default to off with an interval "no less than two hours,"
which all three OSes implement (Linux `tcp_keepalive_time=7200`, macOS `keepidle=7200000`, Windows
`KeepAliveTime` 2 h); it only probes idle connections, and it proves the *kernel* is alive, not the
peer's application. Application ping/pong is the mechanism. MQTT's **Last Will** is the right
vocabulary for the ungraceful case: the device declares in advance what its disappearance means, so
lever never guesses.

**The cautionary case for two machines behind one router:** five devices behind one office router all
using Tailscale's default UDP port fell back to relay for **27 of 29 days** — the gateway can only
give one of them a stable external port, and the failure is silent (Josh Hall, peira.dev, 15 Oct
2026, n=1). If Archimedes installs default to a fixed listen port, this reproduces.

### Q4. Safety, consent, and the "only while connected" constraint

**Approval evaluation stays on the target in every product surveyed — no exceptions.** OpenClaw:
"Exec approvals are **enforced locally on the execution host**." Codex: "The sandboxing settings,
security controls, and action approvals still apply to the connected session." Cursor's Run Modes are
configured in the desktop app. What round-trips is the *decision*, and the target's local UI still
holds it: Copilot CLI — "Both the local terminal and the remote interface are active at the same
time… Copilot CLI uses **the first response it receives**."

**Three refuse a remote answer, and the reasons are worth quoting.** Devin: "The card has no Approve
button in the browser — **A browser cannot run tools on your machine**," with the pairing code going
only to the session owner, single-use, 10-minute expiry, and connecting flipping the session private
"so other people in your organization cannot steer a session that can run commands on your computer."
OpenClaw's A2A plugin is the sharpest and distinguishes *human*-remote from *agent*-remote: peers
"cannot change session settings or resolve approvals. **This also applies when the peer sets the
protocol message role to `ROLE_USER`: that field does not authenticate a human user… There is no peer
command opt-in.**" That was a *reversal*, not an original design — commit `a3a99cb` added an
`allowCommands` opt-in for trusted peers, and `1facc53` replaced it "following the explicit
maintainer decision that only users may issue commands."

**The sharpest documented attack is policy drift, not injection.** A remote answer to a permission
prompt carried a rule deletion: "the right to answer a prompt has become the right to administer the
policy. Worse, the deletion leaves the same records as a local edit by the operator, so Claude Code
cannot tell who wrote a rule" (arXiv:2611.32195). CSA's inventory of surveyed relays found five of
seventy forward remote-side deny-rule removals, and its remediation is "any relay that forwards rule
updates written on the remote side should be disabled or replaced with one that **sends decisions
only**."

**On the injection side, the escalation is real but bounded.** Anthropic's own auto-mode analysis
concedes the classifier "finds approval-shaped evidence and stops short of checking whether it's
consent for the blast radius of the action." Microsoft's lab steered a Copilot CLI session remotely
after a phished device-code approval and frames it as "misuse of an authorized remote-session
capability working as designed" — explicitly "not attacks we have observed in the wild." The
strongest version needs no injection at all: in ThisBash, a browser-extension script in the user's
own authenticated tab drove the desktop agent and clicked "Allow" ~once per second, and CSA notes
"the attack does not depend on a prompt injection in the classic sense… the agent receives no signal
that distinguishes the attacker from the account holder."

**Default-on is a live controversy, not a settled question.** Cursor ships RC "on by default for
everyone except Enterprise organizations." Claude Code documents opt-in but users report it
effectively on — "I never enabled the feature, yet the session reports Remote Control as available. I
did not choose this, and I would not have" (#90179) — and the compliance objection in that thread
survives any identity argument: "**Some environments prohibit remote control of developer
workstations.** A feature that is on unless discovered and disabled makes it difficult to enforce
such policies." Anthropic's mitigation is *identity freshness*, not consent: Trusted Devices requires
an enrolled device plus a sign-in "no more than 18 hours old," refreshed with a biometric step-up.
Claude Dispatch — the adjacent feature — was criticised as a design flaw and **retired rather than
fixed**.

**"Only while connected" has no precedent, and the tension is explicit.** No product stops in-flight
work on disconnect. OpenClaw is the clearest statement of the opposite choice: "**Disconnecting the
socket alone does not cancel an admitted request**… A verdict that already committed remains
recorded and settles its waiting action," and requests "bound to an agent run or an execution
approval are not deferred to a later pull." So the owner's constraint chooses *against* the strongest
precedent in the set — but ACP supplies the one normative rule that makes it coherent:

> "An error response is not approval, and **neither is a connection that ends before the Client
> answers. The Agent MUST NOT treat either as approval.**" — ACP v2 schema

That is a MUST, it is the only one in this evidence base, and adopting it converts a drop into a
**deny** — which is the fail-closed direction and the only reading of "only while connected" that
does not require lever to track in-flight work it cannot cancel.

**On command semantics**, the evidence supports at-most-once with an idempotency key, not
fire-and-forget: key every command, record the key *before* dispatch, treat an unacknowledged command
as **unknown** rather than failed, and never auto-retry an irreversible one. OpenClaw's
`chat.send.idempotencyKey` is the shipping precedent (durable across restart, conflict on
same-key-different-content), with one caveat worth carrying: "A duplicate acknowledgment confirms
**acceptance, not successful completion**."

**Audit.** The field list is settled by NIST IR 8587 Table 6 — "token type, issuer, scopes, client or
user (identifier or hash), audience, and timestamped issuance, refresh, acceptance or rejection and
revocation events" — and by the bastion precedent: "who requested access, who approved it, when the
session started, when it ended, and which server they reached." The privacy line is clearest in
OpenClaw's audit ledger, which "stores identity, ordering, provenance, action, status, and normalized
outcome codes. It **never** stores prompts, message bodies, tool arguments, tool results,
attachments, filenames, URLs, command output, or raw error text," retained 30 days (verified twice:
`approval.history` and the audit ledger). Devin's compromise logs `program` — "the program name only,
never arguments." The cost of metadata-only is stated by the products that chose it: Wayfindr's
approval queue holds arguments "in memory only… The arguments are never stored and never logged," so
"once the queue has dropped an entry, the owner can see that an approval was asked for, **not what it
covered**."

**Live streaming is the one place this collides head-on with lever's own guarantees.** ADR 0007
Decision 1 is "The server holds ciphertext and cannot read any of it," and its website rule is that
a browser "may reset it, and must never render, log, or export the document itself"
(`0006-settings-sync.md:162-164`). A live agent-output stream is the opposite shape: plaintext
transcript content in motion. **VS Code Live Share is the model case** and it is directly reusable:
"Live Share attempts P2P first and falls back to a cloud relay, and in both connection types all data
transmitted between peers is **end-to-end encrypted using the SSH protocol**… Live Share doesn't
depend on the cloud relay service for security. Even if the relay was compromised, it could not
decrypt any of the Live Share communication" — with the service's role "limited to user
authentication and session discovery," keys in memory only, "never written to disk or sent to any
service" (https://aka.ms/vsls-security). Matrix/Megolm is the counter-example showing what
E2EE-relay does *not* buy: the homeserver "cannot read the message content. It can still see
metadata," and Megolm has no backward secrecy and requires the application to filter replays by
ratchet index.

### Q5. Identity on a direct path — the one genuine conflict with lever's credential model

RFC 8844 (Proposed Standard, Jan 2021) describes exactly the structure a fingerprint-paired peer
path has: identity bound to a session via certificate fingerprints, where "this binding is not
integrity protected and is therefore vulnerable to an identity misbinding attack… where the attacker
binds their identity to the fingerprint of another entity." The RFC is honest that the attacks are
"difficult to mount" and "likely infeasible in existing deployments due to the narrow preconditions,"
and its mitigation is structural rather than stronger pinning: put the identity **under the handshake
MAC**. The cost it names is the one that matters here — the mechanisms "will prevent the use of 3PCC
if peers have different views of the involved identities," i.e. **the fix forbids a server that picks
the peer.**

And lever has no keypair to put under a MAC. A device token is 32 random bytes from
`store.mintDeviceToken` (`internal/store/store_pairing.go:410-427`); ADR 0005 rejected
sender-constraining on topology grounds ("there is no TLS topology of lever's own to hang client
certificates on," `0005-device-token-scope.md:120-132`). Over a relayed path lever can re-check every
message; over a direct path there is nothing to sender-constrain *with*, and RFC 5128 §6.3's
conclusion is the standing warning: "The client cannot protect itself from this attack by
authenticating its source IP address to the rendezvous server… **This appears to be an inherent
security weakness of the NAT paradigm.** The only defense… is for the client to authenticate and
potentially encrypt the actual content of its communication using appropriate higher-level
identities."

The generalisable mitigation from the smaller projects is worth naming: **do not cache a peer's
authorisation after the first check.** PHEUN re-checks "on every inbound — there is no
accepted-contact short-circuit… Re-checking means a rotation cuts off everyone holding the old code,
friends included — which is exactly what makes rotation a remedy rather than a gesture."

---

## Evidence

| Claim | Source | Credibility | Caveat |
|---|---|---|---|
| Hole-punch success 70% ± 7.1%; 97.6% first-attempt; TCP ≈ QUIC | arXiv:2604.12484, IMC 2026 | **Peer-reviewed**, 4.4M attempts | Conditional on relay reservation + address discovery succeeding first |
| ~36% of peers never get a relay reservation | probe-lab/dcutr-project, May 2026 | **[C]** GitHub report | Reproduces the IMC aggregate; methodology described |
| "22% need a relay" | callstats 2015–16 | Measured | **9–11 years old, browser-only**; no successor dataset exists |
| Tailscale "well north of 90%" direct | tailscale.com blog | **[C]** internal metric | No methodology published; 2020 version was an engineer's estimate |
| iroh "roughly 9 out of 10" | docs.iroh.computer | **[C]** vendor | Repeated verbatim across four pages, no dataset |
| mDNS is unauthenticated; hints ≠ identity | RFC 6763; draft-jakab-dawn-agent-discovery-mdns | Normative / I-D | Draft is individual-submission |
| macOS Local Network denial is indistinguishable from a network fault | Apple TN3179; FB8711182 | **Official** | Grants dropped by OS updates: forum reports, not Apple-documented |
| RFC 8844 unknown-key-share; fix forbids server-selected peers | RFC 8844 | **Proposed Standard** | Its own §2.1 argues preconditions are rare |
| ACP: an ended connection is not approval | agentclientprotocol.com v2 schema | **Normative (MUST)** | Applies to *pending* decisions, not in-flight work |
| OpenClaw approvals enforced on the execution host | docs.openclaw.ai/tools/exec-approvals | Official docs | — |
| OpenClaw peer commands / approval resolution refused | docs.openclaw.ai/channels/a2a | Official docs | This is OpenClaw's plugin, **not** the A2A spec |
| Policy-drift attack: remote answer carries a rule deletion | arXiv:2611.32195 | Preprint | CSA corroborates 5/70 relays |
| Audit ledger never stores prompts/arguments; 30-day retention | docs.openclaw.ai/gateway/audit | Official docs | Verified twice, independently |
| Live Share is E2EE in both P2P and relay modes | aka.ms/vsls-security | **Official** | — |
| No positive cache of device verification in lever | ADR 0002:48-59, ADR 0005:116-119; `store_device_lookup.go:84` | **Repo, verified** | Per-request SQL read; revoke is already immediate for HTTP |
| A second scope value cannot be issued | `internal/auth/service.go:135`; `scope_resolver.go:75-94` | **Repo, verified** | Declaring one today is a live lockout |
| `MaxConns = 10` | `internal/store/store.go:142-152` | **Repo, verified** | The binding constraint on any relay |

## Unresolved contradictions

### 1. Vendor direct-connection rates vs the peer-reviewed number
**A:** Tailscale — "success rates for direct NAT traversal well north of 90%." iroh — "roughly 9 out
of 10 network configurations allow a direct connection."
**B:** IMC 2026, 4.4M attempts — 70% ± 7.1% conditional.
**Analysis:** Not a factual conflict but a *population* conflict, and the resolution favours B for
planning. A and B measure different things on different populations: Tailscale's is an internal
metric with no published methodology (its 2020 predecessor was explicitly an engineer's estimate),
iroh's is a vendor claim repeated verbatim across four doc pages, while B is peer-reviewed with a
stated methodology. Neither describes lever's population — a desktop-agent pair, between browser
WebRTC and libp2p DHT nodes. **Impact:** plan against 70%, not 90%; instrument the *selected*
candidate pair per session on day one rather than trusting any vendor figure.

### 2. Cursor's own documentation contradicts its changelog
**A (docs):** "The agent loop moves to the cloud while its tools keep running on your machine."
**B (changelog):** "Remote control **doesn't move your agents anywhere**. It keeps running on your
computer, and the app connects to it."
Both agree tool calls run locally, so the capability set is unaffected — but the *trust* story differs
completely (does transcript content leave the machine?). **Analysis:** unresolved from official
sources; only third-party commentary notes the conflict. **Impact:** low for lever — Cursor is not a
topology precedent — but it is a warning that this product category's docs are not reliable as
specifications.

### 3. OpenClaw's gateway federation: declined, or deferred?
**A:** #46724 closed as duplicate; #87733 closed as **not planned**; `role: "gateway"` "is not
implemented."
**B:** #43605 remains open, and the Session Share plugin shows cross-machine paths *are* being built
— read-only.
**Analysis:** The maintainers have declined *symmetric* federation while shipping *asymmetric*
read-only sharing. Whether a `role: "gateway"` ever lands is genuinely unknown. **Impact:** medium —
it means lever cannot cite OpenClaw as validation for install-to-install control, only for the
discovery/auth/pairing mechanics around it.

## Gaps

- **No measured LAN-discovery success rate exists for desktop fleets.** The IoT surveys
  (Accenture 2016: 64% report setup challenges) measure user-reported difficulty, not protocol
  outcomes. This is the biggest gap for the owner's actual decision and **it is not closable from
  public sources** — it needs telemetry from a pilot fleet.
- **No measurement of how often Wi-Fi client/AP isolation is enabled.** No RFC, no study. It is a
  hard silent failure for the LAN case, so the product needs a detection-and-explain path because no
  source will give the base rate.
- **No post-2017 public measurement of relay share**, and none for a desktop-agent workload shape
  (bursty small control messages + occasional large transfers + long idle). Published capacity models
  are all WebRTC media. **Measure lever's own protocol before committing to a direct/relay ratio.**
- **Whether the Archimedes desktop side can host any of this at all is unverified.** This report
  grounds lever only. The peer is `/home/daniel/Coding/Archimedes/archimedes` — Tauri 2 + Rust, with
  a Supervisor/Worker split, per-call permission gates and ACP external harnesses — and no angle
  established whether a remote command can reach its session-control surface, or whether ADR 0025's
  Supervisor-owns-everything model even permits an inbound driver. **That is the next thing to find
  out**, and it could invalidate the capability ladder outright.
- **RFC 8844's likelihood claim conflicts with its use as a design constraint.** Its §2.1 argues the
  preconditions are narrow; this report cites it for the *shape* of the mistake and the *cost* of the
  fix (no server-selected peers), not for attack probability. Do not read it as "UKS will bite us."
- **Claude Code's RC credential model is described, not verified** — "multiple short-lived
  credentials, each scoped to a single purpose," with none named. Whether the inbound-command
  credential is per-session or account-wide is unresolved, and the AdventCyber finding that suggested
  otherwise was closed as design-intent.
- **No product publishes a threat model at the granularity issue #90179 asked for** — what the relay
  can see, what it can execute, what an account compromise permits. That absence is why several
  claims above rest on third-party analysis.

## The four decisions this card forces

These are not implementation details; each is a fork the evidence cannot close alone.

1. **Topology.** Recommended shape: **lever-mediated discovery + server-issued short-lived
   credentials, LAN-direct as an opportunistic fast path that never gates, relay as a load-bearing
   fallback.** This is *not* the card's original "outbound connection with lever relaying" and it is
   not pure P2P either — it is the hybrid every shipping system converges on. Contradicts nothing
   already decided, but it does mean lever is a signalling authority rather than a byte path.
2. **Channel.** **SSE + POST keeps the dependency count at four.** WebSocket costs a fifth dep (board
   decision), a proxy contract lever cannot enforce, and self-managed graceful shutdown. This is the
   cheapest path that satisfies "full ladder while connected."
3. **Scope and revocation.** A remote-control route is ADR 0005's stated reopening trigger, and a
   second scope value cannot be issued until the mint path widens. **This card must reopen ADR 0005**
   rather than route around it — and if any direct path ships, lever's keyless device token becomes
   the binding constraint on identity (Q5).
4. **Approval authority.** Evidence supports **evaluation on the target, decision forwarded, with
   ACP's rule that a dropped connection is a deny** — and a hard rule that a remote surface may send
   *decisions only*, never policy edits. The owner should decide explicitly whether a remote human
   may approve at all, because three shipping products say no and the strongest precedent
   (OpenClaw's first-answer-wins durable record) argues that presence-bounded authority is the
   minority position.

## Next step

**Plan from this report, but start by grounding the Archimedes desktop side**, not lever's — the
capability ladder assumes a remote command can reach Archimedes' session-control surface, and nothing
in this report establishes that it can. Then the sequence the findings imply: the ADR 0005 reopening
(scope + revocation semantics for a held connection) and the ADR 0006 Decision 10 amendment
(no-push-channel) are prerequisites, because every other decision routes through one or the other.
The ACP deny-on-drop rule and the "decisions only, never policy edits" rule are the two constraints
worth fixing before any code exists.

## Sources

### Precedents
- Claude Code Remote Control — https://code.claude.com/docs/en/remote-control
- Claude Code cross-session messaging — https://code.claude.com/docs/en/cross-session-messaging
- Claude Code settings reference (RC auto-enable, `disableRemoteControl`) — https://code.claude.com/docs/en/settings-reference
- Copilot CLI remote control (concept) — https://docs.github.com/en/copilot/concepts/agent-capabilities/agent-powered-workflows-and-operations/about-remote-control
- Copilot CLI steering (how-to) — https://docs.github.com/en/copilot/how-tos/copilot-cli/use-copilot-cli/steer-remotely
- Agent Host Protocol — session reference — https://microsoft.github.io/agent-host-protocol/reference/session.html
- Agent Host Protocol — authentication — https://microsoft.github.io/agent-host-protocol/specification/authentication.html
- Runtime-supervised AHP host (copilot-sdk) — https://github.com/microsoft/copilot-sdk/blob/main/docs/runtime-supervised-host.md
- Cursor Remote Control changelog — https://cursor.com/changelog/remote-control-local-agents
- Cursor mobile / My Machines — https://cursor.com/docs/cloud-agent/mobile · https://cursor.com/docs/cloud-agent/self-hosted/my-machines
- Codex remote connections — https://learn.chatgpt.com/docs/remote-connections
- Devin Local Hands — https://docs.devin.ai/work-with-devin/local-hands
- Devin air-gapped on-disk formats (audit schema) — https://docs.devin.ai/federal/air-gapped/on-disk-formats
- OpenClaw gateway discovery — https://docs.openclaw.ai/gateway/discovery
- OpenClaw gateway protocol auth — https://docs.openclaw.ai/gateway/protocol/auth
- OpenClaw exec approvals — https://docs.openclaw.ai/tools/exec-approvals
- OpenClaw A2A channel plugin — https://docs.openclaw.ai/channels/a2a
- OpenClaw audit ledger — https://docs.openclaw.ai/gateway/audit
- OpenClaw RPC: session control / devices-nodes-approvals — https://docs.openclaw.ai/gateway/protocol/rpc-session-control · https://docs.openclaw.ai/gateway/protocol/rpc-devices-nodes-and-approvals
- OpenClaw gateway federation issues — #46724, #87733, #43605, #38547
- OpenClaw peer-command reversal — commits `a3a99cb`, `1facc53`
- A2A Protocol Specification v1.0.0 — https://a2a-protocol.org/latest/specification/
- ACP v2 overview / schema — https://agentclientprotocol.com/protocol/v2/overview
- VS Code Live Share security — https://aka.ms/vsls-security
- Wayfindr ADR 0024, approval gates on remote clients — https://atomicpages.github.io/wayfindr/adr/0024-approval-gates-on-remote-clients
- Syncthing Local Discovery v4 — https://docs.syncthing.net/specs/localdisco-v4.html

### Protocols and measurement
- RFC 8445 (ICE) · RFC 8489 (STUN) · RFC 8656 (TURN) · RFC 4787 (NAT UDP behaviour) · RFC 5382 (NAT TCP)
- RFC 6762 / 6763 / 8882 (mDNS, DNS-SD, DNS-SD privacy) · RFC 6598 / 6888 (CGNAT) · RFC 6886 / 6887 (NAT-PMP, PCP)
- RFC 8844 (unknown key-share on TLS/SDP) · RFC 5128 (P2P session establishment security) · RFC 7635 (STUN third-party authorization)
- RFC 3927 (IPv4 link local) · RFC 4193 (ULA) · RFC 4291 (IPv6 addressing) · RFC 1122 §4.2.3.6 (TCP keepalive defaults)
- Trautwein et al., DCUtR at scale — arXiv:2604.12484 (IMC 2026)
- Richter et al., A Multi-perspective Analysis of CGN Deployment — IMC 2016, arXiv:1605.05606
- Mandalari et al., NATwatcher — IEEE Comms Magazine 55(3), Mar 2017
- Guha & Francis, TCP traversal measurement — IMC 2005
- Donnelly, Probe and Pray: UPnP for home network measurements — PAM 2012
- Hancke, "What kind of TURN server is being used?" — Aug 2017
- probe-lab/dcutr-project final report — May 2026
- NIST IR 8587, Protecting Tokens and Assertions — final, 15 Sep 2026
- Matrix Olm/Megolm specification — https://spec.matrix.org/latest/olm-megolm/megolm

### Security
- Microsoft, "The risks of device-code authentication for AI coding agents" — 17 Nov 2026
- Anthropic, Claude Code auto-mode research — https://anthropic.com/research/claude-code-auto-mode
- CSA, Claude Dispatch / ThisBash note — 7 Nov 2026
- CSA, coding-agent permission-policy drift — 2026
- arXiv:2611.32195 (policy drift) · arXiv:2606.02668 (approval requirements) · arXiv:2609.21081 (approval binding)
- AdventCyber, Claude Code Finding 4: session hijack
- Anthropic claude-code issue #90179 (RC default-on, compliance)
- Apple TN3179, Understanding local network privacy
- draft-jakab-dawn-agent-discovery-mdns

### Lever (local, at `f8bda3f`)
`AGENTS.md` · `ARCHITECTURE.md` · `CONTEXT.md` · `go.mod` ·
`internal/auth/{scope,pairing,service,device_reader}.go` ·
`internal/server/{routes,scope_resolver,server,middleware,handlers_devices,handlers_sync}.go` ·
`internal/web/{routes,middleware,session,device_lister,handlers_devices}.go` ·
`internal/store/{store,store_device_lookup,store_users,store_pairing,store_notify_queue}.go` ·
`internal/notify/{queue,queue_loop}.go` · `internal/ratelimit/limiter.go` ·
`internal/store/migrations/{0001_init,0002_users_and_owner,0005_devices_scope,0009_notification_queue}.sql` ·
`cmd/lever/{sweepers,notify_worker,web,pairing}.go` ·
`docs/decisions/{0002,0005,0006,0007}-*.md` · `docs/api-v1.md`

## Methodology

Six parallel research angles dispatched from one response: (1) product precedents, (2) LAN discovery
and OS policy, (3) NAT traversal measurement and relay economics, (4) local code grounding,
(5) presence and long-lived-connection engineering, (6) safety, consent and threat model. Angles 1–3
and 5–6 are web research; angle 4 is repo-only. Every claim above carries a URL, an RFC, or a
`path:line`. **[C]** marks a vendor or unreviewed third-party claim; **[M]** a measurement with
stated methodology. Local grounding is dated to commit `f8bda3f`.