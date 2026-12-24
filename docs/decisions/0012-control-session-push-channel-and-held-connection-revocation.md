---
status: accepted
date: 2026-12-15
amended:
superseded-by:
---

# A control session has a push channel that keeps its relist, and revoking a held stream is bounded rather than immediate

A Controller drives a Session on a Target over two connections: an SSE stream downstream and
ordinary POSTs upstream. This record amends two settled items, fires one reopening trigger, records
four authority rules and corrects one citation. It **supersedes nothing** — ADR 0006 Decision 10
("No push channel, and that is not a gap") is one numbered item inside a fifteen-item list and
fourteen other decisions in that file stand, so `superseded-by:` is wrong on 0006 and stays empty
here; ADR 0002's "immediate" wording is amended for held connections only and its
`superseded-by: 0005-device-token-scope.md` is untouched; and ADR 0005's reopening trigger is *fired*
rather than changed, which is a record and not a supersession either. The precedent is the tree's own:
`docs/decisions/0007-total-sync-e2ee.md:27-29` says *"This record REVERSES two settled decisions and
AMENDS one glossary sentence." It supersedes nothing wholesale — ADR 0001-0005 are untouched —"* and
there are now **three** amend-without-supersede precedents — 0003, 0004 and 0006 each carry an
`amended:` key and a `## Addendum`, with 0008 and 0010 landing against them — beside exactly **one**
supersession (0002→0005).

**The evidence base is two documents added on this branch at `869011c`:**
`docs/research/remote-control-topology-and-authorization.md` (the cited report, 60+ sources, local
grounding at `f8bda3f`) and `docs/research/remote-control-design.md` (lever's side, derived from it
and marked *decision record, not the argument*). Neither is edited by this record.

**This record lands with the code it describes, and that is stated rather than hidden.** No control
code existed when it was written, so where a citation would normally be a file and line this record
names the path and says the code lands with this ADR: the seam is `internal/server`'s `ControlDeps`
(`Auth` carrying `OwnsTarget` and `RecheckTarget`, `Store` the keyed command ledger, `Presence` the
lease registry as an interface, `RecheckInterval` a duration whose zero means 30 s), the seven
device-token routes are `/v1/control/{stream,beat,release,targets,commands,commands/recent,decisions}`
mounted in `internal/server/routes.go`, and `internal/presence` is a new stdlib-only package. The
desktop half is a companion card and is **unverified** — nothing in either research document
establishes that an Archimedes install can be driven at all, and every statement here about what a
Target *does* is an assumption about that card's output.

## Decisions

Each decision states what it decides and where a reader can check it, because a decision that cannot
be checked against a tree is a preference.

**1. lever has a push channel for control sessions, and it keeps a relist. This AMENDS ADR 0006
Decision 10.** The amended decision, quoted verbatim rather than paraphrased:

> **10. No push channel, and that is not a gap.** Zero websocket or SSE anywhere in the tree. Every
> surveyed system that has a push channel ALSO has a poll or relist fallback, because the channel's
> history is bounded (etcd compaction; Kubernetes' `410 Gone` forces a relist). The conditional GET is
> the primitive — `If-None-Match` against the version — and push would be additive over it, not a
> replacement for it. `Cache-Control: no-cache` on every settings response is what keeps a shared cache
> from holding a document whose validator has moved past.

> — `docs/decisions/0006-settings-sync.md:137-142`, quoted verbatim because a reversal that reads as a
> quiet contradiction is exactly the thing `docs/decisions/` exists to prevent — the rule
> `docs/decisions/0008-users-email-and-the-oidc-email-scope.md:39-40` states and attributes to
> *"ADR 0007's own rule"*, which is `docs/decisions/0007-total-sync-e2ee.md:30-32`.

**Three of Decision 10's four sentences stand, and the one that falls is a factual claim, not a
verdict.** *"Zero websocket or SSE anywhere in the tree"* was true when it was written and is false
now: the seven `/v1/control/*` routes land in this same run and the streaming one answers
`text/event-stream`. What does NOT change is the reasoning —
and carrying the reasoning forward is the point of amending rather than ignoring. Every surveyed
system with a push channel **also** has a poll or relist fallback, because the channel's history is
bounded, so **`GET /v1/control/targets` is the relist primitive** and the stream is additive over it
rather than a replacement for it. A Controller that never opens the stream loses nothing but
latency: `targets` answers who is online and at what state, `commands/recent` answers what was
recently asked of a Target, and both are ordinary GETs on the same credential. Long-polling stays as
the SSE **degradation mode** rather than the primary channel, which is Decision 10's conditional-GET
argument surviving a channel change rather than being overridden by one.

**The scope of the amendment is control sessions and nothing else.** No settings response gains a
push channel, no sync route gains one, and ADR 0006's other fourteen decisions are untouched —
including Decision 11 (no server-side merge) and Decision 12 (no scope split), the second of which
Decision 3 below leans on. ADR 0007's two reliance points on Decision 10 — `:213-215` (*"The
queued-command alternative needs a push channel lever does not have"*) and `:467` (*"No push channel
exists (ADR 0006 Decision 10)"*) — are **not** edited: they are history, and what they argued stays
true for the surfaces they are about. A browser-initiated total-sync restore is still an export to a
file rather than a queued command, because a queued restore would need lever to hold a command until
the device polled *and* to drain it, and that is a different feature with a different failure mode.
What changes is only that "lever has no push channel" is no longer a sentence a reader may repeat
about this tree.

**The channel is SSE + POST, and the dependency count is unaffected — recorded because it is the
fact a future reader would otherwise re-derive from `go.mod`.** There is **no stdlib WebSocket**, so
the realistic libraries each cost something: `coder/websocket` is a fifth direct dependency plus a
proxy contract lever cannot enforce (Upgrade headers, HTTP/1.1 upstream, and nginx's default
`proxy_read_timeout: 60s` dropping an idle connection every minute), `gorilla/websocket` is a fifth
dep on a project archived in 2022 and revived by volunteers with two historical advisories,
`golang.org/x/net/websocket` is deprecated and *"does not implement ping/pong and chokes on them"*,
and HTTP/2 CONNECT (RFC 8441) is not viable on lever's Go because `net/http` disables extended
CONNECT by default and it is GODEBUG-only until Go 1.28. SSE + POST is `net/http`'s `Flusher` plus
`Content-Type: text/event-stream` and ordinary POSTs, both stdlib, so the **settled four** direct
dependencies — `chi/v5`, `pgx/v5`, `x/time`, `go-oidc/v3` (`AGENTS.md`'s settled-stack block, which
reserves a fifth as a board decision) — **stay at four**. gRPC bidi streaming was rejected as most
machinery for this problem: a protoc/codegen toolchain plus end-to-end HTTP/2 through every proxy
hop.

**2. Revocation of a held stream is BOUNDED, not immediate. This amends ADR 0002's "immediate"
wording, and the amendment is narrower than the word.** ADR 0002 says, twice:

> revocation is immediate, and a cache makes it "within TTL".
> (`docs/decisions/0002-device-token-lifetime-revocation-and-scope.md:48-49`)

> says a revoked device's token "stops authenticating immediately", and `revokeSQL` carries
> `AND revoked_at IS NULL`
> (`docs/decisions/0002-device-token-lifetime-revocation-and-scope.md:88-90`)

Both are about a **request**, and for a request they remain true: verification is a fresh
`SELECT … WHERE token_hash = $1 AND revoked_at IS NULL` on every protected request with no positive
cache anywhere in the tree, so the next request after `RevokeDevice` fails. What ADR 0002 never had
to say is what happens to a connection that was authenticated **before** the stamp, because no held
connection existed when it was written. The amended wording is therefore:

- **immediate per request** — unchanged, and this is what every existing protected route relies on;
- **bounded within one re-check interval for a held session** — the new half.

**The mechanism** is a **server-side fresh SQL read by device id every 30 s** for the life of each
held stream: the `ControlDeps.Auth.RecheckTarget` method runs the same owner-and-revocation predicate
against `devices` by device id that `OwnsTarget` runs at open, on a timer, and a miss closes the
stream. It is a *read*, not a subscription, which is the whole reason no new infrastructure is
involved. The interval is `ControlDeps.RecheckInterval`, a `time.Duration` whose **zero means 30 s**;
the number is the same 30 s as the Target's presence beat, and that is a coincidence of shape rather
than a rule — one bounds how long a lease survives a silent Target, the other how long a revoked
credential keeps a stream open.

**The worst-case latency is 30 s + the cost of one point query**, and the honest statement is
the first half: **a revoked Target keeps a held stream open for up to one re-check interval after
`RevokeDevice` commits.** A reader who needs the number to be zero has to make the check event-driven,
and the three mechanisms that would do it are rejected below. The query is `SELECT id, name FROM
devices WHERE id = $1 AND revoked_at IS NULL AND user_id = $2` — the same shape as
`store_device_lookup.go:63`'s `deviceSQLName` (`WHERE token_hash = $1 AND revoked_at IS NULL`) keyed
on the device id rather than the token hash, which is what makes it a read a held session can repeat
without re-presenting a credential.

**The fail-closed rule has three arms and all three close the stream.** A re-check that errors — pool
exhausted, statement timeout, a database leg that is down — **closes the session**, because a control
session whose authority cannot be re-established is not one lever can vouch for; this is the same
direction ADR 0005's 503 arm takes for a route that declares no scope, and it is the fail-closed
reading R2 gives the whole feature. An interval that elapses while the database is unreachable
therefore ends control sessions rather than holding them open on stale authority. A Target whose
*beats* stop is closed on the **lease** expiring rather than on a re-check, which is the other bound
on a held session and the reason presence is a lease refreshed by heartbeats rather than a
`connected` column.

**Three mechanisms were rejected, each with its citation rather than its assertion:**

- **`LISTEN`/`NOTIFY`, rejected twice.** ADR 0002: *"Also record what a *positive* cache would cost at
  more than one instance: `LISTEN`/`NOTIFY` is per-session while `pgxpool` hands out arbitrary
  connections and retires each one at `MaxConnLifetime: 1h` (`store.poolConfig`), so an invalidation
  listener needs a dedicated non-pooled connection held outside the pool. Do not build any of it
  now."* (`0002-…md:98-102`.) And `docs/research/device-token-verification.md:347-349` (finding F2.6):
  *"`LISTEN` is per-session and `pgxpool` hands out arbitrary connections — with `MaxConnLifetime: 1h`,
  every pooled connection is destroyed hourly, so an invalidation listener needs a dedicated
  non-pooled connection held outside the pool or it silently stops listening"*, with *"Not worth
  building now: `lever.service` is one `Type=simple` unit and there is no replica config in the repo"*
  (`:352-353`). The cost is not hypothetical: it is a second connection held outside a pool whose whole
  point is `MaxConns = 10` (`internal/store/store.go:146`), to carry a signal for one table.
- **A client-driven beat as the liveness proof of authority — rejected because the revoked client
  sends it.** A beat proves the peer is still there; it says nothing about whether lever still
  authorises it, and the party that would have to keep sending it is the party whose authorisation
  was just withdrawn. So the beat refreshes the **lease** and the re-check carries the **authority**,
  and conflating the two is how a revoked device would end up proving its own liveness forever.
- **A global epoch column — rejected because nothing in this tree is global.** There is no epoch, no
  version stamp and no lease table anywhere in lever: ADR 0007's rejected-options table records that
  *"lever has no scheduler, no epoch column and no lease table"*
  (`0007-total-sync-e2ee.md:465`), and the two mechanisms that do exist are scoped by construction —
  a settings document is one row per **user** and a sync pull is a keyset cursor over the
  **owner's** records. A global stamp would be a single row every held stream and every auth
  verification touches, which is a hot row by definition and a contention point lever has never had
  to design for. A per-device re-check scales with the number of open sessions instead, and the
  number of open sessions is bounded by hardware rather than by a counter.

**One citation the research got wrong, corrected here rather than inherited.** Only the design doc
makes the argument from ADR 0002, and it states it at
`docs/research/remote-control-design.md:365-366` as *"ADR 0002's note that `LISTEN`/`NOTIFY` is
per-session while `pgxpool` retires connections at `MaxConnLifetime: 1h` is the constraint that makes
the naive answer wrong."* **ADR 0002 raises `LISTEN`/`NOTIFY` only as the cost of a positive-result
cache at more than one instance.** Its own words set the frame — *"what a positive cache would cost at
more than one instance"* (`0002-…md:98-99`) — and it says nothing whatsoever about per-session
invalidation semantics for a held connection, because no held connection existed when it was written.
The passage is real, the per-session fact is real, and the *citation* is doing work the passage does
not do. **Any future ADR citing 0002 for "per-session invalidation" would be citing a passage that
does not say that**, so this record supplies the argument on its own grounds: a held control session
is a per-connection thing, `pgxpool` owns the connections, and the two lifetimes do not compose
without a connection held outside the pool. The correction is recorded here and the research file is
left as written, because `docs/research/` records what was measured and both documents are marked
`status: current`.

**3. ADR 0005's reopening trigger has FIRED, and the answer is that the control routes reuse
`{auth.ScopeDevice}`.** The trigger, quoted verbatim:

> The new condition is: **the first non-self-scoped protected route, or `devices` gaining its first
> row, whichever comes first.**

— `docs/decisions/0005-device-token-scope.md:199-201`. The same file names where each half is
checked: *"the first is `internal/server`'s route table and its requirement table, and the second is
one `SELECT count(*) FROM devices`."*

**The first half fires here, and what is new about that is the decision attached to it.** ADR 0006
already read the same condition and reached the same conclusion — `## The ADR-0005 reading` splits it
into a device sense and an owner sense and reads it as **fired** on the second — but what it said
firing obliges is *"a record, and this section is it"*, and it changed no answer: no expiry, no
lifetime, no renewal path, no scope value. **This card is the first whose subject IS that record for a
route that crosses a device boundary by construction.** The caller names a Target and asks lever to
carry a command to a machine that is not its own, which is exactly the property ADR 0005 expects of a
*non*-self-scoped route; ADR 0006's routes moved the authenticated device's OWNER's own document and
so could be read either way, and these cannot. The second half — `devices` gaining its first row — is
still unobserved: `ClaimPairingCode` remains the only path that inserts one.

**The decision: the control routes reuse `{auth.ScopeDevice}`, and isolation is carried by the SQL
owner check.** Every one of the seven is keyed in `routeScopes` (`internal/server/scope_resolver.go`)
to the one scope value the tree ships. A second scope value **cannot be issued**, so declaring one
would be a lockout with no issuance path behind it: `PairingService.MintPairingCode` takes
`(ctx, userID, deviceName)` and no scope parameter, `store_pairing.go` hard-codes
`defaultDeviceScope` (`"lever:device"`) into its INSERT, and `0005_devices_scope.sql` pins the column
`DEFAULT 'lever:device'`. `scope_resolver.go`'s own doc block names the shape of the mistake —
*"declaring a narrower scope on a route would make `DELETE /v1/devices/current` answer 403 for every
real caller — a live lockout, invisible to the middleware's own tests because those hand back a
scope"* — and ADR 0007 recorded the same lockout for a `lever:sync` scope on the total-sync routes.
This is the third surface the same fork arrives at, which is the argument for treating it as one
decision rather than three.

**So what carries the isolation is the SQL, per ADR 0006 Decision 14's rule** — the owner predicate is
the statement's security boundary and lives in the SQL rather than in a Go check the next caller can
forget. `OwnsTarget` and `RecheckTarget` are both fresh reads keyed on the authenticated device's
owner id, and a Target that is not the caller's is indistinguishable from one that does not exist,
which is `store.RevokeDevice`'s deliberate conflation of "revoked" and "never existed" applied to a
new surface. The scope value names what a credential *is*; the owner check decides what it may *reach*;
and lever has exactly one value to offer for the first question until the claim widens.

**The widening is board card #39**, `tsk_5a56a60a-13c6-4e6a-b96d-965891bc8bb9` — *"a distinct device
scope … the mint path cannot express one today"*, recorded at `docs/decisions/0007-total-sync-e2ee.md:523-526`
as *"a scope parameter on `MintPairingCode` plus a column on the pairing-codes table"*. That card owns
it, not this one. When it lands, a control scope is an additive entry in `routeScopes` and a value in
the enum, and nothing in this record has to be unwound: `ScopeSet.Covers` is exact case-sensitive
equality over a space-delimited list, so widening the set costs nothing at the boundary.

**4. Four authority rules, R1–R4.** They are recorded here because they are constraints on the wire
vocabulary, and a vocabulary that ships without them cannot acquire them later without a breaking
change.

- **R1 — a Controller sends decisions, never policy.** The control vocabulary contains **no**
  operation that writes a rule, edits Beyond-boundary policy, changes a Trusted Space flag, or alters
  an allowlist. Not "restricted" — **absent**. The evidence is the policy-drift attack rather than
  prompt injection: a remote answer to a permission prompt carried a deny-rule deletion, and *"the
  deletion leaves the same records as a local edit by the operator, so Claude Code cannot tell who
  wrote a rule"* (arXiv:2611.32195; CSA's inventory found five of seventy surveyed relays forwarding
  remote-side deny-rule removals). CSA's remediation is exactly this line — replace such a relay with
  one that *"sends decisions only"*. **It is enforced structurally from lever's side rather than by
  convention:** the wire's answer type is a closed enum of `{allow, reject}` and carries **no
  `option_id`**, because the desktop's `respond_permission` performs **two policy writes keyed on a
  caller-supplied `option_id`** — so a vocabulary that accepted one would have handed the Controller
  the very write R1 exists to exclude. That is an assumption about the companion card's surface and is
  marked as one; if the desktop half turns out to expose no such key, the enum stays closed anyway
  because a narrower wire is additive and a wider one is not.
- **R2 — a dropped connection is a deny.** ACP v2's normative rule, and the only normative MUST in
  the evidence base:

  > "An error response is not approval, and **neither is a connection that ends before the Client
  > answers. The Agent MUST NOT treat either as approval.**"

  **This is a deliberate departure from OpenClaw's durable-first precedent, and both sides are quoted
  rather than one of them.** The other side: OpenClaw states *"**Disconnecting the socket alone does
  not cancel an admitted request**… A verdict that already committed remains recorded and settles its
  waiting action,"* and resolves in favour of durability. lever chooses presence-bounded authority
  over durable authority. The cost is stated honestly and not smoothed over: **a Controller whose
  connection blinks after answering has answered nothing and must answer again**, because R4 makes a
  command at-most-once and never auto-retried — lever will not silently replay the answer on the
  Controller's behalf, so the Controller sees the stream end and re-answers.
- **R3 — only a human session may answer a Permission prompt.** A device token proves a machine, not
  a person, and lever cannot tell them apart beyond **which middleware authenticated the request**:
  `auth.Device` is exactly `{ID, Name, Scope, UserID}` (`internal/auth/pairing.go:136-150`) and
  carries nothing about who is holding it. The desktop has no notion of *who* answered either. So
  `POST /control/decisions` lives on the website behind
  `RequireHumanSession`, and **the device-token group's `/v1/control/decisions` answers 403** — the
  route exists in `routeScopes` so the router resolves it and the arm is explicit rather than a 404,
  and a 404 would tell a Controller the route does not exist rather than that a human must answer.
  This follows OpenClaw, which is blunt that a protocol role field *"does not authenticate a human
  user… **There is no peer command opt-in**"* — and note that was a *reversal*, not an original
  design: commit `a3a99cb` added an `allowCommands` opt-in for trusted peers and `1facc53` replaced it
  *"following the explicit maintainer decision that only users may issue commands."*
- **R4 — at-most-once, keyed, and never auto-retried.** Every command carries a **client-issued id**
  that the stream echoes. **Ordering across the two connections is lever's to guarantee:** a command
  POST and the event stream are separate TCP connections and nothing decides which arrives first, so a
  Controller **must not infer ordering from arrival**. This is the deliberate opposite of the
  notification queue's at-least-once claim (ADR 0009), and the reason is ADR 0009's own, quoted: the
  producer→queue leg *"**can** be idempotent — Postgres, a unique constraint, one transaction"* while
  the worker→channel leg *"**cannot**, because **none of the three channels offers an idempotency
  key**"* (`docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md:57-58`). So the
  queue tolerates duplicates because no channel downstream of it is idempotent, **and a control channel
  cannot tolerate them**: a duplicated shell command is not a duplicate email. The open question ADR
  0009 left open stays open here: an unacknowledged command is **unknown**, not failed, and OpenClaw's
  `chat.send.idempotencyKey` caveat travels with it — *"A duplicate acknowledgment confirms
  **acceptance, not successful completion**."*

## Facts a future reader would otherwise re-derive

Four measurements and two API facts, each recorded because the intuitive reading is the wrong one.

- **`chimw.Compress` is NOT a streaming hazard, and a grounding report called it "the single biggest
  streaming hazard in the tree".** It is not. `isCompressible` matches the response `Content-Type`
  against `allowedTypes`, and with explicit types that list is only `application/json`, so a
  `text/event-stream` response never sets `compressible` and `Flush` passes through un-gzipped.
  Measured with `Accept-Encoding: gzip`: the response carried `Content-Encoding: ""`, and three events
  written 200 ms apart arrived at t+0, t+200 ms and t+400 ms. Buffering would have flattened them into
  one write. The report's conclusion is wrong and the report stays as written.
- **`WriteTimeout` is an ABSOLUTE deadline armed once, so the hazard is the inverse of the intuitive
  one: a quiet stream is never cut and never learns it is dead.** In `net/http` the deadline is set in
  `conn.readRequest` behind a `defer` (`SetWriteDeadline(time.Now().Add(d))`), so it is fixed from the
  moment headers are read and it only bites on a write that **lands** after it passes. A handler that
  wrote one event and then slept under the deadline saw its request context stay `nil` and its next
  write succeed. A stream that goes quiet is therefore not cut by `WriteTimeout` at all — which is
  worse than being cut, because nothing happens to tell the server it is dead. **The handler extends
  its own deadline per write** with `http.NewResponseController(w).SetWriteDeadline`, and liveness is
  detected by the lease and the re-check above rather than by a write deadline.
- **The "set it per handler" wording in `newHTTPServer`'s doc describes an API that does not exist in
  `net/http`.** `internal/server/server.go:345-347` says *"There is no WriteTimeout ceiling tight
  enough to be interesting yet — a later card that streams will want to set it per handler"* (the
  three comment lines at `:345-347`; the `WriteTimeout: 90 * time.Second` field is at `:353`). There is
  no per-handler `WriteTimeout`: it is a field on `http.Server`, one per server, and the per-request
  lever is the response-controller write deadline named above. The **conclusion** of that sentence is
  right and the mechanism in it is not, so this is the correction — recorded here rather than by
  editing `server.go`'s doc, because the doc is correct about what a streaming card needs and wrong
  about where it comes from.
- **Graceful shutdown does NOT close an open stream, so a control session's bound is its own.**
  `http.Server.Shutdown` closes listeners and idle connections only. Measured with a real listener and
  a 1 s drain budget: `Shutdown` returned `context deadline exceeded`, the client's connection stayed
  open, and the handler's context was **never cancelled**. The only observable signal that a drain
  expired is `Shutdown`'s return value. So `LEVER_SHUTDOWN_TIMEOUT` does not bound a control session
  and does not need to: the stream's bound is the re-check interval, the lease, and the client. A
  shutdown that wants to end streams ends them by closing them, not by waiting.
- **The pool is the ceiling on concurrent sessions.** `MaxConns = 10`
  (`internal/store/store.go:146`) with `statement_timeout` as the bound on a stalled query, and the
  notification queue's rule is the precedent any control path follows: never hold a transaction or a
  pool slot across a slow operation (`0009_notification_queue.sql`). The re-check is a short point
  query on a timer rather than a held transaction, which is what keeps ten connections able to serve
  more than ten sessions.
- **A per-stream re-check is a timer, NOT a member of `runBackgroundSweepers`.** That set is
  `cmd/lever`'s and ADR 0009 states the rule for it: *"a sweeper started in the server package would
  outlive the store it sweeps, which is a use-after-close rather than a leak and no health check shows
  it"* (`0009-…md:211-214`). A control session's re-check does not violate that rule, because it is
  bounded by the connection it serves rather than by a process-lifetime loop — but the distinction is
  worth writing down, because the obvious implementation of "re-check every 30 s" is a goroutine in
  `internal/server` and that is the shape the rule forbids.

## The citations that mean ADR 0006's Decision 10, and the command that separates them

An amendment is only auditable if a reader can find everything that relied on the amended decision.
That is harder here than it looks, because **a grep for "Decision 10" also matches ADR 0007's own
Decision 10 and 10a** — a different decision in a different file, about WebCrypto and PBKDF2, with no
connection to a push channel. An earlier draft of this record carried a count ("nine citations across
five documents"); **that count does not reproduce**, and the reason it does not is exactly the
collision this section exists to name. A count that does not reproduce is the defect this repo's ADR
culture exists to prevent, so what follows is a list with the command that produces it.

**The separating command.** ADR 0007's own two items are `Decision 10` and `Decision 10a`; every
reference to *ADR 0006's* Decision 10 is written with the file name attached. So:

```
grep -rn "0006 Decision 10" --include=*.md --include=*.go .   # ADR 0006's Decision 10, by name
grep -rn "Decision 10a"    --include=*.md --include=*.go .   # ADR 0007's own, never 0006's
grep -rn "Decision 10"     --include=*.md --include=*.go .   # the union: both ADRs' items at once
```

Run from the repository root. The third is the union and is **not an answer to anything** — it is the
one an earlier draft counted. It is also **unstable while this file exists**, and more so than a
one-line correction implies: this record is about the decision, so it names it constantly — **36 lines
match inside it**, which is more than the 21 the whole rest of the tree contributes. To get a figure
that means something, exclude this file:

```
grep -rn "Decision 10" --include=*.md --include=*.go . | grep -v 0012-control-session
grep -rn "0006 Decision 10" --include=*.md --include=*.go . | grep -v 0012-control-session
```

**Those two commands return 21 and 6 as of the commit that lands this record.** The first is **57**
without the `grep -v` (21 from the rest of the tree plus 36 from this record), which is the whole
problem in one number: **the count depends on whether the record that reports it is in the tree.** The
21 is the figure an earlier draft tried to summarise as "nine citations across five documents", and it
does not reproduce as that. **The `--include` flags are load-bearing, not decoration:** dropping them
adds two hits from `internal/web/static/sync.js:154` and `:300`, which are ADR 0007 Decision 10 cited
from the browser copy of the vault framing, and returns 23. The decomposition of the 21, line for
line, is the audit:

- **10 lines are ADR 0007's own Decision 10 or 10a** — `0007-total-sync-e2ee.md:142`, `:270`, `:507`,
  `:559`, `:674`, `:799`, `ARCHITECTURE.md:45`, `internal/web/handlers_sync.go:24`,
  `cmd/lever/sync.go:28` and `internal/web/handlers_sync_vault_test.go:299`. **Not one of them is
  about a push channel.**
- **3 are 0006's own addendum** — `0006-settings-sync.md:490`, `:498`, `:525`, added by this record.
  0006's accepted BODY still has none: `sed -n '1,489p' docs/decisions/0006-settings-sync.md | grep -n
  "Decision 10"` returns nothing, which is the fact worth keeping — the item is numbered rather than
  named, so a reader who greps for the name and finds zero hits has not found the decision.
- **2 are 0007's bare hits that mean 0006's** — `0007:214` (`Decision 10:`) and `:467`
  (`(ADR 0006 Decision 10)`). These are ADR 0007's two reliance points, and they are the whole of the
  "ADR 0007 relied on it twice" claim in the research.
- **5 are the two remote-control research documents** — `remote-control-topology-and-authorization.md:47`,
  `:222`, `:533` and `remote-control-design.md:369`, `:376`. They *propose* this amendment; they do not
  rely on the decision.
- **1 is `docs/research/total-sync-design.md:310`**, the pre-ADR design note ADR 0007 Decision 11
  implements.

Ten plus three plus two plus five plus one is twenty-one, which is the figure that reproduces. The
earlier draft's "nine across five documents" matches no partition of it, and that is the whole reason
this section exists rather than a sentence.

**The references that mean ADR 0006's Decision 10.** Three files plus this one, and the split between
"stated it", "relied on it" and "proposes amending it" is the part that matters:

- **The text of the decision itself** — `docs/decisions/0006-settings-sync.md:137-142`. Note that
  0006's **body** contains no self-reference by that spelling: `grep -n "Decision 10"
  docs/decisions/0006-settings-sync.md` returned **nothing** at the commit before this record landed,
  because the item is numbered rather than named. A reader who greps for the name and finds zero hits
  has not found the decision. **The addendum this record adds to 0006 introduces three such hits**
  (`:490`, `:498`, `:525`), so the grep now returns them — and a reader who runs it must read the
  line numbers to see that all three are in the addendum and not in the accepted body. That is the
  addendum's own cost, recorded rather than left to be discovered.
- **ADR 0007's two reliance points** — `docs/decisions/0007-total-sync-e2ee.md:213-215` (*"The
  queued-command alternative needs a push channel lever does not have (ADR 0006 Decision 10: 'Zero
  websocket or SSE anywhere in the tree')"*) and `:467` in the rejected-options table (*"No push
  channel exists (ADR 0006 Decision 10)"*). Both are history, both are unedited, and neither argues
  for anything a control session changes: the queued-restore rejection stands because a queued restore
  needs lever to hold and drain a command, which is a different feature. **These are also the two bare
  hits in the decomposition above**, and they are the only two places where the file name is not on the
  line: `:214` reads `Decision 10:` and `:467` reads `(ADR 0006 Decision 10)`. Telling them from
  0007's own six — `:142` (*"Decision 10 says the browser decrypts with WebCrypto"*) and `:507`
  (*"HTTPS moves from a topology note to a hard dependency (Decision 10)"*) among them — takes reading
  the sentence, which is why the separating command matches on `0006 Decision 10` rather than on
  `Decision 10`.
- **`docs/research/total-sync-design.md:310`** — the pre-ADR design note that ADR 0007 Decision 11
  implements, quoting the same sentence.
- **The two remote-control research documents**, which *propose* this amendment rather than rely on
  the decision: `docs/research/remote-control-topology-and-authorization.md:47`, `:222`, `:533`, and
  `docs/research/remote-control-design.md:369`, `:376`.

**One more place the amendment lands, which no "Decision 10" grep finds:**
`docs/decisions/0006-settings-sync.md:22`, in the decision's own one-line summary — *"There is no
merge, no push channel, no scope split and no viewer, and each absence is decided below rather than
left unmentioned."* That sentence is inside 0006's accepted body and is therefore **not edited**; the
addendum 0006 now carries names it, which is why the addendum exists and why an `amended:` key alone
would not have been enough for a reader who stops at the summary.

**And the narrower grep, for a reader who wants the phrase rather than the number:**
`grep -rni "push channel" --include=*.md .` returns **eight** files — 0006 and 0007 in
`docs/decisions/`, this record, and `remote-control-design.md`,
`remote-control-topology-and-authorization.md`, `settings-sync-design.md`,
`settings-sync-schema-contract-and-secrets.md` and `total-sync-design.md` in `docs/research/`. It is
narrower than the `Decision 10` grep because it excludes 0007's WebCrypto items entirely, and it is
the command that finds the two settings-sync research files, which state the same reasoning and are
the origin of Decision 10 rather than references to it. **The line counts inside those files moved,
and both moves are this record's:** 0006 had **three** matching lines before it (`:22`, `:137`,
`:138`) and has **nine** now, six of them in the addendum at `:490` onward; this record carries
**fifteen**. A phrase grep is therefore self-referential in the same way the `Decision 10` grep is,
and the same `grep -v` discipline applies to it.

## Rejected options, with why

One row per option, each with its verdict and the citation that decided it.

| Option | Verdict | Reason |
| --- | --- | --- |
| **WebSocket (`coder/websocket`)** | REJECTED | A **fifth direct dependency** against `AGENTS.md`'s settled four, which reserves a fifth as a board decision; plus a proxy contract lever cannot enforce — Upgrade headers, HTTP/1.1 upstream, and nginx's default `proxy_read_timeout: 60s` drops an idle connection every minute unless the operator raises it. And `http.Server.Shutdown` does not wait for hijacked connections, so graceful shutdown becomes hand-rolled. |
| **`gorilla/websocket`** | REJECTED | Fifth dep on a project archived in 2022 and revived by volunteers, with two historical advisories, and no context API. |
| **`golang.org/x/net/websocket`** | REJECTED | Deprecated; *"does not implement ping/pong and chokes on them."* |
| **HTTP/2 CONNECT (RFC 8441)** | REJECTED | Not viable on lever's Go: `net/http` disables extended CONNECT by default and it is GODEBUG-only until Go 1.28. |
| **gRPC bidi streaming** | REJECTED | A protoc/codegen toolchain plus end-to-end HTTP/2 through every proxy hop. Most machinery for this problem, and it would move the settled four for a channel `Flusher` already provides. |
| **Long-poll as the primary channel** | REJECTED as primary, KEPT as degradation | Pure stdlib and never breaks, but per-message RTT. It is the SSE degradation mode, which is also Decision 10's conditional-GET argument surviving the channel change. |
| **`LISTEN`/`NOTIFY` for held-stream invalidation** | REJECTED, twice cited | ADR 0002's *"Do not build any of it now"* for a positive cache at more than one instance, and `docs/research/device-token-verification.md` F2.6's dedicated-non-pooled-connection cost. It would hold a connection outside a pool capped at `MaxConns = 10` to carry a signal for one table. **Not cited for per-session semantics — the passage does not say that (Decision 2).** |
| **Client-driven beat as authority liveness** | REJECTED | The revoked client sends the beat, so it proves presence and never authorisation. The beat refreshes the lease; the server-side re-check carries the authority. |
| **Global epoch / version column** | REJECTED | Nothing in the tree is global — ADR 0007's rejected-options table records *"lever has no scheduler, no epoch column and no lease table"* — and a stamp every stream and every verification touches is a hot row by construction. |
| **A dedicated scope for the control routes** | BLOCKED, not rejected | `MintPairingCode` takes no scope parameter, `store_pairing.go` hard-codes `defaultDeviceScope`, and `0005_devices_scope.sql` pins the column default, so a second value cannot be issued and declaring one 403s every device in existence. Board card **#39** owns the widening. |
| **A queued-command table as the authority for a control session** | REJECTED | It is the opposite of the owner's constraint. A control session is bounded by construction — authority expires with the connection rather than being revoked from a store — which is why R2 makes a drop a deny rather than a pending row. |
| **OpenClaw's durable-first verdict on disconnect** | REJECTED, deliberately | Quoted and answered under R2 rather than dropped: lever chooses presence-bounded authority, and pays with a Controller that must re-answer after a blink. |
| **A plaintext command log** | REJECTED | It does not survive lever's E2EE posture (ADR 0007 Decision 1: *"the server holds ciphertext and cannot read any of it"*). Audit is metadata-only, and the cost is named rather than hidden: a trail that cannot say what was approved cannot say what the attacker ran. |
| **mDNS / lever-free discovery** | DEFERRED, stubbed | An owner decision the design doc records at `docs/research/remote-control-design.md:112` — *"we should probably have mDNS for people who don't want to connect to lever… probably best to design around that and leave some stubs in"* — so: design around it, leave stubs, do not build it. Its macOS cost list is in the same file and belongs to the card that builds it. **One date defect in the evidence, named rather than inherited:** that line is dated 2026-12-16, which is one day AFTER the commit that added the file (`869011c`, 2026-12-15 12:32:53 +0100), as are the two research documents' own `last-verified: 2026-12-16` front-matter values. A file cannot record a decision from its future, so at least one of the two dates is wrong and the tree does not say which. Both files are left as written — `docs/research/` is a record of what was measured — and this row cites the decision's WORDS, not its date. |

## What this record does NOT decide

Named so it is not read as covered here.

- **The desktop half.** Whether an Archimedes install can be driven at all is **unverified**, and the
  capability ladder assumes it can. R1's structural argument and R3's "the desktop has no notion of
  who answered" are both assumptions about a companion card that has not reported.
- **LAN-direct and the data path.** This record is about lever's channel, not about a peer path. If a
  direct path ships, lever's keyless device token becomes the binding constraint on identity — ADR
  0005 rejected sender-constraining on topology grounds, and there is no TLS topology of lever's own
  to hang client certificates on.
- **Presence's eviction policy, lease TTL and the sweep that would expire one.** `internal/presence`
  lands with this ADR as a stdlib-only in-memory registry; what it does about a Target that never
  comes back is not this record's subject.
- **The command ledger's retention.** `control_commands` and its `RecordCommand` /
  `MarkCommandDelivered` / `RecentCommandsForUser` land with this ADR on `*PG` and not on the
  `store.Store` interface, which keeps ADR 0006's Consequences property true — the whole HTTP server
  builds and is tested with no database running. Retention, GC and a size quota are their own card.
- **Whether a remote human may approve at all.** Three shipping products say no, and the strongest
  precedent in the evidence base argues that presence-bounded authority is the minority position. R2
  and R3 are the answer this run chose; the owner's fork stays open and is recorded rather than
  closed by an implementation.

## Consequences

- **ADR 0006 Decision 10 is amended, not deleted.** `docs/decisions/0006-settings-sync.md` gains an
  `amended:` key and an `## Addendum` naming this file, and **nothing else in that file is edited** —
  its body is history, including the one-line summary at `:22` that says "no push channel".
  `superseded-by:` stays empty on 0006 because fourteen of its fifteen decisions stand, and it stays
  empty on 0002 because this record amends the *scope* of one word of its revocation wording rather
  than reversing it.
- **ADR 0002's "immediate" is now scope-qualified rather than absolute.** A reader who quotes it at a
  held stream has quoted it out of scope, and the correction lives in this file rather than in an edit
  to 0002 — the same mechanism 0002 itself uses for its own two addenda. Its
  `superseded-by: 0005-device-token-scope.md` is ADR 0005's and is not touched here.
- **ADR 0005 is not changed.** Its `superseded-by:` stays empty, its trigger sentence stays as
  written, and what changes is that the condition now has a route that fires it on BOTH senses at
  once. A reader who meets the trigger in `routeScopes` and counts seven control routes has found the
  record, which is what ADR 0005's greppability argument was for.
- **`text/event-stream` exists in this tree.** `docs/api-v1.md` is the v1 contract as built and it is
  where the seven routes' statuses, key sets and stream framing belong; the executable half is the
  key-set tests. A reverse proxy that buffers responses defeats SSE regardless of what lever sends, so
  the topology note ADR 0004 makes about a proxy the operator runs applies to this feature and is not
  decided here.
- **A revoked Target keeps a held stream open for up to 30 s.** That is the cost of Decision 2 and it
  is stated rather than buried. Anything that needs zero must make the check event-driven and inherit
  the three rejections above with it.
- **Out of scope, named so it is not read as covered here:** the desktop companion card; presence
  eviction and TTLs; command-ledger retention; the mDNS stub; and the notification queue's
  at-least-once semantics, which R4 deliberately does not extend to a control channel.

## Addendum: versioned TLS SPKI pins in presence — R1–R4 and R3 are unchanged

This addendum records the Lever half of pinned-TLS presence distribution. It adds a public-key
digest to the authenticated presence lease; it does not add a credential, a device id in the beat
body, a policy write, or a new authority rule. **R1–R4 and R3 are unchanged.**

### The Target publishes `tls_spki_pin_sha256` at beat time

`POST /v1/control/beat` accepts an optional `tls_spki_pin_sha256` string. Its exact format is
`sha256:v1:` followed by 43 unpadded base64url characters encoding a 32-byte SHA-256 digest of the
Target's TLS SubjectPublicKeyInfo. The prefix names both the algorithm and the wire version. Malformed,
non-canonical, wrong-version, wrong-size, null, and oversized values are refused with **400**.
`DisallowUnknownFields` and the existing will/LAN validation remain in force.

The registry stores the raw digest on `presence.Lease` and defensively copies it on `Beat`, `Live`,
and `LiveFor`, like `LANAddrs`. `GET /v1/control/targets` returns the same versioned string on each
same-user target and omits the key when no pin was published. No device id or bearer token is added
to either body.

### Production distribution requires authenticated HTTPS

In `LEVER_ENV=prod`, pin distribution requires an HTTPS `LEVER_BASE_URL` **and** an authenticated
HTTPS request channel. Direct TLS is accepted. A reverse-proxy deployment must declare the proxy in
`LEVER_TRUSTED_PROXIES`; only that peer may assert `X-Forwarded-Proto: https`. A spoofed header from
an untrusted peer is ignored. A pin write over an unauthenticated channel is refused with **400**.
An insecure production relist refuses a pin-bearing list with **400** rather than
disclosing its pins; old no-pin leases remain readable.

Old clients may omit the pin and remain backward-compatible. **Absence is not authorization for
plaintext fallback.** A Target that supports TLS must always publish its pin, and a Controller that
supports TLS must enforce the pin during the handshake before sending `Authorization`, refusing a
missing or mismatched pin rather than connecting over plaintext. Lever does not generate or persist
the Target's keypair and does not distribute device bearer tokens.

### What this addendum does NOT decide

The Target's key generation, persistence, HTTPS listener, and the Controller's handshake enforcement
are companion-desktop work. This addendum records only Lever's lease and wire contract. It does not
weaken R1/R3, the same-user scoping rule, the authenticated-device writer rule, or the existing
control-session authority model.

## Addendum: LAN-desktop wire hints and decision shape — R1–R4 and R3 are unchanged

This addendum records two narrow widenings of the control surface, both of which were explicitly
out of scope when this ADR was first written. **R1–R4 and R3 are unchanged**: this addendum only
records wire hints and decision shape. Neither changes those authority rules; both are additions
inside the existing vocabulary.

### The Target declares `lan_addrs` at beat time

**`POST /v1/control/beat` accepts an optional `lan_addrs` array** — at most 8 entries, each at most
64 bytes, each a valid `host:port` whose port is decimal and in `1..65535`, and whose host is an
RFC1918 IPv4 address, an IPv6 link-local address in `fe80::/10`, or an IPv6 ULA in `fd00::/8`.
Public addresses, loopback-only addresses, IPv4 link-local (`169.254/16`), missing or non-numeric
ports, and out-of-range ports such as `0` and `65536` are refused with **400**. The hints are stored
on the presence lease and returned by `GET /v1/control/targets` as `lan_addrs` on each target.

**Why this is narrow and why it is safe.** The LAN-direct tier is an optimisation that may silently
not happen (`docs/research/remote-control-design.md`): two desktops on one subnet need no STUN, no
TURN and no lever in the data path. The hints are the Target's own declaration of where it can be
reached on a private network; lever does not use them to route anything in v1 — they are carried so
a future LAN-direct card has somewhere to put them. The validation is strict because a Target that
advertises a public or loopback address is advertising a path that cannot reach another machine, and
the never-store rule read from the wire side: the lease holds ids, a vocabulary member and at most
eight short strings, never a payload.

**What this does NOT decide.** The LAN tier itself — any direct data path, any hole punching, any
relay reservation — is still out of scope. The hints are a declaration, not a connection. ADR 0005's
reopening trigger is not fired by this addendum.

### The human's answer rides the stream as `CommandEnvelope.Decision`

**`CommandEnvelope` gains an optional `decision` field** — one of the two validated members
`{allow, reject}`, omitted when empty. It is carried so the Target can match the human's answer to
the Permission prompt it is waiting on. The answer is validated against the closed pair at the relay
(`cmd/lever`'s `decisionRelayAdapter`) before the row is built, so a value outside the pair never
reaches the wire. It is **not persisted**: the ledger keeps metadata only (the file header's
never-store rule), so the answer lives on the wire and in internal/web's own audit line.

**Why this does not widen R1.** R1 excludes policy writes — an `option_id`, a rule deletion, an
allowlist change. A decision from the closed pair `{allow, reject}` is none of those: it is the
answer to a prompt, not a policy. The field is validated, never free-text, and never an option id.
A wider wire is not additive and a narrower one is; this is a narrowing of what the wire could
already carry (the verb `decision` was always there) made explicit so the Target does not have to
infer the answer from the verb alone.

**What this does NOT decide.** Whether a remote human may approve at all — the owner's fork R3
records stays open. This addendum records the wire shape, not the policy.