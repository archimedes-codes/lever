---
status: current
last-verified: 2026-12-13
verified-by: web research + code read — 5 researcher angles, 2026-12-13 (worktree feature/production-hardening @ f8d7079)
task: tsk_c21f9ffe-f58b-49ca-ac0f-bbf46bf1c7b9
---

> **Citation banner (added 2026-12-14, on recovery):** `file.go:NNN` citations in this
> report are to the tree as at its research date `f8d7079`. The hardening implementation
> landed on `main` as `dfcbc63` **without this document** — the research commit
> (`f559c91`, branch `feature/production-hardening`) was never merged, so the file lived
> only on an unmerged branch while its findings were acted on. It is restored here because
> card `tsk_c21f9ffe`'s `research` artifact points at this exact path. Cite the **symbol**,
> not the line, and expect these three drifts, all verified against `main`:
>
> - `internal/auth/pairing.go` was **split** into `pairing.go` + `service.go`; the
>   `PairingService` symbols this report discusses now live in `service.go`.
> - `/readyz` shipped as `internal/server/handlers_readiness.go`, not the
>   `handlers_readyz.go` this report proposed. Same route, different filename.
> - `cmd/lever/sweeper_test.go` was **split** into `sweeper_background_test.go`,
>   `sweeper_join_test.go`, `sweeper_pairing_test.go` and `sweeper_session_test.go` — the
>   card-#29 follow-up that closed the shutdown-timeout flake this report confirms in §5b.
>
> Everything else in the file is a verdict on the tree **at** `f8d7079`, kept as written so
> the reasoning behind the shipped fixes stays legible. The verdicts are not re-verified;
> §5's items were closed by `dfcbc63` and the two follow-up commits after it.

> **Correction note (added 2026-12-15, card #43):** four claims in §5a and Gaps 3 do not hold
> against the tree as it now stands, and they are corrected here rather than in place because
> `docs/research/` is a record. (1) **The golangci-lint pin is `v2.15`, not `v2.13`** — measured
> against a 181-line `.github/workflows/ci.yml` at `054e7cb`: `version: v2.15` at `:174` and `:180`
> (two invocations, the second `--build-tags integration`), with `golangci/golangci-lint-action@v9`
> at `:172` and `:178`. The action version this report called "correct" is still correct; the pin it
> called stale was already bumped. (2) **Every `ci.yml` line number §5a quotes has moved** — `:103`
> and `:105` are now `:172`/`:174` and `:178`/`:180`, because the file gained the gofmt self-test,
> `timeout-minutes` and the second lint invocation. (3) **`.golangci.yml`'s `version: "2"` is at
> line 8, not line 9.** (4) **The `README.md:43-49` pointer does not resolve.** This report cites it
> twice (`:500-501` and Gaps 3, `:667`) as recording that local `make lint` is broken by the
> `nodwarf5` toolchain quirk; `grep -niE 'nodwarf|cannot type-check' README.md` returns **zero
> matches**, so there is no such note to cite. **The quirk itself is also no longer a blocker:
> `make lint` exits 0 on this box** against `go1.27.5-X:nodwarf5` (both invocations, `0 issues.`,
> measured 2026-12-15), and the runner's own two lint steps were green in CI run 49371555933. Full
> measurements and the delivery/CI facts they belong to are in card #43's
> `corrections-2026-12-15` artifact and in ADR 0011
> (`docs/decisions/0011-ci-runs-on-a-public-github-remote-and-blocks-merges.md`); the verdicts above
> stand as written against `f8d7079`.

# Production hardening & deferred debt cleanup — research

The settled question, in one sentence: **for each gap filed against lever's foundation
cards (query deadlines, IPv6 /64 keying, the pairing-code sweep, operational visibility,
and the small deferred fixes), what does the code actually say today, and what is the
fix shape consistent with lever's conventions?** Every item below was verified against
the tree at `f8d7079`, not from memory; two of the card's claims turned out to be stale
or wrong and are marked as such.

## Executive summary

All four runtime-hardening items are real, and three of them have trap-laden fixes that
a naive implementation would get wrong:

1. **Query deadlines (#24)** — lever has *zero* query deadlines on any database path
   except the claim route. `poolConfig()`'s doc comment (`internal/store/store.go:87-89`)
   claims a ~1-second failure bound the pinned driver (pgx v5.13.0) does not provide;
   pgxpool has no query-timeout field at all. The device-token hot path runs on
   bare `r.Context()`, so the deadline must be mounted *upstream of*
   `RequireDeviceToken` — the claim route's handler-level precedent does not transfer.
2. **IPv6 /64 (#28)** — confirmed open, and the fix is not a one-liner:
   `netip.Addr.Prefix(64)` on an IPv4-mapped address yields `::/64`, one global bucket
   for every IPv4 peer. `Unmap()` must come first. The resolver also returns a
   port-bearing string on the default (no-trusted-proxy) path, which decides where the
   canonicaliser can parse at all.
3. **Pairing-code sweep (#21)** — the schema already anticipated it (partial index
   `pairing_codes_live_idx`, `internal/store/migrations/0001_init.sql:57-58`), and the
   session sweeper is the exact sibling pattern to copy. Purge is hygiene, never
   correctness — the claim's `WHERE` clause already enforces expiry.
4. **Operational visibility (#15)** — `/healthz` cannot grow a store field (two tests
   pin its body), so `/readyz` is the right shape: 503 with no I/O when the store is
   disabled, a bounded Ping when present. For metrics, a hand-rolled JSON registry keeps
   the settled four-dependency set intact; Prometheus would be a fifth direct dependency
   plus ~12 new graph modules and is a board decision, not a PR.
5. **Small fixes** — verdicts per item in §5. Two claims are stale (the lint pin is
   v2.13 and the latest is now v2.16; the migration policy is *already* documented),
   one is wrong as stated (no build target produces `./lever`), one is already correct
   behaviour (the 204 `"null"` body is suppressed by net/http on the wire), and four
   are confirmed with a known one-line fix each.

The recommended implementation order and the traps for each item are in the findings.
The Gaps section names what planning must decide.

---

## Question 1 — DB query deadlines and the device-token hot path (#24)

### What the code says today

**lever enforces no query deadline anywhere.** The only `context.WithTimeout` on a
database path is the claim route (`internal/server/handlers_pairing.go:205-210`, armed
when `s.claimTimeout() > 0`; default `5s` from `LEVER_CLAIM_TIMEOUT`,
`internal/config/config_load.go:77`, pinned by `internal/server/claim_deadline_test.go:34-74`).
`pgxpool.Config` is set only for `MaxConns`/`MinConns`/`MaxConnLifetime`/
`MaxConnIdleTime`/`HealthCheckPeriod` (`internal/store/store.go:87-100`); `PingTimeout`,
`AfterConnect`, `RuntimeParams`, `statement_timeout` and `lock_timeout` appear nowhere.

**`poolConfig()`'s comment is false in three ways** (`internal/store/store.go:87-89`):

1. *"the driver's default 30-second connect timeout" — no such default exists.* pgxpool's
   floor is **2 minutes**, applied only when the conn config has no `ConnectTimeout`
   (`pgxpool/pool.go:290-293` in v5.13.0; `pgconn.Config.ConnectTimeout` has no default
   at all and is set only from the DSN's `connect_timeout`, `pgconn/config.go:40,521-532`).
2. *"fails a request in about a second" — no field lever sets can do that.* All five
   configured fields are concurrency ceilings, idle-connection janitors, or connection
   retirement — none bounds a request. `PingTimeout` is unset (default 0: "no separate
   ping timeout"), and **pgxpool exposes no query-execution timeout field at all** —
   acquire is bounded solely by the caller's context.
3. *"and slow" — the word names the case where the tuning has no effect.* A slow-but-
   connecting database passes `Acquire` from an idle connection and then waits in
   `Bind/Execute` indefinitely.

The repo already knows: `docs/decisions/0002-…md:135-139` files exactly this, and
`docs/research/device-token-verification.md:317-334` (F2.5) is the fullest analysis.
`internal/store/store_device_lookup.go:75` and `internal/server/handlers_devices.go:18`
both hand the work to this card.

**The device-token hot path is unbounded end to end.** `RequireDeviceToken`
(`internal/auth/pairing.go:249-325`) calls `verifier.VerifyDeviceToken(r.Context(), …)`
at `:261` — plain `r.Context()`, cancellation-only, no deadline — through
`internal/auth/scope.go:130-148` → `cmd/lever/pairing.go:121-127` →
`internal/store/store_device_lookup.go:188` (`pool.QueryRow`) plus a second round trip
for `touchLastUsed` (`:202-205`). Two statements per authenticated request, neither
bounded. `http.Server`'s timeouts (`internal/server/server.go:209-221`: ReadHeader 10s,
Read 60s, Write 90s, Idle 120s) do not help: `ReadTimeout` is a socket *read* deadline
inert once the body is read, and `WriteTimeout` fires on *write*, killing the connection
rather than producing a diagnosable 5xx. Go's `Request.Context` is
`context.WithCancel`, never `WithTimeout` (Go 1.27.5 `src/net/http/server.go:2054-2056`).

With `MaxConns: 10` and no deadline, a stalled DB parks 10 connections and one goroutine
per in-flight request; `ThrottleBacklog` sheds only at 256+128 — 384 hung requests
before the first 429.

### Recommended approach

**A. A request-scoped deadline middleware mounted *outside* `RequireDeviceToken`.**
This is the single change that covers the hot path: the store receives the ctx by value,
so anything injected upstream reaches every hop with zero store-side change. Placement:
per-group, before `s.requireDeviceToken()`, in `internal/server/routes.go:121-124` and
`:178-181` — the `ARCHITECTURE.md:160-163` "one line per route" shape extended to a
group, and it leaves `/healthz` outside every limit (`ARCHITECTURE.md:155-158`).
**The claim route's handler-level shape cannot be copied**: the auth middleware has
already run by handler time, so a handler-level deadline would leave `RequireDeviceToken`'s
lookup unbounded — the exact hot path in question. `internal/web`'s session path
(`internal/web/middleware.go:91` → `SessionByID`) has the identical hole and needs its
own line.

Status-code decision needed: `chi/middleware.Timeout` writes **504** unconditionally
(`chi@v5.5.0/middleware/timeout.go:32-47`), but the claim path deliberately refuses 504
(`claim_deadline_test.go:60-63`: "inventing 504 would add a status the API has never
carried"). A local middleware preserving the 500-via-default-arm precedent is the
alternative. Note chi's own warning: handlers must select on `ctx.Done()` or the signal
is ignored — lever's handlers never do, so the *query* is bounded and the handler returns
on its own, which is fine for a single `QueryRow` and not for anything longer.

**B. A pool-side backstop for paths middleware cannot reach** — migrations
(`internal/store/migrations/runner.go:155-247`, process ctx), the boot `pool.Ping`
(`internal/store/store.go:125`), `mintpair`. Set `PingTimeout` positive (pgx's doc names
the exact benefit: leaving room to retry acquisition) and install a session
`statement_timeout` via `AfterConnect` or `RuntimeParams`. This is also the only defence
against "client gave up but Postgres keeps executing".

**C. Keep the claim route's handler-level deadline as-is.** It is pinned by tests and
documented in README; nesting an inner deadline inside an outer one fires whichever is
first — harmless.

**Fix `poolConfig()`'s comment in the same change** — and the same false claim repeated
at `internal/store/store_test.go:145-146`.

### Value ranges (control plane, no reports/exports/streaming)

- Per-request middleware budget: **5–10 s** (matches `LEVER_CLAIM_TIMEOUT`'s 5 s default;
  below 1 s fails cold dials — `MinConns: 0`; above 15 s is meaningless against the
  5 s `ThrottleBacklog` queue and 90 s `WriteTimeout`).
- DB-only sub-budget: **1–3 s** (one indexed point query against a partial unique index).
- Server-side `statement_timeout`: **10–30 s** — deliberately *longer* than the client
  budget so it is a backstop for orphaned statements, not a competitor. Per-session or
  per-role; Postgres explicitly warns against `postgresql.conf`
  (postgresql.org/docs/current/runtime-config-client.html#GUC-STATEMENT-TIMEOUT).
- `PingTimeout`: **1–2 s**. `connect_timeout` stays operator-controlled (DSN).

### Traps

1. **pgx `Begin` does not auto-rollback on context cancellation** — "the context only
   affects the begin command" (pgxpool `Pool.Begin` doc). The claim transaction
   (`internal/store/store_pairing.go:244-245`) would leak an open transaction on a
   middleware-deadline expiry; Postgres holds it until `idle_in_transaction_session_timeout`
   (unset). Pair any request deadline with `idle_in_transaction_session_timeout`.
2. **Error identity**: a server-side `statement_timeout` surfaces as `*pgconn.PgError`
   SQLSTATE `57014`, and `errors.Is(err, context.DeadlineExceeded)` is **false** — a
   different type from the one `claim_deadline_test.go:52` pins. Any timeout
   classification must handle both.
3. **`touchLastUsed` swallows its error** (`internal/store/store_device_lookup.go:202-205`
   — logs Warn, request still succeeds). Decide whether a deadline makes that silent or
   a real failure.
4. **Nothing tests any of this today** — `TestPoolDefaultsAreApplied`
   (`internal/store/store_test.go:144-160`) checks three positive fields and no deadline.
   `claim_deadline_test.go` (fake that blocks on ctx) is the template for a
   device-path equivalent.
5. A DB error on the device path is a **500, never a 401**
   (`internal/server/handlers_devices.go:130-137`); a `DeadlineExceeded` landing in the
   default arm matches the claim path's pinned mapping.

---

## Question 2 — IPv6 /64 canonicalisation of the attempt-budget key (#28)

### What the code says today

The resolver produces a **string**, and its two paths produce *different shapes*
(`internal/server/clientip.go`):

- untrusted peer / no trusted proxies → **`r.RemoteAddr` verbatim, WITH port**
  (`clientip.go:142`; pinned at `clientip_test.go:86-94` asserting `"192.0.2.1:1234"`).
  This is the **default** path — `LEVER_TRUSTED_PROXIES` unset.
- trusted peer → **host only, NO port** (`clientip.go:218`; pinned at
  `clientip_test.go:133-149` asserting `"203.0.113.9"`).

The attempt budget keys on that raw string:
`Limiter.Allow(ctx, ClientIPFrom(ctx), now)` at `internal/server/claim_budget.go:94`;
the login budget does the same at `cmd/lever/login_budget.go:116,121` (with its own
empty-string fallback to `r.RemoteAddr`, `:117-119`). `internal/ratelimit` is a pure
string-keyed bucket holder — `grep -rniE 'netip|ipv6|canonical|mask' internal/ratelimit/`
returns **nothing** (verified 2026-12-13), exactly the grep `ARCHITECTURE.md:273` and
`docs/decisions/0004-…md:218` cite as proof the hole is open. ADR 0004:214-218 names
the SLAAC-rotation bypass as a filed, open gap.

### The fix shape — and the two traps that make it not a one-liner

New file `internal/ratelimit/canonical.go` with one exported function
`CanonicalizeClientAddress(addr string) string`, applied at **two** call sites:
`claim_budget.go:94` and `login_budget.go:121`. `internal/ratelimit` owns key semantics
(its package doc already says it "consumes the string it is handed and never produces
it", `limiter.go:75-87`); putting it in `internal/server` would leave the login budget
un-canonicalised, because `internal/web` may not import `internal/ratelimit`
(`login_budget.go:17-24`). Keeping `ClientIPFrom` raw matters too: it is also the
`"remote"` log field (`claim_budget.go:177`, `middleware.go:174`), and an operator
investigating a /64 needs the full address.

Shape (each step load-bearing):

```
1. TrimSpace, then netip.ParseAddr(addr).
2. On error → return addr unchanged.   // "" and garbage never invent a key
3. If Is4In6() → Unmap()               // trap 1, below
4. If Zone() != "" → WithZone("")      // NIC-name unbounded key space otherwise
5. If Is4() → return String()          // IPv4 keyed whole — never mask to /32
6. Prefix(64), then Masked().String()  // "2001:db8:1:2::/64"
```

**Trap 1 — `Prefix(64)` on an IPv4-mapped address is `::/64`.** Verified from stdlib
source (`net/netip/netip.go:679-699` + `uint128.go:20-22`): for `::ffff:1.2.3.4` the top
64 bits are zero, so the mask zeroes everything — **one bucket for every IPv4 peer on
the box**. `Unmap()` must come first. A reviewer looking only at `go-chi/httprate`'s
`Mask(CIDRMask(64,128))` will miss this, because httprate happens to check `To4()` before
masking. **This is the highest-severity trap in the card**: the regression test
(`CanonicalizeClientAddress("::ffff:192.0.2.1") != CanonicalizeClientAddress("::ffff:198.51.100.9")`)
must exist or the card ships the global-bucket bug.

**Trap 2 — the default path's key carries a port.** `netip.ParseAddr("192.0.2.1:1234")`
*fails*, so every default-path IPv4 client falls through to "return unchanged" —
*accidentally correct* for IPv4, but it means the IPv6 branch is only ever exercised on
the trusted-proxy path unless tests drive a bare IPv6 `RemoteAddr` (e.g.
`[2001:db8::1]:1234`-style handling via `net.SplitHostPort` before parse, matching
`clientip.go:132`) or a trusted-proxy allowlist. Decide explicitly which.

### Why /64 and why canonicalise the text at all

- SLAAC temporary addresses rotate the low 64 bits within a /64 precisely to defeat
  per-address correlation (RFC 8981, obsoletes RFC 4941). A /64 is the smallest block
  guaranteed to be one subscriber (RFC 6177 / BCP 157: "at least one /64").
- Industry keys IPv6 rate limits at /64 (Akamai, Cloudflare) and `httprate`'s
  `CanonicalizeIP` is the reference implementation — **but do not import it**: it is not
  in `go.mod`, and AGENTS.md fixes the direct-dependency count at four and calls the set
  settled. Hand-rolling ~15 lines is the in-convention move.
- **Textual aliasing is a second, independent bypass**: uppercase vs compressed vs
  expanded encodings of one address produce different strings and therefore different
  buckets. A real CVE for exactly this pair of bugs: GHSA-p6v2-xcpg-h6xw / CVE-2026-45364
  (Better Auth), fixed by collapsing v4-mapped to IPv4 *and* applying a /64 mask.
  Parsing to `netip.Addr` and re-rendering with `Addr.String()` kills the aliasing
  vector for free.
- Naming: `CanonicalizeClientAddress`, not `remoteIP`-anything — `CONTEXT.md:34-37` bans
  "IP / remote IP / source IP" in identifiers.

### Tests (TDD — the flood test fails today, which is the "watch it fail" step)

1. **Rotation proof** (table): addresses sharing a /64 — mixed case, expanded,
   v4-mapped-as-IPv6 — all canonicalise to one identical string; a different /64 differs.
2. **`::/64` regression pin** (trap 1's test — must exist).
3. **IPv4-untouched pin**: distinct IPv4s stay distinct; no `/` in the result.
4. **Unchanged-on-junk pin**: `""`, `"not-an-ip"`, `"192.0.2.1:1234"` come back
   byte-identical.
5. **Zone pin**: `fe80::1%eth0` and `fe80::1%ens18` yield the same key.
6. **End-to-end**: a flood whose `RemoteAddr` rotates the low bits of one /64 is refused
   after Burst — model on `claim_budget_test.go:450-485` driving `req.RemoteAddr` per
   request. **This test fails today.**
7. Existing exact-string pins must keep passing: `claim_budget_test.go:345` (key
   `"192.0.2.1:1234"`), `limiter_test.go:382`, `cmd/lever/login_budget_test.go:113`.

### Behaviour change worth one ADR line

/64 keying is a *tighter* bound on legitimate users: at defaults, 5 claims per 2 minutes
now covers a whole household or office. lever's own comment at `clientip.go:99-107`
rejects stripping the IPv4 port precisely because it would "collapse many clients behind
one NAT onto a single bucket, which is a stricter bound on legitimate users than
anybody asked for" — the same argument applies to /64 and is not answered anywhere in
the repo. It probably still wins (2^64 addresses is not a bound anyone asked for
either), but it is a decision, not a bug fix; consider whether `LEVER_CLAIM_BURST` needs
raising. Also: hardcode `64` as a named constant with the widening path documented
(RIPE-690 suggests /56 for homes; httprate's doc says widen yourself).

Docs owed in the same change: `ARCHITECTURE.md:270-274` and `ADR 0004:214-218` both
state the gap is open and cite the grep that will start matching; per the repo's own
convention (`ADR 0004:219-223`), append the reversal beside the original text. Close
`docs/research/tls-deployment-topology.md` gap 3 (`:699-714`).

---

## Question 3 — Pairing-code expiry sweep (#21)

### What the code says today

- **Nothing deletes `pairing_codes` rows.** `grep -rn "DELETE FROM pairing_codes"` →
  nothing. The design doc deferred it explicitly
  (`docs/research/pairing-codes-design.md:50,179`: "Not in this card … Record as a
  backlog card") and settled the policy: "Expired rows: stamp and keep, no delete"
  (`:178`) — expiry correctness lives in the claim's `WHERE` clause
  (`claimSQL`, `internal/store/store_pairing.go:91-95`), "so a sweep is hygiene, never
  correctness, and the claim is correct with zero rows swept" (`:126-128`).
- **The schema anticipated the purge**: `pairing_codes_live_idx ON pairing_codes
  (expires_at) WHERE consumed_at IS NULL` (`internal/store/migrations/0001_init.sql:57-58`),
  whose comment names "expiry sweeps" as a consumer.
- Codes are single-use with a 10-minute TTL (`auth.PairingCodeTTL`,
  `internal/auth/pairing.go:47-53`), and rows are credential-shaped (hashes) — the real
  reason to purge.
- **The sweeper pattern is settled law**: three sweepers exist (claim budget, login
  budget, sessions), all owned and joined in `cmd/lever` — "internal/server MUST NEVER
  START ONE OF THESE" (`cmd/lever/sweepers.go:1-11`); joins happen in
  `runBackgroundSweepers` (`cmd/lever/sweepers.go:150-208`) before the store closes
  (LIFO defer ordering, `cmd/lever/main.go:428,462-468`); each sweep runs under
  `context.WithoutCancel`; a failed sweep is logged at Error and the sweeper keeps
  running (`sweepers.go:85-96`). The session sweeper (`runSessionSweepLoop`,
  `sweepers.go:62-81`) is the exact sibling: store-backed, interval from config
  (`LEVER_SESSION_SWEEP_INTERVAL`, default 1h), sweep-on-the-way-out.
- Sweeper capability is a local interface in `cmd/lever` (`sessionSweeper`,
  `sweepers.go:98-106`) — the store method never crosses as a store type.

### Recommended approach

1. **Store**: `deleteExpiredPairingCodesSQL = "DELETE FROM pairing_codes WHERE
   expires_at <= now() AND consumed_at IS NULL"` + `func (p *PG) DeleteExpiredPairingCodes(ctx)
   (int, error)` mirroring `DeleteExpiredSessions` (`internal/store/store_sessions.go:401-410`):
   nil pool → wrapped `ErrDisabled`, `RowsAffected()` as count, nothing logged. The
   `consumed_at IS NULL` term is semantically redundant (claims require unexpired, so
   consumed rows can never be expired) but **index-necessary**: the planner "does not
   have a sophisticated theorem prover" and needs the partial index's predicate written
   into the query (postgresql.org/docs/current/indexes-partial.html).
2. **Composition root**: add a `pairingSweeper` capability interface + a
   `runPairingSweepLoop` clone of `runSessionSweepLoop`, wired as a field of the existing
   `backgroundSweepers` struct — **not** a fourth defer or call site;
   `runBackgroundSweepers` exists so the join order stays one place. Nil when there is
   no `*store.PG` (the no-database boot property, AGENTS.md).
3. **Interval**: either derive from `auth.PairingCodeTTL` (ratelimit style, no new env
   key) or `LEVER_PAIRING_SWEEP_INTERVAL` default `1h` (session style). Volume is tiny
   and correctness does not depend on it; either is defensible — the plan decides.
4. **No-LIMIT vs batching**: in-tree precedent is the unbounded DELETE with an honest
   count (`store_sessions.go:203-209`); external practice batches large backlogs. For a
   10-minute-TTL table purged hourly, unbounded is fine — quote the count-semantics
   argument whichever way it goes.

### Tests (no sleeping anywhere)

- **SQL-shape pin** copying `TestSessionSweepSQLDeletesOnlyExpired`
  (`internal/store/store_sessions_test.go:394-416`), plus the new `consumed_at IS NULL`
  term.
- **Integration test** (//go:build integration): expire rows on the DB clock
  (`UPDATE … SET expires_at = now() - interval '1 day'`, the established trick at
  `store_sessions_lifecycle_integration_test.go:249,464`), assert count, assert live
  rows survive, assert a claim still works after. Copy
  `TestDeleteExpiredSessionsRemovesOnlyExpired` (`:438-484`) including "second sweep
  returns 0".
- **Join/wiring tests**: a `fakePairingSweeper` double mirroring `fakeSessionSweeper`
  (`sweeper_test.go:284-297`); extend `TestRunBackgroundSweepersJoinsEveryGoroutine`
  (`:358`) — that test is explicitly the guard for "a future card added a fourth sweeper
  and forgot to join it"; add the nil-field no-database case (`:418` pattern).
- **If touching `startAppWithLimiter`'s stop func (`sweeper_test.go:133-135`), apply the
  `+2s` headroom** that `main_test.go:172` already uses — see §5b; that is the known
  flake and any new wiring test inherits it.

Docs owed: `ARCHITECTURE.md:206-208` ("Seams left open on purpose") and
`docs/research/pairing-codes-design.md:179` claim the gap; update both in the same
change (this repo treats dangling doc references seriously — commit `d717006`).

---

## Question 4 — `/readyz` and basic server metrics (#15)

### What the code says today

- `/healthz` is `200 {"status":"ok"}`, registered "outside every limit"
  (`internal/server/routes.go:43-45`, handler `internal/server/handlers_health.go:29-31`),
  and its handler doc already states this card's design: "Database reachability belongs
  on a separate admin route, where a slow Postgres cannot make the process look dead"
  (`handlers_health.go:5-10`). **It cannot grow a store field**:
  `TestHealthzBodyShape` pins exactly one field and
  `TestHealthzReportsDatabaseStateWithoutFailing` pins that `disabled` never appears in
  the body (`internal/server/handlers_health_test.go:54-83`) — the guardrails working as
  designed. The no-Postgres boot property is pinned by ~15 tests across
  `internal/server/server_test.go:97-113`, `cmd/lever/main_test.go:200-286`,
  `cmd/lever/pairing_test.go:88-135`, `lever.service` (`postgresql.service` in `After=`,
  not `Requires=`), and `docs/research/tls-deployment-topology.md:522`.
- **The readiness seam already exists**: `Store` has `Ping(ctx)`, `Connected()`,
  `Driver()` (`internal/store/store.go:38-52`). The store is **never nil** with no
  database — it is `*store.Disabled` (`store.go:66-71`), and `Disabled.Ping` returns
  `ErrDisabled` (`:191-192`). So `/readyz` branches on `errors.Is(err, store.ErrDisabled)`
  — a sentinel, per AGENTS.md — never a nil check, never a string comparison.
- Boot asymmetry: no DB configured ⇒ boot succeeds; DB configured but unreachable ⇒
  `buildApp` fails, `main` exits 1 (`cmd/lever/main.go:110-118`, pinned at
  `main_test.go:305`). Migrations are **not** a boot precondition (`run()` never calls
  `migrations.Up`), so an un-migrated schema is reachable — `migrations.CheckStatus`
  exists (`internal/store/migrations/runner.go:264-293`) but is a second query per probe;
  leave it out of v1 and record why.
- Pool stats are reachable via `PG.Pool().Stat()` but "Handlers must not use it"
  (`store.go:148-150`) and `internal/server` never imports pgx (`ARCHITECTURE.md:45-47`)
  — a pool-stats metric needs a new narrow seam and is a clean follow-on, not v1.

### Recommended approach

**`GET /readyz`** in `internal/server/handlers_readyz.go`, registered beside `/healthz`
(`routes.go:43-46`), outside every group and outside every throttle:

- Store absent (`errors.Is(err, store.ErrDisabled)` or `!Connected()`): **503**
  `{"status":"not_ready","store":"disabled"}`, **no I/O**. 503 is the in-tree convention
  for a missing collaborator (`handlers_pairing.go:163-169`,
  `handlers_devices.go:104-111`, `handlers_seams.go:11-16`) — and 200 would be a lie:
  an orchestrator would route traffic to a process whose every DB route answers 503.
  The Kubernetes guidance is explicit that readiness exists to keep traffic off pods
  that can only answer errors (kubernetes.io/docs/concepts/workloads/pods/probes).
- Store present: `Ping` under its own explicit `context.WithTimeout` (~1–2 s, the
  claim route's per-route-deadline shape, `handlers_pairing.go:197-210`). Ok ⇒ **200**
  `{"status":"ready","store":"postgres"}`; err ⇒ **503** with a fixed message, error
  logged server-side, **never echoed** — `respond.go:42-47` requires fixed strings and
  `redactURLErr` is unexported and not applied on the `PG.Ping` path (`store.go:153-162`).
- `/healthz` stays exactly as it is: liveness, never touches the DB. K8s' liveness
  caution ("must NEVER depend on something outside the process") backs the split;
  kube-score's counter-voice (dependency checks in probes can make a DB outage worse)
  applies to *liveness*, not readiness, but argues for keeping the Ping bounded and
  optionally caching the result ~1–5 s against a probe storm.

**`GET /metrics`** — hand-rolled JSON registry, **no new dependency**. Measured cost of
the alternative: `prometheus/client_golang` would be a **fifth direct dependency** plus
~12 new graph modules (client_golang v1.25.0's own go.mod: client_model, common, procfs,
protobuf, xxhash, json-iterator, …), its `text/plain; version=0.0.4` exposition format
collides with `respond.go:10-14`'s one-Content-Type contract, and AGENTS.md:104-114
routes settled-set changes "on the board, not in a PR". Nothing metrics-adjacent is in
`go.mod`/`go.sum` today (verified by grep). Payload for v1: requests by **route pattern**
+ status class, duration count+sum, in-flight, store driver/connected, version/commit,
uptime. Label on `chi.RouteContext(…).RoutePattern()` (`middleware.go:175`), **never**
`r.URL.Path` — the path carries device ids and the pattern is the low-cardinality
counterpart (`middleware.go:120-125`). One middleware in the existing chain
(`middleware.go:79-86`). Keep metric names/labels stable so a later Prometheus port is
mechanical — the path `/metrics` is the durable part.

Placement follows `ARCHITECTURE.md:105-114` ("Adding an endpoint"): new subject ⇒ new
files (`handlers_readyz.go`, `handlers_metrics.go`, `metrics.go` for the registry),
handlers read `s.deps` and answer via `respondJSON`/`respondError`. The registry is
explicit Server-field state with atomics — a package-level global fights this repo's
inject-through-Deps habit (`server.go:38-41`), and `make ci` runs `-race`.

### Tests

1. `handlers_readyz_test.go`: `store.NewDisabled()` ⇒ **503**, fixed message — **and in
   the same test assert `/healthz` is still 200** (the regression pin for the constraint).
2. A `fakeStore` with a settable Ping error (the repo already builds such fakes:
   `pairing_fake_store_test.go`, `devices_fake_store_test.go`): ok ⇒ 200; err ⇒ 503 and
   the error string absent from the body.
3. HEAD/POST method pins mirroring `web_mount_test.go`'s `/healthz` cases.
4. Extend `TestRouterServesAllRegisteredGroups` (`server_test.go:169-230`) with
   `{GET, "/readyz", 503}` and `{GET, "/metrics", 200}` — the route table is the contract.
5. `cmd/lever/main_test.go` over a real socket, no DB: `/readyz` 503 **and** `/healthz`
   200, beside `TestAppAnswersHealthzOverRealHTTP` (`:200`).
6. Registry unit tests race-clean under `-race`; exact body-shape test in the
   `TestVersionBodyShape` style; a "never rate-limited" pin mirroring
   `claim_budget_mount_test.go:62-90`.

### Risks

1. **No consumer exists yet** — no Kubernetes manifests, `lever.service` has no
   `WatchdogSec=`, no Docker `HEALTHCHECK`. This card ships an endpoint, not a wired
   probe; the ADR should say so.
2. **Log amplification**: monitoring paths are inside the global chain, so every probe
   writes a request record (`middleware.go:146-176`); a 5 s probe on three paths is
   ~50k records/day/instance. Either exclude monitoring paths from `requestLogger` or
   accept and document it — and do **not** add a limiter to compensate
   (`ARCHITECTURE.md:155-158`).
3. The Ping-per-probe timeout is non-optional *today* because `poolConfig` sets no
   `ConnectTimeout` and pgxpool defaults to 2 minutes — a blackholed DB holds a Ping up
   to two minutes (this also affects boot: `openPool`'s `pool.Ping` at `store.go:125`
   runs on the signal ctx with no deadline). Fixing `poolConfig` is Question 1's job;
   the readiness handler must not inherit the hole.

---

## Question 5 — the small deferred fixes (#23, #11, #16, #20)

### 5a. CI golangci-lint pin — **claim STALE (wrong target)**

The pin is `version: v2.13` (`.github/workflows/ci.yml:105`), action `@v9` (`:103`).
**v2.15.0 exists** (released 2026-10-16) **but v2.16.0 is the current latest**
(2026-12-09) — "bump to v2.15" is already outdated as a target. Action `@v9` is correct
(supports golangci-lint ≥ v2.1.0). **Fix**: bump to the latest stable v2.x at
implementation time, verified against the releases page; re-run `make lint` — remembering
README.md:44-49 records that local `make lint` is broken by the `nodwarf5` toolchain
quirk (card #11), so verification may need CI or a stock Go build. `.golangci.yml:9`
declares `version: "2"` — no config rewrite expected; `errcheck` is enabled, so watch
for linter drift (v2.15 bumped errcheck 1.20→1.30).

### 5b. sweeper_test.go shutdown-timeout flake — **CONFIRMED, one-line fix exists in the sibling**

`cmd/lever/sweeper_test.go:133-135` asserts `elapsed > cfg.ShutdownTimeout` with **no
headroom**, while the identical assertion in `cmd/lever/main_test.go:164-173` carries
`+2*time.Second` and the explanatory comment: Serve's watcher starts the drain only
*after* observing cancellation, and the drain is allowed the full `ShutdownTimeout`, so
cancel-to-return legitimately exceeds the budget by the watcher's wake-up latency. The
flake trips under `-race` on loaded CI via `TestStartAppWithLimiterJoinsTheSweeperOnCancellation`
(`sweeper_test.go:247`). **Fix**: copy the `+2s` form and comment from `main_test.go`.
If a third copy is ever needed, lift the constant into one shared helper.

### 5c. Device-token hash duplication (#20) — **CONFIRMED identical, but forced; the only legal dedup is a new leaf package**

`auth.HashToken` (`internal/auth/pairing.go:189-192`) and store's `hashToken`
(`internal/store/store_pairing.go:411-414`) are byte-identical (sha256 + hex). The
duplication is **deliberate and force-documented** (`store_pairing.go:395-410`: "The
duplication of auth.HashToken is FORCED, not lazy"): `internal/store` must NEVER import
`internal/auth` (asserted in prose across `store_pairing.go:16`, `store_errors.go:4`,
migration SQL, `ARCHITECTURE.md`), and `internal/auth` imports nothing of ours
(`pairing.go:10-12`). Both sides are already pinned against **published** SHA-256 vectors
by independent suites (`auth/pairing_test.go:13,56`;
`store/store_pairing_test.go:711`, deliberately non-circular per `:704-709`) — so the
card's "cross-test" half is already satisfied, and the cross-package equality is
untestable by design (`store_pairing_test.go:573`).

**Options**: (1) leave as-is — 2 lines, double-pinned, double-hash hazard documented
(`store_pairing.go:30-37`); (2) a new stdlib-only leaf package (e.g.
`internal/tokenhash`) imported by both — the **only** shape that both dedups and keeps
the direction legal, at the cost of a new package and rewording ~15 comment blocks that
say "store must never import auth" (the rule survives; only the wording needs a
leaf-package caveat); (3) move to one side — illegal. **Recommendation**: option 1 or 2
is the plan's call; there is no free lunch, and the current state is safe.

### 5d. Forward-only migration policy (#16) — **claim WRONG: already documented**

`ARCHITECTURE.md:191-199` ("Rolling back") states the policy; every migration SQL file
restates it (`0002_users_and_owner.sql:29,82`; `0003:69`; `0004:14`; `0005:47`);
`Down()` returns `DownUnsupported` with the error text pointing at ARCHITECTURE.md
(`internal/store/migrations/runner.go:36-47,256-262`, pinned at
`migrations_test.go:342-347` and `cmd/lever/main_test.go:464-465`); `make migrate-down`
surfaces the reason (`Makefile:143-147`). What is arguably missing is a *decision
record*: `docs/decisions/` holds 0001–0005, **0006 is free**, and an ADR
(`0006-forward-only-migrations.md`) would qualify under AGENTS.md's convention. The
sentinel's name stays as-is (renaming explicitly declined, `runner.go:44-47`).

### 5e. Split `internal/auth/pairing.go` — **CONFIRMED (649 lines); split proposal below**

The file already shows the precedent in action (`scope.go` was split out for exactly
this reason, `scope.go:3-9`). Proposed split — seams are already declared types, so no
caller changes:

| New file | What moves | ~Lines |
|---|---|---|
| `pairing.go` (residue) | package doc, consts/prefixes (35-63), sentinel taxonomy (65-127), `Device` + context plumbing + `TokenVerifier` (130-181) | ~200 |
| `token.go` | `HashToken`/`TokenMatches`/`constantTimeEqual` (183-204) + minting `NewDeviceToken`/`NewPairingCode`/`mint` (206-226) | ~70 |
| `middleware.go` | `RequireDeviceToken`, `unconfiguredVerifier`, `bearerToken` (228-362) | ~140 |
| `pairing_service.go` | `PairingStore` interface, `PairingService`, constructor, `sanitizeDeviceName`, four service methods (364-649) | ~300 |

**Test split (mirror rule)**: `token_test.go` (hash/mint tests), `middleware_test.go`
(RequireDeviceToken tests + fakeVerifier); `pairing_service_test.go` and
`pairing_service_mint_test.go` move with the renamed file; `pairing_fake_store_test.go`
(226 lines) is shared by the service tests — the three test files must move together or
the build breaks.

**`internal/store/store_pairing_test.go` (758 lines) has the same problem, worse**: it
covers **two** production files (`store_pairing.go` 414 + `store_device_lookup.go` 272).
The lookup half's tests (`TestTouchSQLShape` :452, `TestLastUsedThrottleWindowIsAWindow`
:531, `TestScopedLookupIsTheOneSiteThatStampsLastUsedAt` :576) belong in a new
`store_device_lookup_test.go`, per the mirror convention `store_devices_test.go:16-19`
already states.

### 5f. `respondJSON` 204 `"null"` body — **ALREADY CORRECT behaviour; close won't-fix**

The only 204 path is `revokeCurrentDevice` (`internal/server/handlers_devices.go:178`).
`respondJSON` marshals nil → `"null"` into the recorder, but the handler doc
(`handlers_devices.go:147-155`) documents the measured reality: net/http suppresses a
204's payload at the transport, so a real client sees an empty body (RFC 7230), and
`handlers_devices_test.go:270-296` pins exactly this. No other 204 exists anywhere.
Optional cosmetic `respondNoContent` helper would change what httptest recorders observe
and buy nothing — mark closed with the rationale.

### 5g. Nil-verifier 503 comments — **CONFIRMED stale, three sites**

1. `internal/server/handlers_seams.go:44-46`: "pairing is a later card" — pairing
   shipped long ago (`cmd/lever/main.go:256-265`); the nil case is now only the
   no-database degrade. Rewrite to name the degrade.
2. `internal/server/routes.go:117-118`: "until pairing supplies a verifier" — same
   staleness.
3. `internal/auth/pairing.go:70`: `ErrNotImplemented`'s message says "pairing is a
   later backlog card" — the only runtime-visible string change in this whole card;
   safe (no `errors.Is` on text; only a substring check at `pairing_test.go:385`) but a
   deliberate decision, not a drive-by.

The *current*-behaviour comments (`server.go:52-55`, `auth/pairing.go:239-248`) are
accurate and tested — leave them.

### 5h. Stale chi version comment — **CONFIRMED, four sites**

`go.mod:45` pins chi **v5.5.0**; four code comments still cite "pinned chi v5.2.3":
`internal/server/claim_budget.go:53`, `internal/server/routes.go:57`,
`internal/server/server.go:104`, `internal/server/web_mount_test.go:143`. Fix: drop the
version ("the pinned chi") so the comment cannot go stale again — the measurements they
claim (Mount copies NotFound/MethodNotAllowed; RoutePattern export) are
version-independent and re-pinned by `web_mount_test.go` itself. Do **not** touch the
v5.2.3 mentions in `docs/research/*` or `ADR 0004:185-191` — they are historical records
of the bump, and ADR 0004 is the record of it.

### 5i. `.gitignore` `./lever` — **claim WRONG as stated; optional hygiene**

No build target produces `./lever`: `Makefile:21` sets `BIN := bin/lever`, `make build`
(`:45-49`) writes `bin/lever`, which `/bin/` already ignores (`.gitignore:1-3`); the
Dockerfile builds to `/out/lever` inside the image. The only way to get a root-level
`./lever` is a bare `go build ./cmd/lever` (Go's default names it after the package
dir), which README.md:67-69 discusses as the unstamped-build path. If the card wants
belt-and-braces: add root-anchored `/lever` (not bare `lever`, which would match any
path segment) with a comment saying it covers the unstamped build. Low value, zero risk,
plan's call.

### 5j. `internal/ratelimit` guard tests — **CONFIRMED: one documented invariant has no guard**

`limiter.go:196-199` sets `e.lastSeen = now` **unconditionally, on denied attempts too**,
with the documented reason: "an address that stays over budget and stops knocking must
still age out, or it is budget-free forever." No test pins this — `TestSweepEvictsOnlyEntriesIdleBeyondARefill`
(`sweep_test.go:30-33`) sets up its entries with all-allowed Allow calls, so the
denied-aging path is never exercised. A regression moving `lastSeen` into an
allowed-only branch would keep every existing test green while reintroducing the
bug (drained once → silent → instantly fresh). **Fix (TDD, one test in `sweep_test.go`)**:
build a limiter (Burst 1, Interval 2m), Allow twice (second denied), advance past the
refill threshold, Sweep → expect eviction; plus a negative control (last touch a denial
at `now − threshold + 1m` survives). Stdlib-only, synthetic-time, matching package
conventions.

---

## Unresolved contradictions

1. **504 vs the claim path's status precedent** (Question 1). `chi/middleware.Timeout`
   writes 504; `claim_deadline_test.go:60-63` records a deliberate refusal to add 504.
   Both positions are defensible; the plan must pick one and say why. Nothing in the
   tree settles it.
2. **/64 keying vs lever's own NAT argument** (Question 2). `clientip.go:99-107`
   rejects stripping ports because it would be "a stricter bound on legitimate users
   than anybody asked for"; /64 keying does the same thing to IPv6 households. The
   industry consensus (Akamai, Cloudflare, httprate, the Better Auth CVE fix) is /64
   anyway, but lever's internal argument is unanswered — one ADR line should record the
   resolution.
3. **Unbounded DELETE vs batching** (Question 3). In-tree precedent is unbounded with
   an honest count; external practice batches large backlogs. Volume makes this
   academic for pairing_codes, but the choice should be written down, not inherited.

## Gaps

1. **Planning must decide**: the timeout status code (504 vs default-arm 500); the
   sweep interval source (derived vs `LEVER_PAIRING_SWEEP_INTERVAL`); the hash-dedup
   option (leave vs `internal/tokenhash` leaf); whether `/lever` goes in `.gitignore`;
   whether an ADR 0006 for forward-only migrations is wanted at all (the policy is
   already documented — the ADR would be a record, not new information).
2. **Two traps must become failing tests first** (AGENTS.md is TDD-mandatory): the
   `::ffff:` → `::/64` collapse (Question 2 trap 1) and the SLAAC-rotation flood
   (Question 2 test 6 — fails today). The implementer should write both and watch them
   fail before trusting any reading, including this one.
3. **Nothing in the repo verifies the golangci-lint bump** locally — README.md:44-49
   records the `nodwarf5` quirk; CI is the honest gate.
4. **Adjacent open items this card must NOT claim to close**: ADR 0004's other gap
   (a trusted proxy's XFF value is still whatever the proxy says — /64 keying does not
   help there), and the pool-stats metric (needs a new seam; follow-on).
5. **No consumer wired for `/readyz`** (no k8s manifests, no systemd watchdog) — the
   endpoint ships ahead of its consumer; say so in the ADR.

## Next step

Plan from this report — a session started from the card reads this file (it is the
card's `spec_path`) and produces the implementation plan. Suggested order, cheapest
first and each independently shippable: §5's confirmed one-liners (5b, 5c, 5g, 5h,
optionally 5i), then 5e's splits (pure moves), then Question 3's sweeper (copy the
session pattern), then Question 2's canonicaliser (TDD, trap tests first), then
Question 1's deadlines (the largest change — middleware + pool backstop + comment
fix), then Question 4's `/readyz` + metrics (largest new surface). The card's
done-when requires all of them merged with `make ci` green; the repo has no git remote,
so merges are local squash-merges per `after-tasks: review-loop` in AGENTS.md.

## Evidence

- **Local code**: every `repo:path:line` citation above was read at `f8d7079` in the
  `feature/production-hardening` worktree; the load-bearing ones (lint pin v2.13,
  `sweeper_test.go:133` bare assertion vs `main_test.go:172` headroom, four v5.2.3
  comment sites, `pairing.go` 649 lines, zero `netip`/`canonical` hits in
  `internal/ratelimit`) were re-verified by direct grep on 2026-12-13.
- **Driver/stdlib source**: pgx v5.13.0 module cache (`pgxpool/pool.go`,
  `pgconn/config.go`), chi v5.5.0, Go 1.27.5 GOROOT (`net/netip`, `net/http`,
  `net/ip`).
- **Web**: PostgreSQL runtime-config-client (statement_timeout) and indexes-partial
  docs; kubernetes.io probes and health-checks pages; RFC 8981, RFC 6177, RFC 6724 §2.2;
  GHSA-p6v2-xcpg-h6xw / CVE-2026-45364 (osv.dev); go-chi/httprate source + doc;
  Akamai and Cloudflare rate-limit docs; golangci-lint releases v2.15.0/v2.16.0;
  prometheus/client_golang go.mod (module proxy).
- **Credibility**: official source/docs first (pgx, Go, Postgres, Kubernetes, RFCs),
  vendor docs second (Akamai, Cloudflare), a real CVE as third-party confirmation of
  the /64 bug class, community references (gohacks.dev, database-connection-pooling.com)
  only where they match the driver's own source.