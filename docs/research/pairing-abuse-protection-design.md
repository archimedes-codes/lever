---
status: current
last-verified: 2026-12-07
verified-by: web research + local code read — 5 research angles, 2026-12-07
task: tsk_00a2c535-710d-4f0d-86f4-676f30532fcb
---

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

# Pairing endpoint abuse protection — approved design

Research: `docs/research/pairing-codes-device-login.md` established that nothing
rate-limits the claim route. This document is the design that follows from it, plus the
findings that changed the shape of the answer.

## Settled terminology

Added to `CONTEXT.md` by this design, because both terms were doing work in the card's
done-when without being in the glossary.

**Client address** — the network address lever believes a request came from, and
therefore the key an abuse control is partitioned on. It is the address a *trusted* proxy
resolved, not merely an address a client asserted. When no trusted hop is configured it is
the TCP peer. _Avoid_: IP, remote IP, source IP, X-Forwarded-For — the first three imply
the value is the peer's, and the last names a header that is client-writable by
construction. A client address identifies a *route*, never a person.

**Attempt budget** — the ceiling on how many claims one client address may make in a
window, after which lever answers 429 without touching the database. It bounds the
*attacker's request rate* and nothing else: it never consumes, shortens or invalidates a
pairing code, and a failed claim leaves the code exactly as claimable as it was.
_Avoid_: lockout, cooldown, fail2ban — each implies state attached to the credential or
to a person, which this is not.

The second definition is load-bearing. The card's phrase "attempt budget" could have meant
"a code dies after N failures", which would have silently changed a settled behaviour: a
failed claim provably cannot consume a code today (see F3 below). It does not.

## Scope, as narrowed by the person who owns the card

**This card assumes a trustworthy client address.** It reads the client address from the
request context; it does not produce it.

The chi `RealIP` trust problem — which makes any per-address key attacker-controlled — is
**a separate card's work**, decided as an upgrade to chi ≥ 5.3.0 and `ClientIPFrom*`.
Until that lands, this card's budget is a bound on an address an attacker can rename, and
the design says so rather than implying otherwise.

> **Superseded on the pre-naming — recorded, not overwritten (ADR 0004).** The upgrade shipped,
> but the shipped answer is not `ClientIPFrom*`: the count variant
> `ClientIPFromXFFTrustedProxies(n)` is rejected because it never inspects `RemoteAddr` and chi's
> own doc calls the count "brittle to network architecture changes". What shipped is a
> hand-written resolver in `internal/server/clientip.go` behind `LEVER_TRUSTED_PROXIES`, on
> chi v5.5.0, with the answer on the request context (`ClientIPFrom`) rather than written back to
> `r.RemoteAddr`. `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md` records the
> departure and its reasons.

## F1. The card's premise is half right, and the half that is wrong matters

Verified true: `chimw.ThrottleBacklog` is a concurrency limiter, not a rate limiter.
chi's own words, at the pinned version:

```
chi@v5.2.3/middleware/throttle.go:28-31
// Throttle is a middleware that limits number of currently processed requests
// at a time across all users. Note: Throttle is not a rate-limiter per user,
// instead it just puts a ceiling on the number of current in-flight requests
```

The mechanism is two token *channels* whose tokens are returned on handler exit
(`throttle.go:58-72, 86-95`) — there is no window and no counter, so it cannot be one.

Verified false: **codes are not a guessing target.** `randomBytes = 32`
(`internal/auth/pairing.go:46`) gives 256 bits; the `lever_pair_` prefix contributes 0
bits (fixed and attacker-known). At a physically absurd 1e18 guesses/sec sustained for the
whole 600 s TTL, the probability of hitting the one live code is **2⁻¹⁸⁷**. Reaching
P = 0.01 would need ~1.9e72 guesses/sec. Guessing is dead at every constructible rate, so
the in-tree comment claiming as much (`internal/auth/pairing.go:43-46`) is arithmetically
correct — it was the *rate limit* that was missing, not the reasoning.

**Consequence: a guessing rate limit protects nothing, and this card must not be sold as
if it does.** What the budget actually buys is the resource bound in F4 and the audit
record in F6.

## F2. No standard sets a budget for a credential this strong, and the standards disagree

- **RFC 8628 §5.1** — one lowercase-advice sentence ("it is recommended that the server
  rate-limit user code attempts"), not a BCP 14 keyword, plus one `SHOULD` about entropy.
  **No number, no requirement, and no named endpoint** — the RFC does not even define the
  endpoint where a human submits a code. Its "5 attempts" figure is arithmetic from a
  34.5-bit worked example, not a rule. §5.2, on the *high-entropy* code, says only
  `SHOULD` "a very high entropy code".
- **RFC 9700** (OAuth Security BCP, BCP 240) — read in full: **no discussion of rate
  limiting, brute force or throttling on any endpoint.** Verified absence.
- **NIST SP 800-63B §5.2.2** — the one authoritative attempt budget found: `SHALL limit
  consecutive failed authentication attempts on a single account to no more than 100`.
  But it is **gated on entropy**: the look-up-secret and out-of-band clauses apply only
  below 64 bits. A 256-bit code clears that gate by 192 bits, so a literal reading exempts
  lever.
- **OWASP Authentication Cheat Sheet** — carries **no threshold** and calls login
  throttling foundational unconditionally. It also gives the one instruction that
  decides the key: *"The counter of failed logins should be associated with the account
  itself, rather than the source IP address."*
- **OpenIddict** — ships **zero** rate limiting. `OpenIddictServerOptions` has no
  rate-limit property; GitHub code search for "rate limit" in that repo returns zero
  matches; its default user code is 12 ASCII digits (~39.9 bits) with a 10-minute lifetime
  and **unlimited** attempts.

**NIST and OWASP disagree, and neither covers lever.** OWASP's key (the account) does not
exist here: `users` is empty and `userID` is `""` (ADR 0001). NIST's exemption applies on
entropy. So the numbers below are **lever's own risk decision, not a spec citation** — and
the doc says so, because a future reader who looks for the N in a standard will not find
it and should not have to.

## F3. A failed claim cannot consume a code, and this design does not change that

`claimSQL`'s predicate requires `consumed_at IS NULL AND expires_at > now()`
(`internal/store/store_pairing.go:74-78`). On no match, zero rows update and nothing is
written (`:302-310`); the transaction then rolls back. `classifyFailedClaim` and
`classifyClaimFailure` are read-only and "NEVER drive a decision" (`:376-379`).

So today an unauthenticated client can submit unlimited wrong hashes and the store
mutates nothing. Making failures consume the code would be a behaviour change to a settled
design with **no source endorsement** — NIST adds "Generating a new authentication secret
SHALL NOT reset the failed authentication count", i.e. the counter belongs to the subject,
not the credential, and per-code burn would let anyone who learns a code deliberately
destroy it. Rejected.

## F4. The real exposure is the resource cost of a wrong guess, not the guess

A failed claim is not a cheap read. `claimPairingCode` opens a transaction
(`store_pairing.go:294`), runs `claimSQL`'s `UPDATE` (`:302`), sees
`RowsAffected() == 0`, then runs `classifyFailedClaim`'s second `SELECT` (`:362`) —
**two round trips and a transaction** against a pool of **`MaxConns: 10`**
(`internal/store/store.go:85`), with **no query deadline anywhere on the path**. Verified:
the only two `context.WithTimeout` sites in the module are the mint CLI
(`internal/cmd/mintpair/main.go:77`) and the shutdown watcher (`server.go:226`).

`Throttle(256)` admits 256 concurrent claims against 10 connections — **25.6× more
permissive than the resource it guards.** At ~20 ms per attempt that is ~12,800 wrong
guesses/sec against a 10-connection pool.

Table inflation is *not* reachable: the mint route is a 501 seam, so the claim path
performs no `INSERT` into `pairing_codes`.

## F5. chi v5.2.3 is inside an open advisory range for exactly this bug class

`chimw.RealIP` is installed unconditionally, second in the chain
(`internal/server/middleware.go:66`), and at the pinned version it takes the **leftmost**
`X-Forwarded-For` value with no trust check:

```
chi@v5.2.3/middleware/realip.go:49-52
} else if xff := r.Header.Get(xForwardedFor); xff != "" {
    ip, _, _ = strings.Cut(xff, ",")
}
if ip == "" || net.ParseIP(ip) == nil {
```

`net.ParseIP` is an *is-it-an-address* check, not a trust check. chi mutates
`r.RemoteAddr` with the result (`:33-35`), so every downstream reader — including the
`remote` log field at `middleware.go:146` and any future per-address key — sees an
attacker-chosen value.

**[GHSA-3fxj-6jh8-hvhx](https://github.com/advisories/GHSA-3fxj-6jh8-hvhx)**: affected
`github.com/go-chi/chi/v5 >= 5.2.1, < 5.3.0`, patched 5.3.0, CVSS 4.0 6.9 Moderate,
CWE-290/CWE-345. Its Impact section names this use case: "**Rate Limiting Evasion:
Circumventing rate limiters that use `RemoteAddr` as a key.**" Verified lever pins v5.2.3
(`go list -m`), and chi v5.5.0 — present in the same module cache — marks `RealIP`
**Deprecated**, naming that GHSA and directing users to `ClientIPFromHeader` /
`ClientIPFromXFF` / `ClientIPFromXFFTrustedProxies`, which never mutate `RemoteAddr`.

Two corrections to the research that fed this: only **this** GHSA covers the v5 line (the
other two cited are the v1–v3 and v4 lines and do not apply to lever); and `claimSQL` does
**not** "run an UPDATE on every failed guess" — it runs an UPDATE matching zero rows and
writes nothing. The cost conclusion in F4 survives; the mechanism claim did not.

The fix is a separate card. **Until it lands, this card's per-address key is renameable by
the attacker**, and an address-keyed budget on a spoofable key is worse than no budget
because it produces a false sense of coverage. That is recorded as a precondition, not
glossed.

## F6. Nothing logs a rejected claim today

The 410 arm and the 409 arm write **no log line at all**
(`internal/server/handlers_pairing.go:190-203`); an empty `code` logs nothing (`:160-163`).
The four pairing service log lines are `Debug` (`internal/auth/pairing.go:462, 513, 527,
572`), and the default `LEVER_LOG_LEVEL` is `info` (`internal/config/config.go:239`), so
they are invisible in production. An attacker scanning codes leaves no trace.

What *is* established is the exclusion rule: `HashToken`, `Device`'s "safe to log" doc,
`AGENTS.md:73-75`, and a test that scans the **whole** log buffer for the code and the
token (`handlers_pairing_test.go:449-466`). What is missing is what to log in its place.
Two documented patterns, answering different questions: GitHub logs `hashed_token`
(SHA-256) and hides source IPs **by default** behind a stated legal obligation; OWASP's
logging vocabulary logs a **counter** (`authn_login_fail_max[:userid,maxlimit]`).

Neither transfers directly. A pairing code's hash identifies nothing an operator can act
on — it is 256 bits and single-use — so hashing it would put a second copy of a
secret-shaped value in a log that must never hold one. And a counter needs a subject, of
which there is none.

## F7. Redis is not justified by any evidence found

No multi-instance requirement exists anywhere in the repo or the board. Redis would cost a
new direct dependency against a project that has written "two direct deps" down as a goal
(`docs/research/pairing-codes-design.md:174`), a new required-or-optional service, a Lua
script no stdlib test can execute (testcontainers is banned, `AGENTS.md:77-79`), and a dial
with a lifecycle owner and a shutdown path — none of which exists in the repo today. A
*required* Redis would break the no-Postgres/no-SMTP boot property outright.

A Postgres counter table was also considered and rejected: it spends the **same**
10-connection pool it is meant to protect, needs a permanent migration (there are no down
migrations, `migrations.DownUnsupported`), and answers 503 when the database is down —
turning an outage into "you cannot claim".

## The design

### 1. The limiter — shape, key, placement

**New package `internal/ratelimit/`**, one subject per file: `limiter.go` (the `Limiter`
interface and the in-memory implementation), `middleware.go` (the chi middleware and the
429 rendering), and mirrored test files.

Why a new package rather than a file in `internal/server`: `ARCHITECTURE.md:57` says
`internal/server` deliberately does **not** own "business rules; persistence". A
per-address budget is policy, and putting it in `server` is the one placement the
architecture doc is written to prevent. It also keeps `internal/auth/pairing.go` — **574
lines, 26 from the 600-line tripwire** — out of the change entirely, so no split is forced
in the same commit. Cost: one new row in `ARCHITECTURE.md`'s owner table, a doc change.

The seam is declared where it is consumed, matching `auth.PairingStore`'s established
pattern:

```go
// Limiter decides whether one client address may make one more claim attempt.
type Limiter interface {
    Allow(ctx context.Context, key string) (Decision, error)
}
```

`Deps.Limiter` on `server.Deps`, **nil ⇒ no budget** — the same degrade pattern as
`Deps.Pairing` and `Deps.Verifier` (`server.go:51-62`). That is what keeps the
no-Postgres/no-SMTP boot property true: with no store there is nothing to rate-limit and
`/healthz` still answers.

**Key**: the client address from the request context, resolved by the other card's
middleware. This card reads it; it does not produce it.

**The decision is a pure function of `(state, now)`.** `Allow` takes `time.Now()` from the
caller. This is the in-tree pattern from `TestClassifyClaimFailure`
(`internal/store/store_pairing_test.go:148-158`), not a `Clock` interface — there is no
clock abstraction anywhere in the tree, and `x/time/rate`'s `AllowN(t, n)` / `TokensAt(t)`
make the synthetic-time test possible with no fake and no sleeping.

**Memory bound**: each entry carries a `lastSeen`; a sweeper deletes anything idle beyond
the window. The sweeper is **ctx-joined like the shutdown watcher at `server.go:218`** —
the repo has exactly one background goroutine and it is bounded and joined. An unbounded
`init()` sweeper (the pattern in the widely-cited reference implementations) would be
untestable under `testing/synctest` and un-stoppable in production.

**Dependency: `golang.org/x/time/rate`.** Verified not in the module graph today (zero hits
in `go.sum`), so this is a third direct dependency and the doc comment on `go.mod` should
say why. Taken over a hand-rolled counter because it is a well-understood token bucket at
~64 B per key and its exported `AllowN(t, n)` is what makes the testing story work.

### 2. The numbers, and what 429 looks like

A legitimate pairing is **1–2 attempts** (one, plus a retry). With a token bucket, attempts
allowed over a window `T` is `burst + rate·T`:

| Config | Attempts in 600 s | Verdict |
|---|---|---|
| **`burst = 5`, `rate = 1 per 2 min`** | **10** | **Chosen.** Admits 5 immediate retries, then 1 per 2 min |
| `burst = 10`, `rate = 1 per min` | 20 | 20× the legitimate need |
| `burst = 30`, `rate = 1 per 20 s` | 60 | Approaching no bound |

10 attempts per code TTL is two orders of magnitude inside NIST's 100-failure `SHALL` and
5× a legitimate client's worst case. It also produces the availability number: an attacker
gets 10 claims per address per 10 minutes, so occupying the 10-connection pool needs
roughly one address per connection per 10 minutes.

Three config keys in the established `LEVER_` pattern (`internal/config/config.go:214-216`;
they appear in `Safe()`'s mask table at `:188-190`):

| Key | Default | Meaning |
|---|---|---|
| `LEVER_CLAIM_BURST` | `5` | Immediate attempts before refill governs |
| `LEVER_CLAIM_INTERVAL` | `2m` | Minimum gap between refilled attempts (`rate.Every`) |
| `LEVER_CLAIM_TIMEOUT` | `5s` | Per-request deadline on the claim path; `0` ⇒ unbounded |

All three appear in `Safe()`'s mask table — none is a secret, but the startup log prints the
whole table and an operator must be able to see the effective budget. **`LEVER_CLAIM_BURST`
zero ⇒ the budget is disabled**, matching how an unset `LEVER_DATABASE_URL` means "no store".
`LEVER_CLAIM_TIMEOUT`'s zero means the opposite of what that sentence says: unbounded, not
off. It cannot reuse the `LEVER_SHUTDOWN_TIMEOUT` validator this design named, because that
one rejects `0` (`config.go` `load`) and this key must accept it.

**`LEVER_CLAIM_INTERVAL` is a duration, not a per-minute float.** This section originally
proposed `LEVER_CLAIM_RATE_PER_MINUTE=0.5` and left the type open; open question 1 below
settled it as a duration. `0.5/60` and `1.0/120` are the same IEEE-754 double, so the float
buys no precision, and `strconv.ParseFloat` accepts `+Inf` silently where a duration
rejects it. The ceiling `maxClaimInterval` exists because a huge interval overflows the
bucket's arithmetic and would **fail open** — see the overflow guard in `Allow`.

**The 429 shape.** Today the only 429 lever emits is chi's, and it is **plain text** —
`http.Error(w, "Server capacity exceeded.", 429)` (`throttle.go:82, 106, 124`) — in a
package whose contract is one JSON Content-Type for every route including the 404
(`respond.go:8-12`). There are already two 429 bodies; this must not add a third.

Chosen: the limiter answers **JSON via `respondError`**, with `Retry-After` set from
`Reservation.Delay()`. So the middleware lives in `internal/server` (it needs
`respondError`) while the *policy* lives in `internal/ratelimit`, which returns a
`Decision`. That is the split `auth.RequireDeviceToken` already makes.

`Retry-After` has one real hazard: `Delay()` returns `InfDuration` when the reservation is
not OK, and a `Retry-After` of 9223372036 seconds is a worse lie than no header. **Cap it
at the window (600 s) and omit the header when the delay would exceed the cap.**

### 3. The audit record

Two records, because there are two rejections with different owners:

| Rejection | Who decides | Record |
|---|---|---|
| **429 — over budget** | `internal/ratelimit`, before the handler | the limiter's record |
| **410 / 409 / 400 — the code is bad** | the handler, after a DB round trip | the claim handler's record |

Both at **`Warn`**. `Error` was rejected because an attacker can drive it at will and would
train operators to ignore `ERROR`; `Debug` was rejected because the default level is
`info`, so the card's "every rejection is logged with enough context to investigate" would
be true only for an operator who knows to raise the level. This is the first `Warn` tied
to an unauthenticated request, and a deliberate departure from the four `Debug` pairing
lines.

```
msg        "claim rejected"
level      warn
reason     "over_budget" | "code_unusable" | "code_consumed" | "bad_request"
status     429 | 410 | 409 | 400
route      /v1/pairing/claim
remote     <client address>
request_id <from RequestIDFrom — OWASP's "interaction identifier">
```

Deliberately absent, each for a stated reason:

- **No code, and no hash of the code.** GitHub's `hashed_token` works because its codes are
  long-lived revocable tokens whose hash lets an operator grep for use of a leaked
  credential. A pairing code is 256 bits and single-use; its hash identifies nothing
  actionable, and logging it puts a second copy of a secret-shaped value in a log
  `AGENTS.md:73-75` says never holds one. `TestPairingClaimLogsNeitherTheCodeNorTheToken`
  must keep passing.
- **No `user_id`** — it is `""` (ADR 0001); logging an empty field is worse than omitting.
- **No body, and no path beyond `route`** — the request logger already logs `URL.Path` and
  never `RequestURI()` so a query-string secret cannot reach the log; the audit record
  inherits that.
- **No counter field** — OWASP's `…_fail_max` counter keys on an account, and there is
  none. The per-address count is what the limiter already knows.

A rejected claim therefore produces **two** log lines: the generic nine-field request
record at `Info` and the audit record at `Warn`. Intentional — it makes the record
findable by `level=warn` without breaking the 12-key contract
`TestPairingClaimDoesNotAddRequestLogFields` pins.

**Log volume.** CR/LF forgery is closed by construction: `slog.NewJSONHandler` writes with
`encoding/json`, which escapes `\n`, `\r` and every byte `< 0x20`. What is *not* bounded is
record count, and `lever.service` sets no `RateLimit=`. **This card does not rate-limit the
audit log**: the record only exists on a path the attempt budget already bounds (10 per
address per 10 minutes), so the budget *is* the log's rate limit. Say so in the doc
comment. Bitcoin Core's `m_bytes_dropped` / `m_messages_dropped` precedent exists because
a node logs on paths an attacker triggers constantly; that is not this shape. Journald's
`RateLimit=` goes to card #12.

> **Answered — there is no such directive (ADR 0004).** `RateLimit=` does not exist in a unit
> file. The real journald knobs are `[Service] LogRateLimitIntervalSec=` and
> `LogRateLimitBurst=`, both from journald 240. This card's successor **deliberately adds
> neither**, for the reason given two sentences above: the audit record only exists on a path the
> attempt budget already bounds (ten per address per ten minutes), so the budget *is* the log's
> rate limit and a second limit would bound nothing. `lever.service` carries the same reasoning as
> a comment beside `StandardOutput=journal` so the next reader does not re-file it.

### 4. The claim-path deadline

A per-request deadline on the claim path, **in `internal/server`, not `internal/store`**:

```go
ctx, cancel := context.WithTimeout(r.Context(), s.deps.ClaimTimeout)
defer cancel()
token, err := s.deps.Pairing.ClaimPairingCode(ctx, req.Code)
```

In `server` because `store` is a leaf that cannot know what a request is worth, and card
`tsk_8dbd90b1` will want per-route deadlines — one line per route, `store` untouched, so
`store.Disabled` gains nothing and the no-Postgres boot property is untouched by
construction.

**5 seconds**, against the pool's own stated intent: `poolConfig`'s comment says the values
are chosen "so a dead or slow database fails a request in about a second instead of
stacking goroutines behind the driver's default 30-second connect timeout"
(`internal/store/store.go:79-81`). Generous for a two-round-trip transaction, 6× tighter
than the default it replaces. Configurable as `LEVER_CLAIM_TIMEOUT` (Go duration, the
pattern `LEVER_SHUTDOWN_TIMEOUT` uses); **zero ⇒ unbounded**, matching the other timeouts.

## What this card does NOT fix

Stated so the card is not oversold:

- It stops a stuck query holding a pool connection forever. ✅
- It does **not** stop an attacker occupying all 10 connections with *slow but not stuck*
  queries. The budget bounds that per address, so a distributed attacker still can.
- It does **not** touch `ThrottleBacklog`'s 256-vs-10 mismatch. That stays as found.
- Its per-address key is **renameable by the attacker** until the chi `RealIP` card lands
  (F5). The honest statement is that budget + deadline **reduce** the exposure; they do not
  close it.

  > **Superseded (ADR 0004).** The chi card landed and the key is no longer renameable through
  > `X-Forwarded-For` unless a declared proxy sent the request: `chimw.RealIP` is not mounted,
  > `internal/server/clientip.go` walks the header right-to-left and believes it only from a peer
  > in `LEVER_TRUSTED_PROXIES`. What still stands is the shape of the honest statement — a
  > client address is an unverified claim about a network path, so the budget reduces exposure
  > and does not close it, and an attacker on a *trusted* network path still controls what that
  > proxy reports. The journald item this card deferred is answered above: no such unit-file
  > directive exists, and none was added.

## Rejected options

| Option | Why rejected |
|---|---|
| Per-code attempt budget (code dies after N failures) | Changes settled claim semantics; no source endorses it; NIST says a new secret SHALL NOT reset the count, i.e. the counter belongs to the subject. Fails outright if the attacker has no code. |
| Per-IP lockout with growing duration | OWASP: a lockout design "must be taken to prevent it from being used to cause a denial of service by locking out other users' accounts". With a spoofable key (F5) it locks out victims the attacker names. |
| Postgres counter table | Spends the same 10-connection pool it protects; permanent migration, no down path; 503 when the DB is down. |
| Redis-backed budget | No multi-instance requirement exists; a required service breaks the boot property; a Lua script is untestable under the stdlib-only test rule. |
| Limiter policy inside `internal/server` | `ARCHITECTURE.md:57` — `server` deliberately does not own business rules. |
| Limiter inside `internal/auth/pairing.go` | That file is 574 lines, 26 from the tripwire; growing it forces a split in the same commit. |
| `Error`-level rejection log | An attacker drives it at will; trains operators to ignore `ERROR`. |
| Hand-rolled fixed-window counter | Would have avoided the third direct dependency, but loses `AllowN(t, n)` — the exported synthetic-time entry point that makes the stdlib-only testing story work. |

## Boundaries

| Layer | Owns | Does not own |
|---|---|---|
| `internal/ratelimit` | The budget policy: bucket parameters, key comparison, `Decision` | HTTP. It never writes a response and never imports `net/http` beyond what a middleware signature needs. |
| `internal/server` | Rendering the `Decision` as JSON 429 + `Retry-After`; the audit records; the claim-path deadline | Bucket arithmetic |
| `internal/config` | The three `LEVER_` keys, their defaults, `Safe()` masking | Enforcement |
| `cmd/lever` | Constructing the limiter from config and putting it in `Deps` | Policy |
| `internal/store` | Nothing. Untouched by this card. | — |

Files touched: new `internal/ratelimit/` (2 production files + tests);
`internal/server/{server,routes,middleware,handlers_pairing}.go`;
`internal/config/config.go` + `config_test.go`; `cmd/lever/main.go` +
`cmd/lever/pairing_test.go`; `README.md` env table; `.env.example`; one row in
`ARCHITECTURE.md`'s owner table. Line-count headroom is comfortable everywhere except
`internal/auth/pairing.go`, which this design does not touch.

## Open questions / next step

**All four are settled.** They were resolved by the run that shipped this design
(`dc6dc8b`); the answers are recorded here so a later reader does not re-litigate them, and
so the doc does not read as though the decisions are still open. Each is marked with what
the code does now.

1. **The exact config type for the refill rate — SETTLED: a Go duration, `LEVER_CLAIM_INTERVAL`.**
   Not a per-minute float. `0.5/60` and `1.0/120` are the same IEEE-754 double
   (`0x3f81111111111111`), so the float buys zero arithmetic precision; the module had **zero
   `strconv.ParseFloat`** before this, so a float was a genuinely new parsing pattern; and
   `ParseFloat` accepts `+Inf` silently while `NaN > 0` is false, so the float form needed a
   guard the duration form does not. Default `2m`, which `rate.Every` turns into exactly
   `1/120` per second. `config.go` also caps it at `maxClaimInterval`, because a huge interval
   overflows the bucket and **fails open**.
2. **What `Decision` carries — SETTLED: `Allowed bool` + `RetryAfter time.Duration`.**
   No reason field. `internal/ratelimit/limiter.go:29`. The reason is a property of *why the
   claim was refused*, and the limiter only ever knows one reason: over budget. The other four
   (`bad_request`, `code_consumed`, `code_unusable`, `internal`) are answered by the handler
   from store sentinels the limiter never sees. Naming them in `Decision` would have asked the
   policy layer to know about HTTP statuses.
3. **Whether the sweeper is owned by `Deps.Limiter` or by `Server.Shutdown` — SETTLED:
   neither; `cmd/lever` owns it.** `Memory.Run(ctx) error` (`sweep.go:150`) is a caller-owned
   ticker goroutine, and `cmd/lever` starts it and joins it via a narrow `sweeper` interface
   (`main.go:259`) rather than widening `ratelimit.Limiter`. This matches the precedent the
   question cited — whoever opened the store closes it — and it also rejected a third option:
   an earlier plan called `Sweep(now)` per request, which is an O(n) map pass on the hot path
   of lever's only unauthenticated route and contradicts this card's own "cannot slow the
   server into unavailability".
4. **Whether the audit record lives in `internal/server` or a new `internal/audit` —
   SETTLED: `internal/server`, no new package.** There is no `internal/audit` directory. The
   record is one `slog.Warn` from a single helper, `claimRejected` (`claim_budget.go:155`),
   and the ownership is split by *who can see the rejection*: the handler emits the
   400/409/410/500 arms because it answers from inside `handlePairingClaim` after decoding,
   and the middleware emits the 429 because it decides outside the handler. One shared helper
   is what keeps the five fields identical across both halves.

Then, on other cards:

- **Card `tsk_bdee67d5`** (TLS and deployment topology) — the chi `RealIP` advisory
  (GHSA-3fxj-6jh8-hvhx; affected `>= 5.2.1, < 5.3.0`; lever pins v5.2.3; `RealIP` is
  Deprecated in v5.5.0 naming it) is a **prerequisite for any per-address budget to be
  meaningful**. Also journald `RateLimit=` for audit-log volume, and the fact that lever
  has no TLS listener at all (`server.go:237`).

  > **Superseded — that card landed, and two of its three items changed shape (ADR 0004).** The
  > prerequisite is satisfied: chi is pinned at **v5.5.0**, `chimw.RealIP` is not mounted, and
  > `internal/server/clientip.go` resolves the client address behind `LEVER_TRUSTED_PROXIES`, so
  > the per-address key is no longer renameable through `X-Forwarded-For` unless a declared proxy
  > sent the request. The journald item is answered above — `RateLimit=` is not a unit-file
  > directive, the real ones are `[Service] LogRateLimitIntervalSec=`/`LogRateLimitBurst=`
  > (journald 240+), and none was added, because the attempt budget already bounds the audit
  > record's rate. And **"lever has no TLS listener at all" stays true** — that sentence is
  > still correct — but it is now a **decision rather than a gap**: a reverse proxy terminates
  > public TLS and lever never does, with no `TLSConfig`, no cert files and no ACME client, as
  > `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md` records.
- **Card `tsk_8dbd90b1`** (query deadlines) — this card sets a deadline on the one
  unauthenticated path and deliberately leaves every other DB-backed path without one.
  Start from the claim path's shape: it is the only one an attacker can reach.

## Evidence

### Credibility

Tier 1 (read directly): the chi v5.2.3 and v5.5.0 sources in the local module cache; the
lever tree at `2eb0470`; RFC 8628, RFC 9700, RFC 7239 full texts; the GHSA advisory page;
NIST SP 800-63B §5.2.2; OWASP Authentication and Logging Cheat Sheets; CJEU *Breyer*
C-582/14 press release.

Tier 2/3 (practitioner): Alex Edwards on rate limiting in Go; the Neon Postgres rate-limit
guide; redis.io's rate-limiter tutorial; nginx/Caddy/Traefik/Cloudflare proxy docs; Adam
Pritchard on X-Forwarded-For; golang/go#51493.

### Claims deliberately NOT attributed to a source

- **The numbers.** No source anywhere sets an attempt budget for a 256-bit
  machine-presented credential (verified absence across RFC 8628, RFC 9700, RFC 9449,
  OpenIddict). 10-per-TTL is lever's risk decision, bracketed by NIST's 100 and a
  legitimate client's 1–2.
- **The 5-second claim deadline.** Derived from the pool's own stated intent in
  `store.go:79-81`, not from a standard.
- **Whether the audit log needs its own rate limit.** Judged from the budget's bound, not
  from a source; the Bitcoin Core precedent was considered and found not to apply.

### Primary sources

- [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628.txt) §3.1–3.5, §5.1, §5.2
- [RFC 9700 — OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700.txt) (read in full; silent on rate limiting)
- [NIST SP 800-63B §5.2.2 Rate Limiting (Throttling)](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) · [Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html)
- [GHSA-3fxj-6jh8-hvhx — chi RealIP IP spoofing](https://github.com/advisories/GHSA-3fxj-6jh8-hvhx)
- [OpenIddict server options](https://github.com/openiddict/openiddict-core/blob/dev/src/OpenIddict.Server/OpenIddictServerOptions.cs) · [device handlers](https://github.com/openiddict/openiddict-core/blob/dev/src/OpenIddict.Server/OpenIddictServerHandlers.Device.cs)
- [HashiCorp Vault AppRole best practices](https://developer.hashicorp.com/vault/docs/auth/approle/approle-pattern)
- [golang.org/x/time/rate](https://pkg.go.dev/golang.org/x/time/rate) · [Damien Neil, Testing Time](https://go.dev/blog/testing-time)
- [Alex Edwards, How to Rate Limit HTTP Requests in Go](https://www.alexedwards.net/blog/how-to-rate-limit-http-requests)
- [GH GitHub audit log — hashed_token](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/identifying-audit-log-events-performed-by-an-access-token)
- Local: `chi@v5.2.3/middleware/{throttle,realip}.go`, `chi@v5.5.0/middleware/{realip,client_ip}.go`, `x/time@v0.15.0/rate/rate.go` in `$GOMODCACHE`; the lever tree at `2eb0470`.