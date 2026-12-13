---
status: current
last-verified: 2026-12-06
verified-by: web research — 5 parallel angles (3 web, 2 code), ~90 sources, 2026-12-06
task: tsk_80bc2d3e-f731-4044-b626-8251ea4d5ed2
---

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

# Device-token verification: the card is already shipped, and the three open questions are not

Research for card `tsk_80bc2d3e` — "Verify device tokens so protected routes stop answering
503". This report gathers evidence and lays out the option set. It does **not** decide anything;
the three open questions on the card are intent questions, and the headline finding is a
provenance one that has to be settled before any of them can be.

**The question this answers:** does lever's long-lived device token need an expiry or a rotation,
does verification hit the database on every request or a cache, and does the token carry a
scope — and what does each choice cost?

**Credibility tiers:** **T1** normative/official (RFC, NIST, PostgreSQL docs, Go stdlib source,
driver source code) · **T2** vendor docs, OWASP, first-party architecture docs · **T3**
practitioner blogs and community threads. Local code is cited `path:line`. Every claim below is
labelled **VF** (read in the cited source), **INF** (reasoned from cited facts) or **SPEC**
(guessed, no source).

---

## Executive summary

1. **The card's premise is stale — the work it asks for is already landed.** `2eb0470` shipped
   `VerifyDeviceToken`, `DeviceByTokenHash`, the `cmd/lever` adapter that labels a device miss as
   `ErrInvalidToken`, and the `Deps.Verifier` wiring. `internal/auth/pairing_service_test.go:560`
   already pins 200-for-valid / 401-for-unknown through the real middleware. The card was written
   against commit `2b01ce8`; the tree is six commits past it.
2. **The 503 that survives is not an unbuilt feature — it is a configuration answer, and its two
   tests must NOT be deleted.** With `LEVER_DATABASE_URL` unset, `buildPairing` returns a nil
   verifier on purpose (`cmd/lever/main.go:164-173`) and a protected route answers 503 because
   lever genuinely cannot check the credential. The card's Done-when clause "the 503 path is gone
   and its test is deleted rather than skipped" would delete still-live behaviour.
3. **No authoritative source prescribes an expiry or a rotation for a long-lived opaque bearer
   API token.** The strongest lifetime statement in the whole corpus is OWASP's, and it is scoped
   to *sessions*. RFC 9700's answer to a static bearer credential is sender-constraining, not
   expiring. The vendors that do cap lifetimes did so recently and loudly (GitLab 16.0, npm).
4. **The evidence favours the per-request database lookup, and the cost argument for a cache
   cannot be sourced at all.** No authoritative figure exists for an indexed single-row point
   lookup. What *is* citable: the per-request lookup is the standards' reference implementation
   shape, and an application cache would convert lever's documented "immediate" revocation into a
   bounded stale-acceptance window.
5. **Scope is the cheapest of the three to defer and the cheapest to add later — but the window
   for "free" closes the moment a token exists in the wild.** lever's mint route is still a 501
   seam, so there is no population of issued tokens to migrate. `0002_users_and_owner.sql:40-47`
   already records exactly this position.

---

## Findings

### F0. The card's premise does not match the tree (this is the load-bearing finding)

Every clause below was read directly from `2eb0470`, not inferred.

| The card says | The tree says |
| --- | --- |
| "`internal/server/server.go` `Deps.Verifier` is nil, so protected routes answer 503 even with a valid token" | **VF** `cmd/lever/main.go:131` wires `Verifier: verifier`, built by `buildPairing` at `cmd/lever/main.go:164-173` |
| "`PairingService.VerifyDeviceToken` … returns `ErrNotImplemented`" | **VF** implemented at `internal/auth/pairing.go:547-574`: hash, look up, map a miss to `ErrInvalidToken`, pass any other error through unchanged |
| "`PairingStore.DeviceByTokenHash` … interface-only" | **VF** implemented at `internal/store/store_pairing.go:201-217`, over `deviceSQLName` (`store_pairing.go:123`) |
| "`RequireDeviceToken` middleware is implemented … with a fake verifier in tests" | **VF** true, but incomplete: the *production* path is now covered too, at `internal/auth/pairing_service_test.go:560-599` |
| "the 503 path is gone and its test is deleted rather than skipped" | **VF** false, and harmful if acted on — see F0.2 |

**VF** The card's own design doc scoped this work into the *pairing* card and it landed there:
`docs/research/pairing-codes-design.md:43` — "5. `VerifyDeviceToken` implemented, so
`RequireDeviceToken` stops answering 503."

**VF** The four things the card lists as Done-when are already satisfied on the paths that have a
database:

- valid token reaches a handler → **200** (`internal/auth/pairing_service_test.go:579-589`)
- missing/malformed → **401** (`internal/auth/pairing_test.go:129-140`, middleware table)
- revoked device → **401**, because the lookup's `WHERE revoked_at IS NULL` makes it a miss and
  `cmd/lever/pairing.go:99-113` labels a miss `auth.ErrInvalidToken`
- unknown token → **401, never 503** (`internal/auth/pairing_service_test.go:591-596`)

#### F0.1 There is a real reason the adapter exists, and it is worth preserving

**VF** `cmd/lever/pairing.go:6-36` documents the bug the adapter fixes: a store miss arrives as a
`pgx.ErrNoRows`-wrapped error, which matched *neither* arm of the middleware's switch, so a revoked
device answered **503** — sending an operator to debug the database over a laptop that was simply
revoked. `internal/store` cannot return `auth.ErrInvalidToken` (no import; `errors.Is` matches by
identity, so a same-text copy is a different value that never matches — `store_errors.go:1-13`),
and `cmd/lever` is the only package that may import both.

**VF** `tokenVerifier` (`cmd/lever/pairing.go:136-172`) is a one-method wrapper that exists purely
to make that translation un-bypassable: `*auth.PairingService` *does* satisfy `auth.TokenVerifier`,
so a future card wiring the service straight into `Deps.Verifier` would compile, pass every test,
and put revoked devices back on 503. `TestBuildPairingWiresAVerifierThatIsNotABareService`
(`cmd/lever/pairing_test.go:202-218`) pins it.

#### F0.2 Exactly two tests pin the surviving 503, and both are correct

| Test | What it pins | Verdict |
| --- | --- | --- |
| `cmd/lever/pairing_test.go:117-129` | Bearer token + no database → **503**; no credential at all → **401**. "Those must stay two different answers" | **KEEP** |
| `internal/server/server_test.go:237-246` | Bearer token against a nil `Verifier` → **503**, "not 401 — that would blame the client for our unbuilt feature" | **KEEP the assertion; its comment is now misleading** |
| `internal/server/server_test.go:186` | route-table row: `POST /v1/pairing/claim` → 503 | **KEEP** — a route-existence probe, not an auth assertion |
| `internal/auth/pairing_test.go:178-181` | `fakeVerifier` returns a generic error → **503** | **KEEP** — the generic "could not check it" arm |

**INF** The card's "delete rather than skip" was written to stop someone from parking a real gap
behind `t.Skip`. That failure mode does not apply here: the 503 is not a gap, it is the honest
answer when `store.Disabled` is in play, and it is the same property AGENTS.md protects ("the
server must run with no Postgres"). **The actionable change is the card's text, not its tests.**

---

### F1. Token lifetime and rotation

**The short answer: no source says lever must do either, and the two sources that speak loudest
are vendors that chose recently and paid for it.**

#### F1.1 What the standards say — and what they conspicuously do not

- **VF** RFC 9700 (OAuth 2.0 Security BCP, BCP 240, Jan 2025) contains **no numeric lifetime, no
  maximum, and no expiry requirement** for access or refresh tokens. Its answer to a static bearer
  credential is §2.2.1: "Authorization and resource servers **SHOULD** use mechanisms for
  sender-constraining access tokens, such as mutual TLS … or DPoP … to prevent misuse of stolen and
  leaked access tokens" — with the concession in §4.10: "**Architecture and performance reasons may
  prevent the use of these measures in some deployments.**" <https://www.rfc-editor.org/rfc/rfc9700>
- **VF** The only MUST-shaped lifetime statement found anywhere in the corpus is OWASP Session
  Management, "Session Expiration": "it is mandatory to set expiration timeouts for every
  **session**" — scoped to sessions, with an absolute-timeout range of "4 and 8 hours" for
  interactive use. It does not reach a headless device presenting a static bearer token.
  <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html>
- **VF** NIST SP 800-63B-4 §3.1.2.2 *Look-Up Secret Verifiers* is the one place that regulates a
  stored bearer secret of exactly lever's shape: "A secret from a look-up secret authenticator
  **SHALL be used successfully only once**" and "All look-up secrets **SHALL be stored in a hashed
  form**." Lever satisfies the hashing half and, by construction, cannot satisfy the single-use
  half — a device token is by definition presented more than once. NIST sets **no** lifetime for it.
  <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63B-4.pdf>
- **INF** Across RFC 9700, NIST and OWASP, the prescribed defence for a long-lived static bearer
  credential is never "give it an expiry". It is sender-constrain, restrict privilege/audience,
  hash at rest, and bound the *session* it creates.

#### F1.2 What the vendors do — a widening split, all of it recent

| System | Expiry | Max / default | Rotation |
| --- | --- | --- | --- |
| GitHub classic PAT | **never required** | none | none |
| GitHub fine-grained PAT | optional | **366 d** policy cap, **30 d** default | none |
| GitLab PAT | **mandatory since 16.0** | **365 d** default; 400 d behind a flag | explicit rotate endpoint, **no overlap** |
| npm granular token | programmable | **90 d** max (was unlimited), 7 d default | classic tokens **permanently revoked** 2025-12-09 |
| Docker Hub PAT | optional | **default: none**; custom up to 1 y | operator action |
| Stripe `sk_` / `rk_` | **no expiry field** | none | operator action, **7-day dual-valid overlap** |
| Google app passwords | **none** | — | revoked on account-password change |
| Slack bot/user token | only with rotation | 12 h with rotation, **never** without | scheduled, **max 2 live** |

- **VF** GitLab removed non-expiring tokens in 16.0 with the stated rationale "**Long-lived, static
  secrets should have enforced lifetime limits as a best security practice.**"
  <https://about.gitlab.com/blog/access-token-lifetime-limits/> · <https://docs.gitlab.com/user/profile/personal_access_tokens/>
- **VF** npm's rationale is the supply-chain one: "Long-lived tokens are a primary vector for supply
  chain attacks. When tokens are compromised, shorter lifetimes limit the window of exposure."
  <https://github.blog/changelog/2025-09-29-strengthening-npm-security-important-changes-to-authentication-and-token-management>
- **VF** Stripe keys have no expiry at all and rotate only by operator action, with "both the old
  and new keys work for up to 7 days." <https://docs.stripe.com/keys>
- **INF** The vendors that cap lifetimes are the ones with *many* tokens issued to *many* parties
  and a public blast radius. A self-hosted lever with a handful of devices is in the Stripe/Docker
  bucket, not the GitLab/npm bucket — but "single-operator" is also the premise ADR 0001 already
  rejected for a different question, so this is a real decision, not a settled fact.

#### F1.3 Rotation-on-use is an OAuth *refresh* pattern, and its hazard is documented

- **VF** Every authoritative instance is a refresh exchange: RFC 6819 §5.2.2.3, RFC 9700
  §2.2.2/§4.14, Auth0, Slack, GitLab's rotate endpoint. **No vendor examined rotates a plain API
  key on each API call.**
- **VF** The standards name the exact failure mode — parallel use is indistinguishable from theft:
  "Since the authorization server cannot determine whether the attacker or the legitimate client is
  trying to access … the valid refresh token and the access authorization associated with it are
  **both revoked**." And the caveat: "This measure **may cause problems in clustered
  environments**, since usage of the currently valid refresh token must be ensured."
  <https://www.rfc-editor.org/rfc/rfc6819>
- **VF** GitLab's rotation has **no overlap** and documents the breakage: "token rotation must be
  executed with attention to potential concurrency issues. It is recommended not to call the token
  rotation API multiple times with the same access token … automatic reuse detection may immediately
  revoke the **entire token family**." <https://about.gitlab.com/blog/access-token-lifetime-limits/>
- **INF** For a bearer token presented on every call, rotate-on-use fails four ways no overlap
  fixes: in-flight concurrency, retries that replay the pre-rotation value, a dropped response that
  locks the device out permanently, and reuse-detection firing on honesty. **A device with a lost
  response must re-pair** — which is a worse outage than an expired token, because pairing needs a
  human.

#### F1.4 The device-credential precedent splits by whether the device holds a root secret

- **VF** APNs: "update and encrypt your tokens **at least once an hour**" — a short-lived JWT signed
  by a long-lived Apple-issued private key. FCM is the same shape. Google service-account keys:
  long-lived root, rotated by policy (create → migrate → disable → verify → delete).
  <https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns>
- **VF** AWS IoT device credentials are registered X.509 client certificates, activated/deactivated/
  revoked out of band. Intune's *Retire* action removes and revokes certificates.
- **INF** **lever's token has no root secret behind it** — `NewDeviceToken` is 32 random bytes,
  base64url, no signing key (`internal/auth/pairing.go:43-46,195-214`). It is in the
  bare-opaque-random-string category, alongside Docker PATs, GitHub classic PATs, Stripe keys and
  Google app passwords: **long-lived and revocation-only, because there is no root to re-mint
  from.** That is a construction fact about lever, not a choice, and it is the strongest argument
  in this section.

#### F1.5 The option set

| Option | What it costs | What it buys |
| --- | --- | --- |
| **No expiry** (status quo) | Nothing. Requires recording *why*, or the next reader files it as a gap | Zero lockout risk; matches Stripe/Docker/GitHub-classic |
| **Expiry at claim** (e.g. 365 d) | A `devices.expires_at` column (additive ALTER), a predicate in the lookup, and **a renewal story that does not exist yet** — an expired device must re-pair, and pairing needs a human | Bounds the blast radius of a leak; matches GitLab/npm's stated rationale |
| **Rotation on use** | Every hazard in F1.3, plus a second column and a two-live-token rule | Almost nothing, at lever's scale |
| **Inactivity expiry** | `devices.last_used_at` + a write on the hot path (the lookup is currently read-only) + a sweep — and card `tsk_53979621` already records that **no sweep mechanism exists** | Matches GitHub's auto-revoke-after-one-year-idle without a hard break |

**INF** The renewal story is the binding constraint, not the column. lever has no route that can
refresh a token: `POST /v1/pairing/code` is a 501 seam and card `tsk_0ea78178` records that nothing
can mint a code today. **Any expiry option ships a lockout with no exit until that card lands.**

---

### F2. Per-request database check vs a cache

**The evidence favours the per-request lookup, and the cost side of the trade-off cannot be
sourced — which is itself the finding.**

#### F2.1 The standards treat the per-request lookup as the reference implementation

- **VF** RFC 7662 §4: "For unstructured tokens, this could take the form of **a simple server-side
  database query** against a data store containing the context information for the token." §1 lists
  "shared databases" as a pre-existing mechanism introspection was designed to complement.
- **VF** RFC 7662 §2.2 — the sentence the whole question turns on: "The response **MAY** be cached
  … but at the cost of liveness of the information used by the protected resource to make
  authorization decisions." §4: "the token may be revoked while the protected resource is relying
  on the value of the cached response … **This creates a window during which a revoked token could
  be used** … **Highly sensitive environments can opt to disable caching entirely.**"
- **VF** **RFC 7662 states no numeric TTL** — no default, no maximum, no floor. The only normative
  bound is `exp`-derived. Any number lever picks is a local policy choice, not compliance with
  anything. <https://www.rfc-editor.org/rfc/rfc7662>
- **VF** RFC 7009 §3 frames the entire choice as risk analysis and names exactly three knobs —
  per-request check, non-standardized push back-channel, shorter lifetime — concluding: "**The cost
  of revocation in terms of required state and communication overhead is ultimately the result of
  the desired security properties.**" §2.1: "The invalidation takes place immediately … **In
  practice, there could be a propagation delay** … Implementations should minimize that window."
  <https://www.rfc-editor.org/rfc/rfc7009>

#### F2.2 The strongest working precedent: Kubernetes' TTL cache, and its asymmetry

- **VF** `pkg/kubeapiserver/options/authentication.go:161-166` sets `TokenSuccessCacheTTL: 10 *
  time.Second` and **`TokenFailureCacheTTL: 0 * time.Second`** — a successful auth is cached for ten
  seconds; a failed auth is **never** cached.
- **VF** `staging/src/k8s.io/apiserver/pkg/authentication/token/cache/cached_token_authenticator.go`
  keys the cache on an **HMAC-SHA-256 of the token** ("keeps tokens out of memory"), collapses
  concurrent misses with `singleflight`, and justifies itself: "that may be okay since cache TTLs
  are generally small (seconds)."
- **VF** Kubernetes documents a **60-second** deliberate revocation latency on its own credentials
  ("revoked 60 seconds beyond the `.metadata.deletionTimestamp`").
- **INF** This is the option set lever would actually be choosing between: *no cache* (the
  RFC 7662 "disable caching entirely" branch), or *a 10-second positive cache with no negative
  cache*. **VF** Note the number exists only in k8s source — its user-facing docs never mention it.

#### F2.3 Against caching, from first-party architecture guidance

- **VF** Azure Cache-Aside, "When not to use this pattern": "The data is **sensitive or security
  related**. Storing data in a cache might be inappropriate … **Always retrieve this type of data
  from the primary source.**" And: "**Most requests don't experience a cache hit.** In this
  situation, the overhead of checking the cache and loading data into it might outweigh the
  benefits." Also "a local cache is private, so **different application instances can each have a
  copy** … [and] can quickly become inconsistent." <https://learn.microsoft.com/en-us/azure/architecture/patterns/cache-aside>
- **VF** Postgres' own cost model assumes the opposite of what a cache would buy: `random_page_cost`
  defaults to 4.0 "because **the majority of random accesses to storage, such as indexed reads, are
  assumed to be in cache**", and the docs' tip says a fully-cached database should set the two cost
  parameters equal. <https://www.postgresql.org/docs/current/runtime-config-query.html>
- **VF** lever's own doc makes revocation a documented invariant: `internal/auth/pairing.go:518` —
  "its token **stops authenticating immediately**." `store_pairing.go:219-227` stamps
  `revoked_at` with `AND revoked_at IS NULL`. **INF** A positive-result cache converts "immediately"
  into "within TTL" — a contract change to a written invariant, not a performance tweak.

#### F2.4 The three correctness hazards, separately

- **(a) Positive cached, then revoked** — **VF** Pomerium, on a named-author basis: "cached positive
  results extend the acceptance window. **Record this choice as a calculated bound, not as
  'immediate revocation.'**" <https://www.pomerium.com/learn/guides/token-status-and-revocation>
- **(b) Negative cached — freshly minted reads as unknown** — **VF** RFC 2308 is the DNS precedent:
  negative answers carry a TTL taken from "the minimum of the SOA.MINIMUM field and the SOA's TTL";
  "Values of one to three hours have been found to work well … **Values exceeding one day have been
  found to be problematic.**" §7 explicitly *declines* to cover non-definitive negatives. **INF**
  DNS negative caching is safe because NXDOMAIN is authoritative. **lever's "unknown device" is
  not** — `store_pairing.go:229` already says zero rows means "already revoked, or never existed",
  and `RevokeDevice` deliberately makes those indistinguishable. A negative entry would also swallow
  a just-minted token for its whole TTL, because the claim runs inside a transaction
  (`store_pairing.go:294`). **k8s' `failureTTL = 0` is the correct precedent and the safe choice.**
- **(c) Stampede** — **VF** `singleflight.Group.Do` is the documented answer ("duplicate function
  call suppression"). **INF** At lever's concurrency this is the least of the three: worst case is
  `MaxConns = 10` concurrent loads.

#### F2.5 The cost side cannot be sourced — and this is the report's biggest hole

- **VF** The lookup is `SELECT id, name FROM devices WHERE token_hash = $1 AND revoked_at IS NULL`
  (`store_pairing.go:123`) against a UNIQUE index (`0001_init.sql:31`). **VF** It is **not** an
  index-only scan: `name` is in neither index, so every lookup does an index descent *plus* a random
  heap fetch. <https://www.postgresql.org/docs/current/indexes-index-only-scans.html> **VF** The
  docs actively caution against fixing that: "there is little point in including payload columns in
  an index unless … an index-only scan is likely to not need to access the heap."
- **VF** **No authoritative point-query latency figure exists.** PostgreSQL publishes none. The one
  clean number found is PgDog's own pgbench on PgDog's hardware (0.128 ms, extended protocol, 10
  clients) and it measures a *proxy*, not lever. An obvious candidate source was **rejected**:
  goldlapel.com publishes timings and names a pgx exec mode (`CacheDescribeAndStatement`) that does
  not exist in v5.13.0.
- **VF** pgx already collapses this to **one round trip**: default mode is `cache_statement`
  (`pgx/v5@v5.13.0 conn.go:192`), documented as "executed in a single round trip after the statement
  is cached"; `StatementCacheCapacity` defaults to 512, so with one query text and 10 connections
  the LRU never evicts. **A cache would remove one round trip, not reduce it from two to one.**
- **VF** **The "pgx 0A000 cache-invalidation retry" does not exist.** `grep -rn "0A000"` over all of
  pgx v5.13.0 returns zero hits; there is no retry loop. The maintainer, verbatim, in
  jackc/pgx#865: "We don't try to get fancy with retries or anything like that, just return the
  error and allow the application to handle it." Invalidation is error-agnostic (`conn.go:528-538`)
  and deallocation happens at the *start of the next call* (`conn.go:1455`).
- **VF** **`poolConfig()`'s comment describes a mechanism that is not in the pinned driver.** It
  claims the tuning makes "a dead or slow database fail a request in about a second instead of
  stacking goroutines behind the driver's default 30-second connect timeout." There is **no
  30-second default in pgx v5.13.0**; the pool's floor is `ConnectTimeout = 2 * time.Minute`
  (`pgxpool/pool.go:290-293`). `HealthCheckPeriod` checks *idle* connections and never bounds a
  request; `PingTimeout` defaults to 0 ("a stalled ping can then use the acquiring caller's full
  deadline"); pgxpool exposes **no query-execution timeout at all**.

**INF — the honest failure shape today, with no request-scoped deadline anywhere in the repo:**

| Database state | What happens |
| --- | --- |
| Refusing connections | Bounded at **2 minutes** by `ConnectTimeout`, not 1 second |
| **Accepting but slow** (the dangerous one) | **No deadline at all.** `Acquire` succeeds from an idle connection and `Bind/Execute` just waits; only `WriteTimeout: 90s` ends it |
| Gone / blackholed | The acquire-time ping (default `shouldPing` threshold: idle > 1 s) eats the caller's deadline, which has none |

**INF** This is a finding *adjacent* to the card, and arguably more urgent than the cache question:
lever's auth path — and every other DB-backed path — has no query deadline. `statement_timeout` in
the DSN, or a per-request context deadline, is the thing that would make `MaxConns=10` mean what
`poolConfig()` says it means. **It is not this card's work; it belongs on the board.**

#### F2.6 Cross-process invalidation, if ever needed

- **VF** Postgres LISTEN/NOTIFY caveats: "if a NOTIFY is executed inside a transaction, the notify
  events are **not delivered until and unless the transaction is committed**" (helpful for a revoke
  channel — the signal cannot precede the durable write); "a session's listen registrations are
  **automatically cleared when the session ends**"; "if the same channel name is signaled multiple
  times with identical payload strings within the same transaction, **only one instance** is
  delivered"; "a transaction that has executed NOTIFY **cannot be prepared for two-phase
  commit**." <https://www.postgresql.org/docs/current/sql-notify.html>
- **INF** **`LISTEN` is per-session and `pgxpool` hands out arbitrary connections** — with
  `MaxConnLifetime: 1h`, every pooled connection is destroyed hourly, so an invalidation listener
  needs a **dedicated non-pooled connection held outside the pool** or it silently stops listening.
  `pgx` exposes `WaitForNotification` but no `Listen` wrapper. Nothing in the pgxpool docs says this;
  it follows from the two documented facts above.
- **INF** Not worth building now: `lever.service` is one `Type=simple` unit and there is no replica
  config in the repo.

---

### F3. Scope per token

**No source endorses a scope-less single-tenant credential, and none mandates one. lever is in the
cheapest possible retrofit position — for now.**

#### F3.1 What scopes normatively are

- **VF** RFC 6749 §3.3: "a list of **space-delimited, case-sensitive strings**. The strings are
  defined by the authorization server." Omitting scope is **not** implicit full access: "the
  authorization server **MUST** either process the request using a pre-defined default value or fail
  the request indicating an invalid scope." §7: "The resource server **MUST** validate the access
  token and ensure that … its scope covers the requested resource."
- **VF** **RFC 6750 §3.1 splits the two failures**, as SHOULDs: `invalid_token` ("expired, revoked,
  malformed") → **401**; `insufficient_scope` ("requires higher privileges than provided") →
  **403**, MAY carry a `scope` attribute. And the no-credential case must be silent: "the resource
  server **SHOULD NOT** include an error code or other error information."
  **VF** lever's bare `WWW-Authenticate: Bearer` with no attributes (`internal/auth/pairing.go:287-290`)
  is therefore the **correct** shape for "no token presented".
- **VF** The `scope` attribute is the **server's requirement**, not the token's holdings — easy to
  get backwards — and it is OPTIONAL, may appear once, and "is intended for programmatic use".
- **VF** **The claim is `scope`, singular.** A full-text grep of RFC 9068 finds no `scopes` claim;
  RFC 8693 §4.2 defines `scope` as a JSON **string**, space-separated. Any plural array in the wild
  is a vendor variant.
- **VF** RFC 9700 §2.3 makes per-request verification obligatory at the resource server and names
  scope only as a MAY-carrier. §4.10.3 rejects client-side policy: "given the ratio of clients to
  authorization and resource servers, it is considered the more viable approach to move as much as
  possible security-related logic to those servers." **INF** The same argument points away from a
  gateway; no RFC endorses gateway-side scope enforcement.

#### F3.2 What real machine credentials do — every one is a fixed enum, checked per endpoint

GitHub classic/fine-grained PATs (fixed; per-endpoint documented), Stripe restricted keys (a
resource × {None,Read,Write} matrix; "the default value for all permissions is **None**"), GitLab
deploy tokens (a closed 7-value set), Slack (`resource:action`, `missing_scope` on failure), npm
(a closed per-package set), Google (a fixed per-API catalogue). **VF** GitLab is the only vendor
examined that implements RFC 6750 §3.1 literally: "an `insufficient_scope` error with a status code
of `403`. The response body and the `WWW-Authenticate` header both list the scopes that can
authorize the request." GitHub returns 404/403; Slack uses `missing_scope`; Google uses 403 +
`ACCESS_TOKEN_SCOPE_INSUFFICIENT`.

- **VF** **The documented reason fine-grained PATs exist is exactly lever's problem:** "personal
  access tokens (classic) … have access to **all of the repositories and organizations** that the
  user could access … the `repo` scope provides broad access to all data in private repositories …
  in perpetuity." And today: "**Warning** — Your personal access token (classic) can access every
  repository that you can access."

#### F3.3 The retrofit cost — nobody narrows an issued credential in place

| Vendor | Existing all-powerful credential | Who pays |
| --- | --- | --- |
| GitHub | **Keeps working, still broad**; narrowing is an opt-in org policy that 403s every classic token at once | The org that flips the policy |
| GitLab (user PATs) | **Breaks on the enforcement date** — still listed, unusable | Users |
| GitLab (**project/group/service tokens**) | **Exempt entirely** — "continue to work after the enforcement date" | — |
| Stripe | **Keeps working, unchanged**; RAK migration is log-audit-driven with a 7-day dual-key window | Nobody forced |
| Slack | Keeps the umbrella `bot` scope; **cannot be narrowed**; new features stop working on it | The app, gradually |
| Google | Keeps consented scopes; a new capability is a 403 at first use | The caller |
| npm | **Permanently revoked, unrecoverable**, on a date that then slipped twice | Everyone, hard |

- **VF** The exemption list correlates strongly with **machine** credentials, not user credentials.
- **INF** **lever is in the cheapest position available and the window is open right now**: the mint
  route is still a 501 seam and card `tsk_0ea78178` records that nothing can mint a code, so there
  is **no population of issued tokens to migrate**. `0002_users_and_owner.sql:40-47` already
  records the position — "**No** email, no display name, **no scope column** … Per-device \*scope\*
  … is **a pure additive ALTER when it is decided**." The asymmetry that justifies it is from
  research F8 of the pairing report: adding a column later is a cheap additive ALTER on a small
  table, while an owner column later takes `SHARE ROW EXCLUSIVE` and needs the
  `NOT VALID` + `VALIDATE CONSTRAINT` dance. **Scope is the cheap direction; owner was the
  expensive one, and it was done first.**
- **INF** That reverses the moment a token exists in the wild: the first device to pair converts an
  additive ALTER into a retrofit with an issued population, which per F3.3 means either an exemption
  (a permanent second credential class) or a break.

#### F3.4 The single-operator case — the caveat that survives

- **GAP, stated plainly: no source says a scope-less single-tenant machine credential is
  acceptable.** What exists is reasoning about *why* scopes matter, and it splits in two.
- **VF** The *comprehension/consent* half evaporates at one operator. RFC 6819 §4.2.2's threat is
  "the end user may not understand the scope of the access being granted"; its countermeasures are
  explain and narrow-per-client. RFC 6749 §1.3.4 defines the client-credentials grant for
  "resources **under the control of the client**" — the RFC's own acknowledgement that a machine
  acting for itself over its own resources is a first-class case.
- **VF** The *compromise/blast-radius* half does **not** evaporate: Slack "fewer permissions mean a
  smaller attack surface if your app is ever compromised"; Stripe "if a bad actor obtains a RAK,
  they're limited to that key's permissions"; RFC 9700 §4.14.1 on refresh tokens representing "the
  full scope of access". **A leaked lever token is still a leaked lever token.**
- **VF** Microsoft states the retrofit warning directly: "It can be difficult to get into a least
  privileged model **later** if all client apps start with full privileged access." And Google's
  counter-example — for VM service accounts, keep the broad `cloud-platform` scope and do the
  narrowing in IAM, calling access scopes "the legacy method".
- **INF** So "acceptable because single-operator" is supportable for the consent half only. The
  strongest available argument for scoping *now* is not least privilege but **shape**: adding a
  scope dimension later touches `auth.Device`, `auth.TokenVerifier`, the middleware's contract, and
  every handler that needs to know — four files across three packages, versus one additive ALTER
  today.

#### F3.5 What a scope would cost in lever's code specifically

- **VF** `auth.Device` carries `ID` and `Name` only, and deliberately: "It carries **identity only**
  — no token, no token hash — so it is safe to log" (`internal/auth/pairing.go:128-136`).
- **VF** Enforcement is central middleware (`s.requireDeviceToken()` on a chi group,
  `internal/server/handlers_seams.go:51`), not per-handler. **INF** A group-level middleware cannot
  know a *per-endpoint* required scope unless scopes are declared per route — so scopes force a
  choice between a route-declared requirement the middleware reads, or a per-handler check, which
  ARCHITECTURE.md currently steers away from ("`auth` … returns middleware, not routes").
- **VF** There is no `users` writer, and `0002` left both `user_id` columns nullable with nothing
  populating `users`. **INF** A scope model would be the second permission dimension in a service
  with no principal to grant it to.

---

### F4. What the middleware attaches to the context — already settled

- **VF** `auth.Device{ID, Name}` (`internal/auth/pairing.go:128-140`), read with `auth.DeviceFrom(ctx)`
  (`:143-152`), which refuses a zero ID. `Device.String()` exists "so a device can never be logged
  as a raw struct that a future field could turn into a leak."
- **VF** `contextKeyDevice` is an unexported `contextKey int` so no other package can collide
  (`:142-146`). It is the **only** context-value pattern in the tree.
- **INF** No decision needed. The one thing worth noting for a future card: adding a field to
  `Device` is additive and safe, but `Device` is the log-safe type, so anything credential-shaped
  must not go in it.

---

## Evidence

### Credibility assessment

| Claim | Source | Tier | Notes |
| --- | --- | --- | --- |
| The verifier is already implemented and wired | `cmd/lever/main.go:131,164-173`; `internal/auth/pairing.go:547`; `internal/store/store_pairing.go:201` | T1 (source) | Read directly at `2eb0470` |
| Two 503 tests are live and correct | `cmd/lever/pairing_test.go:117-129`; `internal/server/server_test.go:237-246` | T1 | Comments state the intent explicitly |
| No standard prescribes a bearer-API-token lifetime | RFC 9700; NIST 800-63B-4; OWASP Session Mgmt | T1/T2 | Absence verified by grep, not assumed |
| k8s caches success 10 s, failure 0 s | `pkg/kubeapiserver/options/authentication.go:161-166` | T1 | **In source only** — k8s docs never state it |
| Caching auth data should go to the primary source | Azure Cache-Aside "when not to use" | T2 | Generic pattern doc, not a benchmark |
| **No citable cost for a per-row indexed lookup** | — | — | **The hole.** PgDog's 0.128 ms is someone else's proxy benchmark |
| pgx has no 0A000 retry and no query timeout | pgx v5.13.0 source; jackc/pgx#865 | T1 | Maintainer's own words |
| `poolConfig()`'s "30-second driver default" is wrong | `pgxpool/pool.go:290-293` (2-minute floor) | T1 | A comment describing a mechanism that isn't there |
| Nobody narrows an issued credential in place | GitHub, GitLab, Stripe, Slack, Google, npm docs | T2 | Six vendors, two moves, no third |
| No source blesses a scope-less machine credential | RFCs + six vendor doc sets | — | **GAP**, not a finding |

### Primary sources

**Standards:** [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) · [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) ·
[RFC 6819](https://www.rfc-editor.org/rfc/rfc6819) · [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009) ·
[RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) · [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) ·
[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) · [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) ·
[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) · [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html) ·
[NIST SP 800-63B-4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63B-4.pdf)

**Vendors:** [GitLab token lifetimes](https://about.gitlab.com/blog/access-token-lifetime-limits/) ·
[GitLab PATs](https://docs.gitlab.com/user/profile/personal_access_tokens/) ·
[GitLab fine-grained enforcement](https://docs.gitlab.com/auth/tokens/fine_grained_access_tokens/) ·
[GitLab REST auth](https://docs.gitlab.com/api/rest/authentication/) ·
[GitHub PATs](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) ·
[GitHub fine-grained launch](https://github.blog/security/application-security/introducing-fine-grained-personal-access-tokens-for-github/) ·
[npm token changes](https://github.blog/changelog/2025-09-29-strengthening-npm-security-important-changes-to-authentication-and-token-management) ·
[Stripe keys](https://docs.stripe.com/keys) · [Stripe restricted keys](https://docs.stripe.com/keys/restricted-api-keys) ·
[Slack token rotation](https://docs.slack.dev/authentication/using-token-rotation/) ·
[Slack least privilege](https://slack.dev/least-privilege-a-slack-approach-to-scopes) ·
[Auth0 refresh rotation](https://auth0.com/docs/secure/tokens/refresh-tokens/refresh-token-rotation) ·
[Pomerium token revocation](https://www.pomerium.com/learn/guides/token-status-and-revocation) ·
[Microsoft protect an API](https://learn.microsoft.com/en-us/security/zero-trust/develop/protect-api)

**Infrastructure:** [k8s auth options](https://github.com/kubernetes/kubernetes/blob/master/pkg/kubeapiserver/options/authentication.go) ·
[k8s cached token authenticator](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/authentication/token/cache/cached_token_authenticator.go) ·
[k8s service-account tokens](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) ·
[PG indexes / index-only scans](https://www.postgresql.org/docs/current/indexes-index-only-scans.html) ·
[PG runtime-config-query](https://www.postgresql.org/docs/current/runtime-config-query.html) ·
[PG NOTIFY](https://www.postgresql.org/docs/current/sql-notify.html) ·
[Azure Cache-Aside](https://learn.microsoft.com/en-us/azure/architecture/patterns/cache-aside) ·
[Google SRE — cascading failures](https://sre.google/sre-book/addressing-cascading-failures/) ·
[APNs token-based auth](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns) ·
[OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)

**Driver source:** `github.com/jackc/pgx/v5@v5.13.0` — `conn.go:192,232,528-538,1455`,
`pgxpool/pool.go:19,279,290-293,534-579,628-713` ·
[jackc/pgx#865](https://github.com/jackc/pgx/pull/865) · [jackc/pgx#841](https://github.com/jackc/pgx/issues/841) ·
[Go `sync.Map`](https://pkg.go.dev/sync#Map) · [`singleflight`](https://pkg.go.dev/golang.org/x/sync/singleflight)

**Local:** `cmd/lever/main.go:105-173` · `cmd/lever/pairing.go:6-36,50-172` ·
`cmd/lever/pairing_test.go:42-220` · `internal/auth/pairing.go:43-46,128-146,195-214,223-250,287-290,518,547-574` ·
`internal/auth/pairing_service_test.go:560-599` · `internal/auth/pairing_test.go:121-190` ·
`internal/store/store_pairing.go:110-135,201-240,294` · `internal/store/store_errors.go` ·
`internal/store/migrations/0001_init.sql:27-41` · `0002_users_and_owner.sql:36-74` ·
`internal/server/handlers_seams.go:40-51` · `internal/server/routes.go:58-91` ·
`internal/server/server_test.go:180-246` · `docs/research/pairing-codes-design.md:34-52,161` ·
`docs/decisions/0001-users-table-and-federated-identity.md` · `CONTEXT.md`

---

## Unresolved contradictions

### C1. RFC 9700 contains no instance of the word "revocation"

**Claim A:** the card asks about "revocation propagation latency" as a standards question.
**Claim B:** `grep -i revok` over RFC 9700 returns **zero hits**. Its mitigations for a stolen token
are sender-constraining (§2.2.1) and audience restriction (§4.10) — never a revocation check.
**Analysis:** not a contradiction between sources but a gap in the framing. **Impact:** the
latency question has no standards answer. Every bounded number available comes from PKI
(CA/B Forum: OCSP validity 8 h–10 d, CRL 4/7 days, republish within 24 h of revocation), a vendor
(Cloudflare RealtimeKit: "**up to 60 seconds**"), or source code (k8s: 10 s). None is an OAuth
number, and they must not be conflated.

### C2. Two research angles cited files that were not in the first grounding pass

**Claim A:** the initial read of the tree showed no `store_pairing.go`, no `0002_users_and_owner.sql`,
no `cmd/lever/pairing.go`, no `docs/`, no `CONTEXT.md`. **Claim B:** three independent angles cited
them by line number. **Analysis:** the working tree had advanced to `2eb0470`; the first pass read a
stale snapshot. Every citation was re-verified against the tree before this report was written, and
the researchers were right. **Impact:** this is *why* F0 exists, and it is the methodological note
worth keeping — a card's provenance section is a claim about a commit, not about the tree.

### C3. `poolConfig()`'s comment describes a mechanism that is not in the pinned driver

**Claim A:** `internal/store/store.go` — the tuning values are "chosen so a dead or slow database
fails a request in about a second instead of stacking goroutines behind the driver's default
30-second connect timeout." **Claim B:** there is no 30-second default in pgx v5.13.0; the pool
forces `ConnectTimeout = 2 * time.Minute` when it is ≤ 0, and pgxpool exposes no query-execution
timeout at all. **Analysis:** T1 source vs a T2 comment. The comment is wrong. **Impact:** see F2.5 —
the auth path has no deadline, and a slow-but-connecting database hangs a request until
`WriteTimeout: 90s`. **Adjacent to this card, not part of it.**

### C4. "Cache is premature" is guidance, not a measurement

**Claim A:** Azure's Cache-Aside doc says security-related data should always come from the primary
source. **Claim B:** the same document says "most requests don't experience a cache hit" — which
cuts *against* caching in general, but lever's device-token working set is small and highly
repeating, so a cache hit rate would in fact be high. **Analysis:** the two clauses of one source
point in opposite directions once applied to a small repeating key set. **Impact:** the cost
argument cannot be settled from documentation. Only a local measurement closes it (see Gaps).

---

## Gaps

1. **No citable performance number for the per-request lookup.** PostgreSQL publishes none, and the
   one clean figure found belongs to someone else's hardware and measures a proxy. One source was
   **rejected as unreliable** (goldlapel.com — it names a pgx exec mode that does not exist in
   v5.13.0). **Next step: measure it locally** — `pgbench` or a Go benchmark against the real
   `deviceSQLName` on a small `devices` table, with and without a `sync.Map`-free TTL cache. This is
   the only gap a local experiment can close, and it is the one that would actually settle F2.
2. **`make ci` was not observed to pass end to end.** `go test ./...`, `go test -race ./...`,
   `go vet -tags integration ./...` and `golangci-lint run ./...` were all **OOM-killed on this
   host** (Committed_AS ≈ 54 GB against a 24 GB CommitLimit). `go build ./...`, `go vet ./...` and
   `gofmt -l .` are clean, and ~160 top-level `--- PASS` were counted across the packages that
   could be isolated. **Next step: `go test -p 1 ./...`, or a less-loaded host**, before any card
   claims the gate is green. Related to card `tsk_557e94f3` (the lint gate).
3. **No source blesses a scope-less single-tenant machine credential.** Searched RFCs, NIST and six
   vendor doc sets. The closest are GitLab's machine-token exemption and Google's "widen the scope,
   narrow in IAM". Any claim that guidance *endorses* scopelessness would be invented.
4. **NIST SP 800-63-4 / 800-63B body text not read** (PDF only reachable as a landing page). Its
   session rules do not reach a headless bearer token, so this is unlikely to change F1.1 — but it
   is an unfilled citation.
5. **RFC 9110's effect on the 401/403 split is unverified.** RFC 6750's SHOULD predates it (2022)
   and RFC 9110 relaxed the "401 requires a challenge" rule. Not read. Relevant only if scopes land.
6. **No LISTEN/NOTIFY latency figure**, and no pgx documentation on notification delivery while a
   query is in flight. Irrelevant unless multi-instance lever is a real requirement.
7. **The renewal story does not exist.** F1.5's binding constraint: there is no route that can
   refresh a device token, `POST /v1/pairing/code` is a 501 seam, and card `tsk_0ea78178` records
   that nothing can mint a code and `users` has no writer. **Any expiry option ships a lockout with
   no exit until that card lands.**
8. **Two test files are inside the file-size breakpoint.** `internal/auth/pairing_service_test.go`
   is **599 lines** and `internal/server/handlers_pairing_test.go` is **593** — against AGENTS.md's
   ~600-line tripwire. **Neither can take a new test without a split in the same commit.**

---

## Next step

**The card's text needs fixing before anything else**, and this report is the evidence for it: the
title, the Provenance section and the Done-when clause all describe commit `2b01ce8`, six commits
back. Specifically —

1. **Retire the Done-when's "the 503 path is gone and its test is deleted."** That clause would
   delete `cmd/lever/pairing_test.go:117-129` and `internal/server/server_test.go:237-246`, both of
   which pin correct, still-live behaviour. Replace it with the two properties that *are* worth
   pinning: a valid token reaches a `/v1` handler and gets 200 (already pinned at
   `internal/auth/pairing_service_test.go:560`), and a revoked device gets 401 (already true via
   `WHERE revoked_at IS NULL` plus the `cmd/lever` adapter).
2. **Then decide the three open questions**, which this report lays out as option sets rather than
   answers: **F1.5** (lifetime — the renewal story is the binding constraint, not the column),
   **F2.4/F2.6** (revocation check — the evidence favours per-request, and k8s'
   success-10 s / failure-0 s is the precedent if a cache is ever wanted), **F3.3** (scope — the
   additive-ALTER window is open only until a device pairs).
3. **File the adjacent finding** from F2.5: lever's database-backed paths have no query deadline, and
   `poolConfig()`'s comment claims a 1-second failure that the pinned driver does not provide.
   That is a real robustness gap on the auth hot path and it is not this card's work.