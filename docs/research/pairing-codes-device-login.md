---
status: current
last-verified: 2026-12-06
verified-by: web research — 3 parallel angles, ~40 sources, 2026-12-06
task: tsk_363ee764-b5e2-40fb-b136-bb3147d92b75
---

> **Citation banner (added 2026-12-14):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

# Pairing codes end to end: what the option set actually looks like

Research for card `tsk_363ee764` — "Pairing codes end to end: mint via CLI, claim over HTTP
(device login)". This report gathers evidence and lays out the option set. It does **not**
decide anything; the open questions on the card are intent questions, and they are answered in
the design session that follows this report.

**The question this answers:** what code/token shape, TTL, single-use claim mechanics, mint path
and identity scope should lever's pairing card ship, given a CLI-only mint path, no `users`
table, and a server that must boot with no Postgres?

Credibility tiers used throughout: **T1** normative/official (RFC, NIST, PostgreSQL docs, Go
stdlib source, vendor source code) · **T2** OWASP / vendor docs / project trackers · **T3**
practitioner blogs and community threads. Local code is cited `path:line`.

---

## Executive summary

The scaffold's mechanics are sound and need no rework. SHA-256 over a 256-bit random secret is
the documented-correct construction, `consumed_at` plus a conditional `UPDATE` is the canonical
atomic single-use claim, and opaque prefixed tokens match every comparable system. Three things
the research *changes*:

1. **lever's pairing code is not an RFC 8628 `user_code`.** RFC 8628 deliberately keeps a
   human-typed `user_code` (low entropy, rate-limited) separate from a client-held `device_code`
   (high entropy), and its §5.1 brute-force reasoning only holds because a guessed user code
   grants the attacker access to *their own* account. lever has no accounts: a correct code hands
   over the victim's device token. So one string must satisfy §5.2's "very high entropy, no
   usability constraint" rule while sitting behind §5.1's "a human types this" assumption. The
   256-bit code already satisfies that; the *comment* claiming "no rate limit to be safe against
   guessing" does not, and nothing in the tree rate-limits the claim route today.

2. **`ClaimPairingCode`'s signature cannot express the card's own done-when.** Zero rows affected
   conflates not-found / expired / already-consumed, and the signature has no slot for the
   distinction. AGENTS.md requires sentinel or typed errors where "the caller must branch". The
   repo already made the opposite call for the middleware, so the resolution needs to be
   deliberate rather than inherited.

3. **One structural decision decides whether "the server runs with no Postgres" survives:** do
   the four pairing methods go on `store.Store` — forcing four `ErrDisabled` stubs onto
   `Disabled` — or stay on `*PG` behind `auth.PairingStore`, leaving `Disabled` untouched?
   Nothing in the repo signals either way. This must be settled before any code is written.

---

## Findings

### F1. Code format, entropy and lifetime

**No standard mandates a bit-floor for a human-pasted code.** Every normative source declines:

| Source | What it says about length |
| --- | --- |
| [RFC 8628 §5.1](https://www.rfc-editor.org/rfc/rfc8628.html) (T1) | "The precise length of the user code and the entropy contained within is at the discretion of the authorization server." |
| [RFC 10027 / BCP 247, Aug 2026](https://www.rfc-editor.org/info/rfc10027) (T1) | "specifying the appropriate length is out of scope for this document." Contains no occurrence of "entropy" at all. |
| [NIST SP 800-63B-4 §3.1.2.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63B-4.pdf) (T1) | Look-up secrets "SHALL be at least six decimal digits (or equivalent) in length" — ≈19.9 bits. This is the closest NIST category: a secret "used only once to prove possession". |
| [OWASP ASVS 5.0 V6.5.4](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md) (T2) | 20 bits minimum for lookup secrets. |
| [OWASP OAuth2 Cheatsheet](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) (T2) | Codifies RFC 8628's example: "8 characters from the base 20 character set `BCDFGHJKLMNPQRSTVWXZ` … with a strict limit on attempts. Each code can be used only once, or a few times at most." |

**Reference implementations cluster far above the floors:**

- **GitHub** (T2, [docs](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps)):
  `user_code` is "8 characters with a hyphen in the middle. For example, `WDJB-MJHT`"; `device_code`
  is 40 chars; `expires_in` default **900 s / 15 min**; human-side rate limit **50 submissions per
  hour per application**.
- **OpenIddict** (T3, [source](https://github.com/openiddict/openiddict-core/blob/dev/src/OpenIddict.Server/OpenIddictServerOptions.cs)):
  `UserCodeCharset` = **digits only**, with the maintainer's rationale: "user codes are meant to be
  used by humans … To ensure they remain easy enough to type **even by users with non-Latin
  keyboards**, user codes generated by OpenIddict only include ASCII digits by default."
  `UserCodeLength = 12` (≈39.9 bits), `UserCodeLifetime` = **10 min**, and "the same value should
  be chosen for both" codes.
- **Microsoft Entra** (T2, [docs](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)):
  15 min TTL; `user_code` documented only as "A **short** string". Length and alphabet unpublished.
- **HashiCorp Vault SSH OTP** (T2): a **UUIDv4 as the one-time secret** (122 bits, 36 chars),
  `lease_duration 600` (10 min), "The Vault server then deletes this OTP, ensuring that it is only
  used once."

lever's current code — `base64url(32 random bytes)` = 44 chars, 256 bits — exceeds every one of
these by an order of magnitude.

**Grouping is display-only everywhere it is documented, and input must be normalised.**
[RFC 8628 §6.1](https://www.rfc-editor.org/rfc/rfc8628.html) (T1): "the server should strip dashes
and other punctuation that it added for readability (making the inclusion of such punctuation by
the user optional)"; uppercase before comparison; "Further stripping of all characters outside the
chosen character set is recommended to reduce instances where an errantly typed character …
invalidates otherwise valid input." OpenIddict calls it `UserCodeDisplayFormat` and says it only
affects display. **Reasonable inference:** `lever-7f3k-…` grouping buys transcription accuracy and
costs no entropy, but the claim handler must normalise before hashing or two visually identical
codes hash differently.

**An ambiguity-free alphabet exists if a human-typable form is ever wanted.**
[Crockford base32](https://www.crockford.com/base32.html) / [base32-for-humans draft](https://www.ietf.org/archive/id/draft-crockford-davis-base32-for-humans-01.html)
(T1-adjacent, by the alphabet's creator): alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, excluding
`I L O U`; "Hyphens are ignored during decoding"; decoding is tolerant ("`i` and `l` will be
treated as `1` and `o` will be treated as `0`"); an optional modulo-37 check symbol "can detect
symbol-substitution and symbol-transposition errors". RFC 4648 §3.4 (T1) makes the same point
generally and concludes "**There is no universally accepted alphabet that fulfills all the
requirements.**"

**Counter-point for lever specifically.** [RFC 4648 §3.5](https://www.rfc-editor.org/rfc/rfc4648.txt)
(T1) notes pad bits must be zero for a canonical encoding, "otherwise there is no canonical
representation". A base64url code is mixed-case and contains `-_`, so a human must preserve case
exactly and two distinct strings can decode to the same bytes — the opposite of Crockford's
tolerant, case-insensitive decoding. **Reasonable inference:** lever's current format is excellent
for copy-paste and mediocre for transcription. Since the operator pastes into a desktop client
rather than typing on a phone, copy-paste is the right trade — but that is a decision, not a fact.

**Real-world abuse this defends against is documented.**
[Storm-2372](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)
(T2, Microsoft Threat Intelligence): attackers mint a legitimate device code and trick a victim
into typing it, then harvest the tokens. Active since Aug 2024. This is the threat a short TTL
bounds.

### F2. Token shape for the long-lived device credential

**Every documented long-lived bearer credential is an opaque prefixed random string.** None is a
JWT, none is self-describing:

| System | Credential | Shape |
| --- | --- | --- |
| GitHub | OAuth app token | `gho_` + 32 hex (128 bits) |
| GitHub | App refresh token | `ghr_` + 96 hex (384 bits) |
| Slack | bot / user token | `xoxb-…`, `xoxp-…` |
| Tailscale | API / auth / OAuth-client keys | `tskey-api-…`, `tskey-auth-…` |
| Stripe | secret / restricted keys | `sk_live_`, `rk_live_` |
| Microsoft Entra | access / refresh | "Opaque string", with an explicit warning not to parse them |

Sources: [GitHub credential types](https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/github-credential-types)
(T2), [Tailscale key prefixes](https://tailscale.com/docs/reference/key-prefixes) (T2),
[Stripe keys](https://docs.stripe.com/keys) (T2), Entra (T2).

**What the prefix buys** (all T2, and all directly relevant): leak detection — GitHub publishes
prefixes "so tooling can identify leaked credentials" and auto-revokes on push to a public repo;
Tailscale "partners with several companies to provide secret scanning of source code repositories";
type disambiguation for humans; and revocation scoping (GitHub's table gives lifespan *and*
association per prefix). lever already has this instinct — `TokenPrefix`/`PairingCodePrefix` in
`internal/auth/pairing.go:29-34` say the prefixes "make a leaked secret self-identifying".

**The one structured precedent, and its cost.** Tailscale's OAuth app client secret is documented
as `tskey-app-<clientID>-<secret>` — "**This is the segment between `tskey-app-` and the second
`-` in the client secret**" ([device provisioning](https://tailscale.com/docs/features/oauth-apps/device-provisioning),
T2). Note it embeds the *issuing application's* id, not a per-credential row id. Against it,
[OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
(T2): "The session ID content … **must be meaningless** to prevent information disclosure
attacks", and "**if any part of the session ID is fixed or predictable, the effective entropy is
reduced**". OpenSSH solves the same attribution problem differently — it puts the log-attribution
field (`key id`) and short handle (`serial`) inside a **signed** structure
([PROTOCOL.certkeys](https://web.mit.edu/qrlg/openssh/PROTOCOL.certkeys), T1) — which a bearer
token cannot do.

**Reasonable inference for lever:** embedding a device id in the token would let an operator
attribute a leaked token without the DB, and would *not* weaken the hash-only-storage property
(the row is still found via the unique index on `SHA-256(token)`). But it puts a guessable,
unauthenticated, non-secret field inside the credential, and any code that splits segments before
hashing becomes a place a forged id could be echoed into logs. No cited source settles the trade.

**Lever's "no expiry" on device tokens is against the current grain.** GitHub: "Starting
**January 5, 2027**, newly registered GitHub Apps and OAuth apps on GitHub.com will only support
expiring user access tokens" (T2). RFC 9700 §2.2.2 (T1): refresh tokens for public clients "MUST
be sender-constrained or use refresh token rotation". lever's tokens are long-lived by design and
revoked by `revoked_at` — defensible for a single-operator control plane, but worth recording as a
conscious choice.

### F3. The atomic single-use claim

**The canonical construction is a conditional `UPDATE … RETURNING`, and read-committed is
sufficient.** [PostgreSQL §13.2.1](https://www.postgresql.org/docs/current/transaction-iso.html)
(T1):

> If the first updater commits, the second updater will ignore the row if the first updater deleted
> it, otherwise it will attempt to apply its operation to the updated version of the row. **The
> search condition of the command (the `WHERE` clause) is re-evaluated to see if the updated
> version of the row still matches the search condition.**

And [sql-update](https://www.postgresql.org/docs/current/sql-update.html) (T1): "If `count` is 0,
no rows were updated by the query (**this is not considered an error**)." So zero-rows-affected
*is* the loss signal; checking affected rows is not a workaround. The mechanism is
`EvalPlanQual`. The same docs section gives the positive case for why read-committed is safe here:
"Because each command is affecting only a predetermined row, letting it see the updated version of
the row does not create any troublesome inconsistency."

The claim targets exactly one row by primary key, which is the shape the guarantee covers.

**Alternatives, and why each is worse:**

| Construction | Verdict | Source |
| --- | --- | --- |
| `SELECT … FOR UPDATE` then `UPDATE` | Sound but strictly more work: two round trips, "might cause a disk write", and under RR/SERIALIZABLE it converts the benign zero-rows case into `ERROR: could not serialize access`. Also §13.4.2: "`SELECT FOR UPDATE` does not ensure that a concurrent transaction will not update or delete a selected row. To do that … you must **actually update the row**". | [§13.3.2](https://www.postgresql.org/docs/current/explicit-locking.html) (T1) |
| `FOR SHARE` | **Wrong.** Two concurrent shared locks both succeed. | §13.3.2 (T1) |
| `SKIP LOCKED` | **Wrong.** A claim must never silently take a *different* code. It is the queue-worker variant. | [PG 9.5 SELECT](https://www.postgresql.org/docs/9.5/sql-select.html) (T1) |
| `INSERT … ON CONFLICT` | Wrong shape — the row already exists; there is no insert to arbitrate. | [sql-insert](https://www.postgresql.org/docs/current/sql-insert.html) (T1) |
| Advisory locks | Unnecessary; solves what the row lock solves, and the docs warn of a `LIMIT`-ordering footgun ("**danger!**"). | [§13.3.5](https://www.postgresql.org/docs/current/explicit-locking.html) (T1) |
| `SERIALIZABLE` | Buys nothing here; adds a retry loop lever has no home for ("PostgreSQL does not offer an automatic retry facility"). It would also turn the common replay case into "serialization failure → retry → maybe zero rows". | [§13.2.3](https://www.postgresql.org/docs/current/transaction-iso.html), [§13.5](https://www.postgresql.org/docs/current/mvcc-serialization-failure-handling.html) (T1) |

**Reasonable inference:** read-committed is the right default and should be a **stated choice in a
comment**, not an inherited accident. pgx v5.13.0 exposes `BeginTx` + `TxOptions{IsoLevel}` if it
is ever made explicit.

**The stamp and the device INSERT need one explicit transaction.** PostgreSQL's default is
read-committed *per statement*, so without an explicit `BEGIN` the `consumed_at` stamp could commit
before the device INSERT ran, and a crash between them burns the code without creating the device.
The in-tree pattern to copy is `migrations.applyOne` — `pool.Begin` → `tx.Exec` → `tx.Exec` →
`tx.Commit` with `defer func() { _ = tx.Rollback(ctx) }()`
(`internal/store/migrations/runner.go:180-205`).

**Sharp edge, verified:** that runner's multi-statement SQL rides the *simple* query protocol,
which "is the only PostgreSQL protocol that accepts a multi-statement string"
(`runner.go:190-194`). The claim is parameterised (`$1 = codeHash`), so it goes over the extended
protocol and **cannot** be one SQL blob — it is two separate calls.

**No official PostgreSQL doc states "consume a row exactly once" as a recipe.** The guarantee is
derived from §13.2.1 plus UPDATE's zero-rows clause, not stated. The job-claim literature that
converges on the same construction is entirely T3
(e.g. [The Postgres job-claim query that silently claims the same job twice](https://dev.to/vishwam_1705/the-postgres-job-claim-query-that-silently-claims-the-same-job-twice-2on6)).

### F4. Expiry, and the sweep that does not exist

**Enforce `expires_at > now()` in the claim's `WHERE` clause.** Per F3's re-evaluation rule, a
sweep cannot race it. [§13.4](https://www.postgresql.org/docs/current/applevel-consistency.html)
(T1): "It is very difficult to enforce business rules regarding data integrity using Read Committed
transactions because the view of the data is shifting with each statement." So a sweep is
**hygiene, never correctness** — the claim must be correct with zero rows swept.

Two consequences found in the tree:

- **No sweep mechanism exists anywhere.** No ticker, no cron, no background goroutine in
  `cmd/lever/main.go` or `internal/server`, and `auth.PairingStore` has no method for one. So
  `pairing_codes` grows without bound today.
- **The index comment is half-wrong.** `0001_init.sql` says "Minting and expiry sweeps both ask
  'which codes are still redeemable', so the index covers the expiry predicate" — but minting
  INSERTs keyed by `code_hash` (PK) and never touches `expires_at`. Only a sweep could use
  `pairing_codes_live_idx`.

**Prefer the database to own the clock.** `expires_at > now()` keeps the app clock and the DB clock
from disagreeing; `now()` vs `clock_timestamp()` is immaterial for a single-statement claim
([§9.9.5](https://www.postgresql.org/docs/current/functions-datetime.html), T1).

**Delete-on-redeem vs stamp-and-keep** is a genuine trade-off with no normative answer. OWASP
requires only the behavioural property: ASVS 6.5.1 (L2), lookup secrets must be "only successfully
usable **once**" (T2); the Forgot Password sheet requires tokens "Invalidated after they have been
used" (T2). Nothing requires row removal.

| | delete on redeem | stamp and keep (current schema) |
| --- | --- | --- |
| Atomicity | Identical — `DELETE` takes the same row lock and the same EPQ re-evaluation | Identical |
| Audit / replay forensics | Lost: a replayed code becomes indistinguishable from a never-minted one | Retained: you can alert on a replay against a known-consumed code |
| Data minimisation | Best | Rows persist holding the hash of a dead credential (low risk at 256 bits) |
| Table growth | Bounded | Unbounded without a sweep |

**It is already settled by the repo, and cannot be revisited cheaply:** `consumed_at` exists and
`0001_init.sql` is pinned by `internal/store/migrations/migrations_test.go:76-100`, which asserts
the exact column substrings; ARCHITECTURE.md says "Do not widen a file for a new feature." So
stamp-and-keep stands, and the only open question is whether a purge exists. It does not.

### F5. Hashing: settled, and confirmed by the strongest available source

**OWASP states the rule in both directions.** [ASVS 5.0 V6.5.2 (L2)](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md)
(T2):

> lookup secrets **with less than 112 bits of entropy** … are hashed with an approved password
> storage hashing algorithm that incorporates a 32-bit random salt. **A standard hash function can
> be used if the secret has 112 bits of entropy or more.**

lever's codes are `crypto/rand` 32 bytes = 256 bits, more than double the threshold. ASVS 6.5.3
also requires CSPRNG generation, which `crypto/rand.Read` satisfies.

[OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
(T2) lands even closer to lever's exact threat model:

> If read-only disclosure of the store is in your threat model, store a one-way verifier instead.
> **RFC 6819 recommends token hashes** … **A fast hash is sufficient for these random verifiers;
> password hashing algorithms are unnecessary.** … Generate the token … using a CSPRNG with
> **at least 128 bits of entropy; prefer 160 bits or more**, following OAuth's guidance
> (RFC 6749 §10.10).

The counter-rule — [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
(T2), "Fast hashing algorithms such as SHA-256 are not suitable for password storage" — exists
because *human-chosen* secrets are low-entropy. Neither property applies to a 256-bit random
credential: there is no dictionary to search and no "same password" collision to hide.
pgcrypto's own docs make the same point from the DB side (T1).

**Local confirmation, and a hard constraint.** `HashToken` is pinned by `TestHashToken`
(`internal/auth/pairing_test.go:13-54`), whose comment says "If the helper ever stops being a plain
SHA-256 hex digest, stored hashes from a previous deploy stop matching and every device is locked
out". **Changing `HashToken` is a breaking change to stored credentials.** The doc comment at
`internal/auth/pairing.go:95-103` already states the reasoning correctly.

**Constant-time comparison is not needed on the database side.** When the lookup is
`WHERE token_hash = $1`, the comparison happens inside PostgreSQL's b-tree search, whose timing
depends on tree depth and page residency, not on how many characters of the key match
([Go crypto/subtle](https://pkg.go.dev/crypto/subtle) documents the length caveat on
`ConstantTimeCompare` — "If the lengths of x and y do not match it returns 0 immediately", T1 —
which is moot for two 64-char digests).

**Contradiction to resolve:** `VerifyDeviceToken`'s settled doc comment says to "compare with
`TokenMatches`" after the hash-keyed lookup
(`internal/auth/pairing.go:314-320`). That comparison is redundant for security. An implementer
who does both follows the comment; one who skips it contradicts it. The plan must say which.

**One unenforced input contract.** `InsertPairingCode` takes a *pre-hashed* `codeHash` and
`DeviceByTokenHash` a *pre-hashed* `tokenHash`, so `store` never sees plaintext — the right split.
But the DB will not catch a caller that passes a raw token: there is no
`CHECK (code_hash ~ '^[0-9a-f]{64}$')`. A doc comment on the store methods is the only guard.

### F6. `device_id` generation

`devices.id text` has no default and no format constraint (`0001_init.sql:27-33`), and
`ClaimPairingCode` **returns** the id — which reads like app-side generation. But `auth` imports
nothing of ours and `go.mod` has exactly two direct dependencies (chi, pgx).

**`gen_random_uuid()::text` in SQL with `INSERT … RETURNING` is the only shape that satisfies
both** the dependency rule and the transaction: generation stays in `store`, `auth` stays
stdlib-only, and a rolled-back claim leaves no orphan id. Cast to `::text` to sidestep pgx's uuid
scan-target question entirely (unverified — see Gaps).

- `gen_random_uuid()` is **core since PostgreSQL 13**; before that it lived in `pgcrypto`
  ([PG 13 release notes](https://www.postgresql.org/about/news/postgresql-13-released-2077/),
  [PG 13 §9.14](https://www.postgresql.org/docs/13/functions-uuid.html), T1). The repo runs
  `postgres:16-alpine` (`Makefile`), so it is available.
- **`uuidv7()` needs PostgreSQL 18**
  ([PG 18 release notes](https://www.postgresql.org/docs/18/release-18.html), T1) and would break
  `make db-up` outright. The write-amplification argument for time-ordered PKs is **T3 blogs only**
  and unmeasured; no official PostgreSQL guidance on random-vs-time-ordered PKs exists. At a
  handful of devices the entire argument is moot. **Not recommended.**
- No server version is documented anywhere in the repo, and pgx/v5's supported floor is PG 14.
  Worth one line in the plan.

### F7. Who mints: the CLI's shape

**Shape (a), CLI-writes-directly-to-the-DB, has exact in-tree precedent.** `-migrate` already
opens the store, refuses with a named fix when the DB is unset
(`cmd/lever/main.go:243-245` — "lever: migrations need a database: set LEVER_DATABASE_URL"), and
type-asserts `*store.PG` for the pool (`main.go:254-257`). `ARCHITECTURE.md` states the rule as
fact: "`cmd/lever` is the only package reaching both `store` … and `server`". It also says
`cmd/lever` "Deliberately does not own: Any handler or SQL statement" — so the INSERT must go
through a `store` method, not into `main.go`.

**Shape (b), loopback HTTP, needs a credential that does not exist.** `POST /v1/pairing/code` is
registered with throttle only, no auth (`internal/server/routes.go:64-70`); there is no operator
credential anywhere in the tree; and the only verifier is device tokens — **circular for the first
device**. It also requires the server to be running, and "loopback" is not guaranteed:
`config.go:237` defaults `Address` to `":8080"`, an empty host meaning all interfaces.

**Shape (c), a unix domain socket, carries a hard lesson.** Precedent is strong (Tailscale
`--socket`, Docker `/var/run/docker.sock`, T1/T2), and `lever.service:66` already allows
`AF_UNIX`. But Tailscale's socket "has `0666` permissions by default" and has produced
privilege-escalation reports
([tailscale#19611](https://github.com/tailscale/tailscale/issues/19611), T2;
[tailscale#22117](https://github.com/tailscale/tailscale/pull/22117) restricted socket-served
endpoints to root). Docker's equivalent warning is canonical: "The daemon does not re-authenticate
the client." It also adds a listener, a socket path, a file mode, and a `ReadWritePaths` decision
(`lever.service:53,59` — `ProtectSystem=strict`, and "lever writes nothing today").

| | (a) direct DB | (b) loopback HTTP | (c) UDS |
| --- | --- | --- | --- |
| Works with no `LEVER_DATABASE_URL` | No — but a ready-made refusal exists | 503 anyway (mint writes to `Disabled`) | Same as (b) |
| Needs the server up | **No** | Yes | Yes |
| Needs a caller credential | No new one — the DB URL is it | None exists; circular | Peer credentials (uid) |
| Docker | `docker run --rm lever pair` (`Dockerfile:53-55`) | Needs a published port + an HTTP client distroless lacks | Needs a shared volume |
| In-tree precedent | **Yes** — `-migrate` | No | No |

**Verified local fact: `lever pair` is not a working subcommand today.** `flag.Parse()`
(`main.go:48`) stops at the first non-flag argument, so `pair` lands unread in `flag.Args()`,
`*migrate == ""`, and the process **falls through to starting the HTTP server**. The stdlib
documents `FlagSet` as the subcommand mechanism
(`/usr/lib/golang/src/flag/flag.go:76-81`, T1), so this needs either a `-pair` flag mirroring
`-migrate` or an explicit `os.Args[1]` dispatch before `flag.Parse()`.

### F8. Single-operator identity: a decision to record, not a gap to fill

**No precedent supports "a `users` table is required now."**

**What lever has:** no `user_id`, `owner_id` or `tenant_id` anywhere
(`0001_init.sql:27-33,47-53`). Grepping `*.go`/`*.sql`/`*.md` for owner/operator/account/user
finds zero domain hits — every match is prose or a DB test fixture. `auth.Device{ID, Name}`
(`internal/auth/pairing.go:57-62`) *is* the entire identity model.

**Precedent, strongest first:**

- **Grafana** (T2, [grafana#24588](https://github.com/grafana/grafana/issues/24588)) — the key
  data point, because it shows the cost in *both* directions. Multi-org shipped early, then was
  **proposed for removal**: "Multi-org support is currently a big usability problem … Removing
  multi-org support would make Grafana a lot easier to manage." It was kept only because removal
  was "very disruptive" ([grafana#26853](https://github.com/grafana/grafana/pull/26853)). The
  residual cost is still visible: users hand-fixing `update grafana.user set org_id = 1 where
  id = 1`, and [grafana#3269](https://github.com/grafana/grafana/issues/3269) noting missing
  foreign keys on `org_user`.
- **n8n** (T2, [n8n#20697](https://github.com/n8n-io/n8n/issues/20697),
  [n8n#24484](https://github.com/n8n-io/n8n/issues/24484)) — single owner from day one, roles
  back-filled later, and an identity-column migration **still breaking upgrades years later**
  (`column ….role does not exist`).
- **Home Assistant** (T1, [0.74 release notes](https://www.home-assistant.io/blog/2018/07/20/release-74))
  — multi-user landed as a tech preview needing a second release for a UI, and the retrofit's
  follow-on costs continued for years.
- **Actual Budget** (T1/T2, [multi-user docs](https://actualbudget.org/docs/config/multi-user)) —
  the closest analogue to lever: **no passwords, no users table**. Identity is externalised to an
  OIDC provider and authorization is *resource ownership* (who owns this budget file).
- **The bar for recording it** (T2, [overlaid#11](https://github.com/subculture-collective/overlaid/issues/11))
  — a real project's ADR acceptance criteria: "It names the tables and the enforcement mechanism.
  It states the migration path for an existing install. It lists the alternatives considered."

**What a later `user_id` actually breaks.** Schema-level: adding a NOT NULL FK to a populated table
takes a `SHARE ROW EXCLUSIVE` lock and normally needs the two-phase `NOT VALID` +
`VALIDATE CONSTRAINT` dance (T1/T3) — cheap now, irrelevant at one operator. Application-level,
and this is the expensive part: auditing every query, with silent cross-tenant reads as the
failure mode. The T3 sources on this are directionally consistent but low-tier; the citable
evidence is Grafana and n8n above.

**Concretely for lever's schema** (inference): a `user_id` column would *not* invalidate
`devices.token_hash UNIQUE` or `pairing_codes.code_hash PK`, and would not break the auth hot path.
What it *would* force is a backfill of every existing `devices` row to an owner that does not yet
exist, a decision about whether pre-`user_id` devices are orphaned or implicitly owned, and a
re-audit of every query. That is the Grafana story in miniature.

**And there is nowhere to record it.** `docs/` does not exist, though AGENTS.md:84-85 and
README.md:166-167 both mandate `docs/decisions/NNNN-slug.md`. So "say so explicitly and record it"
has two halves: write the sentence, and create the directory the sentence lives in.

**What settings sync needs** (inference from VS Code, T1
[docs](https://code.visualstudio.com/docs/configure/settings-sync)): sync is keyed to an external
account, and **per-device scope is a first-class schema concept** — "settings with the `machine` or
`machine-overridable` scope" are excluded from sync. Devices get a **server-derived default name
from OS and channel**, and are renameable and remotely revocable. Read against lever, the card's
worry maps to a `(owner, device, scope)` triple where `scope` must exist independent of owner.
Adding a scope column later is a pure additive `ALTER` on a small table; adding an owner column
later is the story above. **That asymmetry is the useful evidence.**

### F9. Device naming: the field is unvalidated on every axis

`device_name` is client-supplied by design and threaded through three layers with **no validation
anywhere**: `MintPairingCode(ctx, deviceName)` (`internal/auth/pairing.go:290`) →
`InsertPairingCode(…, deviceName, …)` (`:237`) → `devices.name text NOT NULL`
(`0001_init.sql:29`). No length cap, no charset, no uniqueness, no `CHECK`.

**The crux:** the repo's own logging rule *directs* the untrusted string into the log.
`Device.String()` renders `device %s (%s)` with `Name`
(`internal/auth/pairing.go:56-66`), and AGENTS.md:74 says "log only the device id/name".

**Mitigating fact, verified in the stdlib.** `slog`'s JSON handler escapes newlines and control
bytes, so a forged second log record is not possible: `appendEscapedJSONString` at
`/usr/lib/golang/src/log/slog/json_handler.go:183-215` handles `'\n'`, `'\r'`, `'\t'` and emits
`u00xx` for every other byte `< 0x20`; invalid UTF-8 becomes `U+FFFD`. (Read from Go 1.27.4
source, not executed — see Gaps.)

**But that is not the end of the guidance.** OWASP
[Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) (T1): "Perform
sanitization on all event data to prevent log injection attacks e.g. carriage return (CR), line
feed (LF) and delimiter characters", and "Some logging frameworks do not consider log injections
through CRLF in unstructured logs to be a vulnerability". Same page: data from a different trust
zone "may be missing, modified, forged, replayed and could be malicious – it must always be treated
as untrusted data." The weakness class is
[CWE-117](https://cwe.mitre.org/data/definitions/117.html) (T1). A claim comes from a client
holding **nothing but the code** — the definition of a different trust zone. Go's *unstructured*
logger has no escaping at all, which is why "we're JSON so we're fine" breaks the moment a
`TextHandler` or shell wrapper appears.

`slog.HandlerOptions.ReplaceAttr` is the stdlib-sanctioned hook for central sanitisation —
documented for "sanitize personal information"
(`/usr/lib/golang/src/log/slog/handler.go:168-172`, T1). lever sets no `ReplaceAttr`
(`cmd/lever/main.go:79-83`), and logger output shape is already pinned by tests.

**Unicode / RTL / homoglyphs** are a documented spoofing surface (Trojan Source,
[CVE-2021-42574](https://lwn.net/Articles/874951), T2/T3): an RTL override or homoglyph in a
device name read by a human in a device list can make `work-laptop` render as something else, or
make two entries look like one. `devices.name` has no unique constraint, so duplicates are
silently allowed.

**Every precedent bounds the field or bounds who supplies it** — none stores an arbitrary client
string unbounded:

| System | Approach | Source |
| --- | --- | --- |
| Tailscale | **Derives** from the OS hostname, sanitises (`🎊 free form 🎊` → `free-form`), enforces uniqueness with a `-1` suffix; client may override with `--hostname` | [machine names](https://tailscale.com/docs/concepts/machine-names) (T1) |
| VS Code | Server-derived default from OS + channel; user-renameable | [settings sync](https://code.visualstudio.com/docs/configure/settings-sync) (T1) |
| Kubernetes | **Rejects** anything outside DNS-1123 (253 chars, lowercase alnum + `-` + `.`) | [object names](https://kubernetes.io/docs/concepts/overview/working-with-objects/names) (T1) |
| Syncthing | Name is **display-only**; identity is a key, "never by their name" | [device IDs](https://docs.syncthing.net/dev/device-ids.html) (T1/T2) |
| Docker | Server **assigns** a name when the client omits one | (T3) |

**lever's own in-tree pattern for exactly this class of problem** is `maxRequestIDLen = 128` on the
untrusted `X-Request-ID` header, with the comment "it comes from an untrusted header and lands in
every log record for the request" (`internal/server/middleware.go:77-90`).

One related live path: `MintPairingCode`'s error formats the caller-supplied name with `%q`
(`internal/auth/pairing.go:290`), and `respond.go:40-42` says error messages must be "a fixed
string from this package or a deliberately client-safe error text — never a wrapped internal
error". If that error ever reaches a response body, `%q` on untrusted input is worth a decision.

### F10. Secret hygiene for a minted code on a terminal

**lever cannot reprint, and that is the mainstream position.** Only the hash is stored
(`0001_init.sql:10-13`), so the loss path is "mint a new one", not "show me again". Systems that
*can* reprint say why it is acceptable and the reason does not apply here — TOTP secrets are
stored reversibly because the server must compute codes. AWS states it as policy (T1/T2): "AWS does
not allow retrieval of a secret access key after its initial creation … If you have lost your
secret access key, you can always replace it." GitHub: "you will not be able to see the token
again" (T2).

**TTY detection before printing.** `golang.org/x/term` offers `IsTerminal(fd)` and
`ReadPassword(fd)` ("reads a line of input from a terminal without local echo", T1) — but it is
**not** in `go.mod`, and would be lever's first `golang.org/x/*` direct dependency. AGENTS.md
fixes the settled stack (chi, pgx, slog, env-only config, stdlib testing) and says to revisit it
"on the board, not in a PR". A zero-dependency precedent already ships as a transitive dep — chi's
own heuristic at `chi@v1.5.5/middleware/terminal.go:35-52`:

```go
// This is sort of cheating: if stdout is a character device, we assume
// that means it's a TTY. … We could solve this properly by pulling in a
// dependency on …ssh/terminal, for instance, but as a heuristic … I'd
// really rather not.
fi, err := os.Stdout.Stat()
if err == nil { m := os.ModeDevice | os.ModeCharDevice; IsTTY = fi.Mode()&m == m }
```

**Precedent for a non-interactive escape hatch:** `gh auth login -c/--clipboard` — "Copy one-time
OAuth device code to clipboard" (T1/T2, [manual](https://cli.github.com/manual/gh_auth_login)).
**Reasonable inference:** a `lever pair` that *prints* never puts the code in the command line, so
shell history is a non-issue for output; it becomes real only if a future flag takes the code or a
device name as an argument.

**One deployment fact worth knowing:** `lever.service:117-118` sends both stdout and stderr to the
journal, and `cmd/lever/main.go:83-84` builds the JSON logger on **stdout**. So for the *server*,
stdout *is* the log — consistent with "the token is never logged"
(`internal/auth/pairing.go:222`).

---

## Unresolved contradictions

These need a decision, not more research. Each is stated with both sides.

1. **Enumeration vs client behaviour.** OWASP
   [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
   (T2) and ASVS 6.3.8 (L3) require one generic error, "regardless of whether the user ID or
   password was incorrect; the account does not exist; the account is locked or disabled", to
   "prevent the creation of a discrepancy factor" — and name the timing channel explicitly.
   RFC 8628 §3.5 (T1) *mandates* distinct codes (`expired_token`, `authorization_pending`,
   `slow_down`, `access_denied`) because the client's next move depends on which it received.
   lever's middleware already collapsed unknown/revoked/expired into one 401, with the reasoning
   written down: "deliberately does not distinguish the three cases, which would leak which devices
   exist" (`internal/auth/pairing.go:41-44`).

   **Reasonable inference — my reading, not a cited fact:** the audiences differ, so the answers
   differ. The enumeration risk is about learning *whether a secret exists*; for a 256-bit code
   that answer is worthless (an attacker would have to guess the secret to compute its hash). The
   client-behaviour requirement is about *what to do next*, which is orthogonal. So: collapse
   "unknown code" with the others, but keep "expired" and "consumed" distinguishable — which is
   also what the card's done-when reads as requiring ("the same code claimed twice fails; an
   expired code fails").

2. **`TokenMatches` inside `VerifyDeviceToken`.** The settled doc comment
   (`internal/auth/pairing.go:314-320`) says to compare with it after a hash-keyed lookup that
   already succeeded. F5 establishes that comparison is redundant for security. Follow the comment
   or contradict it?

3. **The redundant partial index.** `devices_active_token_idx ON devices (token_hash) WHERE
   revoked_at IS NULL` sits alongside `token_hash UNIQUE`; the equality probe scans the unique
   index regardless, so the partial index adds a second index to maintain on every INSERT and
   revoke-UPDATE. PostgreSQL is blunt that a partial index's "advantage over a regular index will
   be minimal" (§11.8, T1). The migration comment overstates the win. Not worth a schema change,
   but worth a sentence in the plan.

4. **Rate limiting: the premise is confirmed, not assumed.** `internal/auth/pairing.go:41-46`
   claims 256 bits means the code "needs no rate limit to be safe against guessing". No source
   endorses that as a general property: RFC 8628 §5.1 frames rate limiting as a *co-factor*
   ("when combined with rate-limiting and other mitigations") and gives a worked example where a
   34.5-bit code plus a 5-attempt budget reaches 2⁻³²; NIST SP 800-63B-4 §3.2.2 makes throttling a
   SHALL. **Verified locally:** `chimw.ThrottleBacklog(256, 128, 5s)` on the pairing routes is a
   *concurrency* limiter, not a rate limiter — it bounds in-flight requests, not attempts per
   window (`chi/middleware/throttle.go:42-54`). So nothing rate-limits the claim today. Card
   `tsk_00a2c535` ("Pairing endpoint abuse protection") owns the fix; this report establishes that
   its premise is true.

5. **Angle 3 misattributed the open questions to "card #17".** They are in the `<task>` block for
   `tsk_363ee764` (board card #2), read directly. The real gap it found stands: `docs/decisions/`
   does not exist.

---

## Gaps

**What this report could not establish:**

- **No standard bit-floor for a human-pasted code.** RFC 8628 leaves it to discretion; RFC 10027
  says it is out of scope; NIST's floor is ~20 bits. Any number lever picks is a judgement, not a
  citation.
- **GitHub's and Entra's `user_code` alphabets are unpublished.** Tailscale's interactive AuthURL
  length, alphabet and TTL are unpublished. Discord documents no device flow and no token format.
  Slack documents no device-flow parameters.
- **No official PostgreSQL guidance** on "consume a row exactly once" (derived, not stated), on
  delete-on-redeem vs stamp-and-keep, or on random-vs-time-ordered primary keys.
- **Unverified:** how pgx maps a non-UTC Go `time.Time` into a `timestamptz` parameter — relevant
  because `InsertPairingCode` takes `expiresAt time.Time` and a naive local-zone `time.Now()` could
  round-trip oddly. pgx's default scan target for a `uuid` column (sidestepped by `::text`).
  `ConstraintName` behaviour for unnamed constraints (inferred `pairing_codes_pkey` /
  `devices_token_hash_key`, not confirmed). The `slog` escaping claims are read from Go source, not
  observed by running code.
- **No Archimedes-side client exists.** Nothing in `~/Coding/Archimedes/archimedes` references
  lever's API, so the wire contract — request/response shape, whether the client sends a device
  name, where it would get one — is constrained by nothing external. Card `tsk_bd76f5f9` is
  greenfield and can be shaped to fit this contract.

**What the findings point at as work to do — the handoff:**

1. **Settle the structural question first.** Do the four pairing methods go on `store.Store`
   (forcing four `ErrDisabled` stubs onto `Disabled`, matching the `Ping` precedent) or stay on
   `*PG` behind `auth.PairingStore` (leaving `Disabled` untouched)? This decides whether
   "the server runs with no Postgres" survives, and nothing in the repo signals either way.
2. **Then the code format** — keep 256-bit base64url, or move to a human-typable form with
   normalisation on input (F1).
3. **Then the error taxonomy** — resolve contradiction 1, which the signature cannot currently
   express (F3, `ClaimPairingCode` has no slot for the failure kind).
4. **Decide the expiry sweep** — add a purge seam or accept unbounded growth explicitly (F4).
5. **Decide device-id generation** — `gen_random_uuid()::text` is the shape that respects both
   constraints (F6).
6. **Record the single-operator decision** in `docs/decisions/NNNN-slug.md`, naming tables,
   enforcement mechanism, migration path and alternatives (F8). Note that this creates
   `docs/decisions/`, which AGENTS.md and README already mandate and which does not exist.
7. **Bound `device_name`** — length cap, charset, and a sanitisation point, following
   `maxRequestIDLen = 128` as the in-tree pattern (F9).

**Next step:** design from this report. Planning belongs to `specify`, in a session started from
card `tsk_363ee764` — not from this one.

---

## Evidence

### Credibility assessment

The strongest findings rest on T1 sources that state the rule *explicitly* rather than by
implication: PostgreSQL's read-committed re-evaluation clause (§13.2.1) for the atomic claim, and
ASVS 6.5.2's 112-bit threshold for the hashing choice. Both are the exact rule, in both
directions, not an analogy.

The weakest are the T3 multi-tenancy blog posts in F8, which are directionally consistent with the
Grafana and n8n tracker evidence but would not be cited alone. F8's conclusion rests on the T1/T2
precedents; the blogs are corroborating colour.

Two findings are **inferences flagged as such** and should not be read as sourced: the
"audiences differ" resolution of contradiction 1, and the `(owner, device, scope)` reading of what
settings sync needs (F8).

### Primary sources

**Normative / official (T1)**

- [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628.html) — §3.2, §3.3, §3.5, §5.1, §5.2, §5.4, §6.1. Not obsoleted; no "device flow 2.0" exists ([datatracker](https://datatracker.ietf.org/doc/rfc8628/)).
- [RFC 10027 / BCP 247 — Best Current Practice for Security of Cross-Device Flows](https://www.rfc-editor.org/info/rfc10027) — Aug 2026, the newest normative guidance; §6.1.1–6.1.12.
- [RFC 9700 / BCP 240 — Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/info/rfc9700) — §2.2.2, §4.14.
- [RFC 4648 — Base16, Base32, Base64 Encodings](https://www.rfc-editor.org/rfc/rfc4648.txt) — §3.4, §3.5.
- [RFC 6819 — OAuth 2.0 Threat Model](https://www.rfc-editor.org/rfc6819.html) — store token hashes only.
- [NIST SP 800-63B-4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63B-4.pdf) — §3.1.2.1, §3.1.2.2, §3.2.2.
- PostgreSQL: [§13.2 Transaction Isolation](https://www.postgresql.org/docs/current/transaction-iso.html) · [§13.3 Explicit Locking](https://www.postgresql.org/docs/current/explicit-locking.html) · [§13.4 Application-Level Consistency](https://www.postgresql.org/docs/current/applevel-consistency.html) · [§13.5 Serialization Failure Handling](https://www.postgresql.org/docs/current/mvcc-serialization-failure-handling.html) · [sql-update](https://www.postgresql.org/docs/current/sql-update.html) · [sql-insert](https://www.postgresql.org/docs/current/sql-insert.html) · [§11.8 Partial Indexes](https://www.postgresql.org/docs/current/indexes-partial.html) · [§63.5 Index Uniqueness Checks](https://www.postgresql.org/docs/current/index-unique-checks.html) · [§9.15 UUID Functions](https://www.postgresql.org/docs/current/functions-uuid.html) · [PG 13 release](https://www.postgresql.org/about/news/postgresql-13-released-2077/) · [PG 18 release](https://www.postgresql.org/docs/18/release-18.html)
- [CWE-117 — Improper Output Neutralization for Logs](https://cwe.mitre.org/data/definitions/117.html)
- Go stdlib source (read locally, Go 1.27.4): `log/slog/json_handler.go:183-215` (JSON escaping), `log/slog/handler.go:168-172` (`ReplaceAttr`), `flag/flag.go:76-81` (`FlagSet` subcommands)
- [crypto/subtle](https://pkg.go.dev/crypto/subtle) · [golang.org/x/term](https://pkg.go.dev/golang.org/x/term) · [pgx/v5](https://pkg.go.dev/github.com/jackc/pgx/v5) · [chi middleware/throttle.go](https://github.com/go-chi/chi) (local module cache)
- Vendor source: [OpenIddict server options](https://github.com/openiddict/openiddict-core/blob/dev/src/OpenIddict.Server/OpenIddictServerOptions.cs) · [cli/cli authflow](https://github.com/cli/cli/blob/trunk/internal/authflow/flow.go) · [cli/oauth device flow](https://github.com/cli/oauth/blob/HEAD/device/device_flow.go) · [chi terminal.go](https://github.com/go-chi/chi)

**Vendor documentation (T2)**

GitHub device flow and [credential types](https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/github-credential-types) · [gh auth login manual](https://cli.github.com/manual/gh_auth_login) · [Microsoft Entra device code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code) · [Storm-2372 device code phishing](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/) · [Tailscale machine names](https://tailscale.com/docs/concepts/machine-names) · [Tailscale key prefixes](https://tailscale.com/docs/reference/key-prefixes) · [Tailscale device provisioning](https://tailscale.com/docs/features/oauth-apps/device-provisioning) · [Tailscale auth keys](https://tailscale.com/docs/features/access-control/auth-keys) · [Vault SSH OTP](https://developer.hashicorp.com/vault/docs/secrets/ssh/one-time-ssh-passwords) · [VS Code Settings Sync](https://code.visualstudio.com/docs/configure/settings-sync) · [Actual Budget multi-user](https://actualbudget.org/docs/config/multi-user) · [Syncthing device IDs](https://docs.syncthing.net/dev/device-ids.html) · [Kubernetes object names](https://kubernetes.io/docs/concepts/overview/working-with-objects/names) · [Stripe keys](https://docs.stripe.com/keys) · [OpenSSH PROTOCOL.certkeys](https://web.mit.edu/qrlg/openssh/PROTOCOL.certkeys)

**OWASP (T2)**

[ASVS 5.0 V6 Authentication](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md) (6.5.1, 6.5.2, 6.5.3, 6.5.4, 6.3.8) · [ASVS V11 Cryptography](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x20-V11-Cryptography.md) · [OAuth2 Cheatsheet](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) · [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) · [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) · [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) · [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) · [Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)

**Project trackers (T2)**

grafana#24588 · grafana#26853 · grafana#3269 · n8n#20697 · n8n#24484 · n8n#44193 · tailscale#19611 · tailscale#22117 · overlaid#11 · cli/cli#11354

**Local code**

`AGENTS.md` · `ARCHITECTURE.md` · `README.md` · `Makefile` · `Dockerfile` · `lever.service` · `go.mod` · `cmd/lever/main.go` · `internal/config/config.go` · `internal/auth/pairing.go` · `internal/auth/pairing_test.go` · `internal/server/routes.go` · `internal/server/handlers_seams.go` · `internal/server/middleware.go` · `internal/server/respond.go` · `internal/store/store.go` · `internal/store/store_test.go` · `internal/store/migrations/0001_init.sql` · `internal/store/migrations/runner.go` · `internal/store/migrations/migrations_test.go`