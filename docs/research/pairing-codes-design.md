---
status: approved
last-verified: 2026-12-06
verified-by: design session with the project owner, 2026-12-06, grounded in docs/research/pairing-codes-device-login.md
task: tsk_363ee764-b5e2-40fb-b136-bb3147d92b75
---

# Pairing codes end to end — approved design

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

Design for card `tsk_363ee764`. Grounded in
[pairing-codes-device-login.md](pairing-codes-device-login.md), which owns the evidence and
the citations; this document owns the decisions. Terminology is settled in
[CONTEXT.md](../../CONTEXT.md).

**This design supersedes the card's title.** "Mint via CLI" is retired: lever is a hosted
webpage with an API, not a server-host tool, so the mint path is a service seam and the
`lever pair` subcommand is not built. A `users` table is now in scope — see
[ADR 0001](../decisions/0001-users-table-and-federated-identity.md).

---

## Terminology

From `CONTEXT.md`, and binding on every identifier in this card:

- **Pairing code** — a one-time, high-entropy string, claimed exactly once for a device
  token. It collapses RFC 8628's `user_code` and `device_code` into one value. Because
  lever has no accounts, a correct code yields the operator's own device token, so RFC
  8628 §5.1's reasoning about *short human-typed* codes does **not** transfer to it.
- **Claim** — the canonical verb. Retires "redeem" (schema comment, some prose) and
  "exchange" (README, ARCHITECTURE).
- **Device**, **Device token** — as defined in `CONTEXT.md`.

## Scope

**In scope:**

1. A `users` table, and `devices.user_id` as a foreign key.
2. `pairing_codes.user_id`, so a claim can copy the owner onto the device it creates.
3. `auth.PairingService.MintPairingCode` and `ClaimPairingCode` implemented over
   `PairingStore`.
4. The four `PairingStore` methods implemented on `*PG`.
5. `VerifyDeviceToken` implemented, so `RequireDeviceToken` stops answering 503.
6. `pairingClaimHandler` wired to the service; `pairingCodeHandler` stays a 501 seam.

**Out of scope — separate cards:**

- The signup website, OIDC, and any user-provisioning path (ADR 0001).
- Auth on `POST /v1/pairing/code`. It stays 501 until something authenticated can call it.
- The expiry sweep (research F4: no purge mechanism exists anywhere in the repo).
- Device list/revoke UI (card `tsk_f426f3e8`).
- Rate limiting on the claim route (card `tsk_00a2c535`). Research established its premise:
  `chimw.ThrottleBacklog` is a *concurrency* limiter, not a rate limiter, so nothing
  rate-limits the claim today.
- The Archimedes client (card `tsk_bd76f5f9`). Nothing in that repo references lever's API,
  so the wire contract is unconstrained by anything external and can be shaped to fit.

**Why the mint path is a seam and not a route.** No route in lever is authenticated today,
and the only credential that exists is a device token — which is circular for the first
device. Wiring `POST /v1/pairing/code` unauthenticated would let anyone mint a code that
yields a device token. The scaffold already has the right convention for this: a route
whose feature is unbuilt answers **501**, not 404 and never a plausible fake.

## Boundaries

| Layer | Owns | Does not own |
| --- | --- | --- |
| `auth.PairingService` | Mint/claim/verify orchestration, hashing, TTL, sentinel errors | SQL, HTTP status codes |
| `auth.PairingStore` | The seam `*PG` satisfies. Gains `userID` on insert | Any `store` import — `auth` imports nothing of ours |
| `store` — new `store_pairing.go`, `store_users.go` | SQL, the claim transaction, id generation | `auth`, HTTP concerns |
| `server` handlers | Request parsing, status mapping, response JSON | Business rules |

**`store.Store` and `Disabled` are untouched.** This is the structural decision the research
flagged as deciding everything else: the pairing methods live on `*PG` behind
`auth.PairingStore`, so `Disabled` gains no stubs and "the server boots with no Postgres"
holds *by construction* rather than by four `ErrDisabled` returns.

`server.Deps` gains a `Pairing` field. When it is nil — no database configured — the claim
route answers **503**, exactly as the notification routes answer 503 from a nil `Verifier`
today. That is the same mechanism the scaffold already established, so no new failure mode
is introduced.

## The claim

One transaction, **read-committed as a stated choice in a comment** rather than an inherited
accident:

```sql
BEGIN;

UPDATE pairing_codes
   SET consumed_at = now()
 WHERE code_hash = $1
   AND consumed_at IS NULL
   AND expires_at  > now()
RETURNING device_name, user_id;
  -- zero rows ⇒ the claim failed; classify below

INSERT INTO devices (id, name, user_id, token_hash)
     VALUES (gen_random_uuid()::text, $2, $3, $4)
RETURNING id;

COMMIT;
```

Why this shape, with the evidence in the research report (F3):

- **Zero rows affected *is* the loss signal.** PostgreSQL re-evaluates the `WHERE` clause
  against the newest committed tuple version (`EvalPlanQual`), so two concurrent claims of
  the same code cannot both succeed. `sql-update` states zero rows "is not considered an
  error", so checking affected rows is the mechanism, not a workaround.
- **The stamp and the device INSERT must share one transaction.** Read-committed is
  per-statement by default, so without an explicit `BEGIN` a crash between them would burn
  the code without creating the device. The in-tree pattern is
  `migrations.applyOne` (`internal/store/migrations/runner.go:180-205`).
- **Two parameterised calls, not one SQL blob.** That runner's multi-statement trick rides
  the *simple* query protocol, which cannot carry parameters; the extended protocol is what
  a `$1` claim uses.
- **`SERIALIZABLE` is rejected.** It buys nothing over the conditional `UPDATE` here, adds a
  retry loop lever has no home for ("PostgreSQL does not offer an automatic retry
  facility"), and would turn the common replay case into "serialization failure → retry →
  maybe zero rows".
- **`FOR SHARE` and `SKIP LOCKED` are both wrong.** Two shared locks both succeed;
  `SKIP LOCKED` would silently take a *different* code, which a claim must never do.

**Expiry lives in the `WHERE` clause, not in a sweep.** Because the predicate is
re-evaluated under contention, a sweep cannot race it — so a sweep is hygiene, never
correctness, and the claim is correct with zero rows swept. Prefer `now()` over a Go
`time.Time` so the app clock and the DB clock cannot disagree.

## Errors

Sentinel errors in `auth`, signature unchanged. AGENTS.md requires sentinel or typed errors
wherever "the caller must branch", and `ClaimPairingCode` returns only
`(deviceID, token, error)` — so the sentinels are the mechanism.

| Outcome | HTTP | Why |
| --- | --- | --- |
| Claim succeeded | 201 + token | The token is shown once; only its hash is stored |
| `ErrCodeExpired` | **410** | The client must re-mint. RFC 8628 §3.5 mandates this distinction precisely because the client's next move depends on it |
| `ErrCodeConsumed` | **409** | Replay. Distinguishable for forensics, which stamp-and-keep preserves |
| `ErrCodeUnknown` | **Same response as expired** | Collapsed deliberately — "does this code exist" is the one answer worth hiding |
| `23505` on `devices.token_hash` | 500 | Impossible at 256 bits; a real bug |
| Store disabled | 503 | The repo's existing convention |
| Any other DB error | 500, never 401 | Mirrors `TokenVerifier`'s documented contract |

**The classification read.** When the `UPDATE` returns zero rows, one *read-only* `SELECT`
of `consumed_at` and `expires_at` labels the failure. It never drives a decision — the
decision was already made by the zero-row result — and it must not be branched on to
produce different responses for "unknown" and "expired", which is the enumeration leak the
collapse exists to prevent.

**Resolving the research's contradiction 1.** OWASP requires one generic error always; RFC
8628 §3.5 mandates distinct codes. Both are right for their audience: the enumeration risk
is about learning *whether a secret exists*, which at 256 bits is worthless (an attacker
would have to guess the code to compute its hash), while the client-behaviour requirement
is about *what to do next*, which is orthogonal. Hence: collapse unknown, distinguish
expired and consumed. This also satisfies the card's done-when, which requires "the same
code claimed twice fails" and "an expired code fails" to be separately testable.

**`TokenMatches` in `VerifyDeviceToken`: follow the settled doc comment.** Research F5
established the comparison is redundant after a hash-keyed lookup that already succeeded —
a b-tree equality probe's timing depends on tree depth, not on how many characters match.
But contradicting a settled comment for no gain is worse than a harmless belt-and-braces
compare, so the implementation keeps it.

## Decisions carried from research

| Decision | Value | Source |
| --- | --- | --- |
| Code format | 256-bit base64url, **unchanged** | Research F1. Exceeds every normative floor (NIST ~20 bits, ASVS 20 bits, RFC 8628's example 34.6). **No normalisation layer** — copy-paste is the real UX, and every normalisation rule is a rule that can mismatch a hash |
| Code TTL | **10 minutes** | OpenIddict and Vault ship 10 min; GitHub and Entra ship 15. Bounds the Storm-2372 phishing window |
| Token shape | Opaque `lever_dev_` + base64url(32 bytes) | Research F2. Every documented comparable credential is an opaque prefixed random string. Nothing in it means anything, per OWASP's "the session ID content must be meaningless" |
| Device id | `gen_random_uuid()::text`, generated in the transaction | Core since PG 13; repo runs `postgres:16-alpine`. Keeps `auth` stdlib-only and `go.mod` at two direct deps; a rolled-back claim leaves no orphan id. `::text` sidesteps pgx's uuid scan target |
| Hashing | `HashToken` reused **untouched** | ASVS 6.5.2 permits a standard hash at ≥112 bits; lever is at 256. Pinned by `TestHashToken` — changing it locks out every deployed device |
| Device name | Supplied at **mint time** by the trusted caller; **claim cannot override** | Research F9. Length-capped and control-stripped before storage and logging, following `maxRequestIDLen = 128` (`internal/server/middleware.go:77-90`) as the in-tree pattern |
| One code → one device | Yes; `consumed_at` makes it single-use | ASVS 6.5.1 requires lookup secrets be "only successfully usable once" |
| Expired rows | Stamp and keep, no delete | Settled by `0001_init.sql`, which `migrations_test.go` pins |
| Expiry sweep | **Not in this card** | Research F4. Record as a backlog card |

**On the device name.** `slog`'s JSON handler escapes `\n`, `\r`, `\t` and control bytes
(verified in Go 1.27.4 source), so a forged second log record is not possible. That is not
the end of the guidance: OWASP requires sanitising CR/LF and delimiters *regardless of
format*, and a claim comes from a client holding nothing but a code — a different trust zone
by OWASP's own definition. Moving the name to mint time removes the untrusted-input path
entirely for the card's scope, which is stronger than sanitising it.

## What this card must not break

- `make ci` green: `fmt-check` → `vet` → `lint` → `test-race`.
- `go test ./...` run verbosely with `--- PASS` lines counted. `go test ./...` exits 0 while
  printing `?   pkg  [no test files]`, so a green run proves nothing on its own.
- **The server boots with no Postgres and no SMTP.** `/healthz` answers, the log notifier is
  used, and the claim route answers 503. This is the property that keeps the next card
  testable.
- No plaintext code or token in any log line or database column.
- Database-dependent tests carry `//go:build integration` and skip when
  `LEVER_DATABASE_URL` is unset, so plain `go test ./...` is green with no Postgres.
- Tests use stdlib `testing` only — no testify, no gomock, no testcontainers.
- File-size rule: `store.go` is ~200 lines and has headroom, but AGENTS.md names the expected
  landing zone explicitly — `store_pairing.go` and `store_users.go` as siblings, and the
  claim's SQL in its own file rather than appended to an existing pile.
- Every exported identifier gets a doc comment; `golangci-lint` passes; no linter disabled
  wholesale.
- No `panic` and no `os.Exit` outside `main`.

## Open questions for planning

These are `specify`'s to resolve, not this design's:

1. **`users` columns.** Does it need email uniqueness and a display name now, or is it
   `id` + OIDC subject only until the website card lands? Research F8 suggests keeping it
   minimal and letting the website card widen it, since a scope column is a pure additive
   `ALTER` while an owner column is not.
2. **Migration numbering.** `0002` adds `users` and the `devices.user_id` FK; `pairing_codes`
   needs its own `user_id` column. Whether that is one migration or two is a planning call —
   `0001_init.sql` must not be widened, and `migrations_test.go` pins it.
3. **The `user_id` FK and orphan codes.** A pairing code minted for a user who is later
   deleted: does the FK cascade, restrict, or is the code simply invalid? There is no
   deletion path yet, so this may be deferrable — but the FK's `ON DELETE` behaviour has to
   be chosen when the migration is written.
4. **Whether `server.Deps.Pairing` being nil is the 503 signal**, or whether an explicit
   predicate reads better in the router.
5. **Postgres minimum version.** Nothing in the repo documents one, and pgx/v5's supported
   floor is PG 14. `gen_random_uuid()` needs PG 13, so the container is fine — but the
   absence is worth one line of documentation.
6. **The redundant partial index.** `devices_active_token_idx` alongside `token_hash UNIQUE`
   adds a second index to maintain for no measured gain (research contradiction 3). Not worth
   a schema change; worth a sentence somewhere so the next reader does not "optimise" it.

**Next step:** `specify`, in a session started from this card. It reads `spec_path`, finds
this design, and writes the numbered task-level plan — which lives on the card, never in the
repo.