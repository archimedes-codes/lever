---
status: accepted
date: 2026-12-06
amended: 2026-12-12
superseded-by: 0005-device-token-scope.md
---

# A lever device token has no expiry, is re-checked against the database on every request, and carries no scope

The device token lever mints at claim time is long-lived and revocation-only, verification
queries `devices` on every protected request, and the token carries no per-token scope column.
The three answers were the owner's and are decided here; what was open was only what each one
costs and which way is expensive to reverse later. The evidence base is
`docs/research/device-token-verification.md`, which gathers the standards and vendor sources
named below and lays out the option set without deciding. **No code changed for this record:
the verifier work the three questions were filed against already shipped, so this is the
durable answer to questions that were open only on a Task card.**

## Considered options

- **Expiry at claim time — e.g. 365 days, the GitLab and npm shape.** Rejected, and the reason
  is not the column. **No normative source prescribes a lifetime** for a long-lived opaque
  bearer API token: RFC 9700 (the OAuth 2.0 Security BCP) contains no numeric lifetime, no
  maximum and no expiry requirement
  ([rfc9700](https://www.rfc-editor.org/rfc/rfc9700)); NIST SP 800-63B-4 §3.1.2.2 is the one
  place that regulates a stored bearer secret of exactly lever's shape, and it requires hashed
  storage — which lever satisfies — while setting no lifetime
  ([800-63B-4](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63B-4.pdf));
  OWASP's mandatory-expiration rule is scoped to *sessions*, not to a headless device
  presenting a static credential
  ([session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)).
  The binding constraint is that **no renewal path exists**: `POST /v1/pairing/code` is still
  the 501 seam `pairingCodeHandler` is, and card `tsk_0ea78178` records that nothing can mint
  a code and `users` has no writer — so every expiry option ships a lockout with no exit. An
  expired device must re-pair, and pairing needs a human. The construction argument is stronger
  than the preference argument: `auth.NewDeviceToken` is 32 random bytes
  (`auth.randomBytes`) with no signing key behind it, so there is no root secret to re-mint
  from, and lever's token is in the bare-opaque-random category — Docker Hub PATs, GitHub
  classic PATs, Stripe keys — which is long-lived-and-revocation-only *by construction*. The
  vendor split is cited honestly rather than waved away: **GitLab 16.0 and npm did cap
  lifetimes**, and their rationale — many tokens, many parties, public blast radius — describes
  a deployment shape lever is not in. This is a decision, not a settled fact, and it is
  reversible by an additive `ALTER` if lever ever issues tokens at scale.
- **Rotation on use.** Rejected: every authoritative instance is an OAuth *refresh* exchange,
  and the standards name the failure mode — the authorization server cannot tell a thief from
  the legitimate client, so both credentials are revoked. A device whose rotation response was
  lost must re-pair, which is a worse outage than an expiry, because pairing needs a human.
- **A positive-result cache of verification.** Rejected: lever's own contract says
  revocation is immediate, and a cache makes it "within TTL". RFC 7662 treats caching as MAY
  only "at the cost of liveness", names the consequence in §4 — "a window during which a
  revoked token could be used" — and says highly sensitive environments may disable caching
  entirely; it states **no numeric TTL**, so any number lever picked would be local policy
  pretending to be compliance
  ([rfc7662](https://www.rfc-editor.org/rfc/rfc7662)). The credible precedent, recorded rather
  than ignored, is Kubernetes' `TokenSuccessCacheTTL: 10s` / `TokenFailureCacheTTL: 0s`
  ([authentication.go](https://github.com/kubernetes/kubernetes/blob/master/pkg/kubeapiserver/options/authentication.go)).
  The cost side of the trade-off cannot be sourced at all: PostgreSQL publishes no
  point-query latency figure, and pgx already collapses this lookup to a single round trip in
  its default `cache_statement` mode, so a cache would remove a round trip it does not have.
- **Inactivity expiry** (`devices.last_used_at` plus a write on a lookup that is read-only
  today, and a sweep). Rejected: it buys a bounded staleness with the same lockout risk as a
  hard expiry, and card `tsk_53979621` records that lever has no sweep mechanism at all.
- **Per-token scope, decided now.** Rejected: it is a contract change, not a column, and the
  one window in which it is free is open only until a device pairs. See Consequences — that is
  where the load-bearing timing argument lives.

## Consequences

- **A device token's only retirement is `RevokeDevice`.** Nothing in the tree expires one:
  `devices` has `id`, `name`, `created_at`, `token_hash` and `revoked_at`, and `expires_at`
  belongs to `pairing_codes` — a ten-minute credential
  (`auth.PairingCodeTTL`), not a device. `migrations_test.go`'s `TestReadBaseline` lists
  `expires_at` as a required substring of the baseline, and that assertion is satisfied by the
  code table; a reader grepping for `expires_at` in the schema must not conclude a device has
  one.
- **Do not re-litigate "why is there no expiry" as an oversight.** The answer is the missing
  renewal path plus the absence of a root secret, both recorded above. What would reopen it:
  a mint route that can authenticate — which is also what makes `POST /v1/pairing/code` more
  than a seam — or lever issuing tokens to many parties, which is the premise GitLab and npm
  were answering. Either reopens the decision on its evidence, not on the shape of this record.
  **(The first half of that trigger FIRED on 2026-12-12 — see the addendum. The decision
  stands; the pointer is here so a reader of this bullet does not miss it.)**
- **Verification is a per-request database read and stays one.**
  `auth.PairingService.VerifyDeviceToken` hashes and calls `store.DeviceByTokenHash`, whose
  `deviceSQLName` carries `AND revoked_at IS NULL`; `cmd/lever`'s `pairingStoreAdapter` is what
  turns that miss into the 401 lever answers today rather than the 503 it used to answer. A
  positive cache converts
  a *written* invariant into a bounded one — `auth.PairingService.RevokeDevice`'s doc comment
  says a revoked device's token "stops authenticating immediately", and `revokeSQL` carries
  `AND revoked_at IS NULL`, with `TestDeviceByTokenHashFindsAnActiveDeviceThenFailsAfterRevoke`
  pinning the behaviour. That is a contract change, not a performance tweak, and it is the
  reason there is no cache in this tree.
- **If a cache is ever wanted, the negative half stays at zero.** Kubernetes'
  `TokenFailureCacheTTL: 0s` is the precedent to copy and the asymmetry to keep. lever's
  "unknown device" is not authoritative the way NXDOMAIN is: `store.RevokeDevice` deliberately
  makes "revoked" and "never existed" indistinguishable — zero rows are reported as
  `errDeviceNotRevocable`, and the lookup query reports them the same way — so a negative entry
  would swallow a just-claimed token for its whole TTL. Also record what a *positive* cache
  would cost at more than one instance: `LISTEN`/`NOTIFY` is per-session while `pgxpool` hands
  out arbitrary connections and retires each one at `MaxConnLifetime: 1h`
  (`store.poolConfig`), so an invalidation listener needs a dedicated non-pooled connection
  held outside the pool. Do not build any of it now.
- **Scope is deferred, and the deferral is already written into the schema.**
  `0002_users_and_owner.sql` says lever has "no scope column" and that per-device scope is "a
  pure additive `ALTER` when it is decided" — precisely the asymmetry that made an *owner*
  column the expensive direction and scope the cheap one. ADR 0001 left per-device scope to a
  later decision; **this is that decision, and it is a decision to defer.**
- **A scope dimension changes the middleware's contract, not just a column.** RFC 6749 §3.3
  makes scope a server-defined list and requires the server either to apply a pre-defined
  default or fail the request — omitting scope is not implicit full access
  ([rfc6749](https://www.rfc-editor.org/rfc/rfc6749)); RFC 6750 §3.1 splits `invalid_token` →
  401 from `insufficient_scope` → 403, so `auth.RequireDeviceToken`'s 401-versus-503 split and
  the bare `WWW-Authenticate: Bearer` its `unauthorized` helper sets both become scope-aware
  ([rfc6750](https://www.rfc-editor.org/rfc/rfc6750)). In this tree, enforcement is one
  group-level middleware — `Server.requireDeviceToken`, `Use`d on the notification `Group` in
  `internal/server/routes.go` — and a group cannot know a *per-endpoint* required scope unless
  scopes are declared per route, so scopes force either a route-declared requirement the
  middleware reads or a per-handler check, against `ARCHITECTURE.md`'s steer that `auth`
  "returns middleware, not routes". The full touch list is `auth.Device` (identity only, two
  fields, deliberately log-safe), `auth.TokenVerifier`, the middleware's status mapping and
  every handler that needs to know.
- **The timing is load-bearing: the window closes at the first successful claim.**
  `ClaimPairingCode` is the one path that inserts a device, and `pairingCodeHandler` still
  answers 501, so today there is no issued population to migrate. The first device to pair
  converts an additive `ALTER` into a retrofit against live credentials, and no vendor examined
  narrows an issued credential in place: GitHub keeps classic PATs broad and makes narrowing an
  org policy that 403s them at once, GitLab user PATs break on the enforcement date while its
  machine tokens are exempt, and npm permanently revokes.
- **No source blesses a scope-less single-tenant machine credential, and this record does not
  claim one.** That is a gap in the evidence, not an endorsement. The decision rests on the
  retrofit asymmetry above plus the absence of a principal to grant a scope to — `users` has no
  writer — so a scope model today would be a second permission dimension with nothing to
  attach to. A reader who finds evidence that scopelessness is unsafe has found new evidence,
  not a misreading of this record; bring it to the board.
- **Out of scope, named so it is not read as covered here:** the same research found that
  lever's database-backed paths have no query deadline, and that `store.poolConfig`'s comment
  claims a ~1-second failure the pinned driver does not provide. That is a robustness gap, not
  a lifetime, caching or scope question, it is on the board as its own card, and nothing in
  this record decides or describes a fix for it.

## Addendum — 2026-12-12: `devices.last_used_at` landed after this record

Two statements above were true when written and are no longer complete. Neither decision is
reversed; both are records of what a reader will otherwise find contradicted by the tree.

- **`devices` gained a column.** It is now `id`, `name`, `created_at`, `token_hash`,
  `revoked_at` and `last_used_at`, the last added by
  `migrations/0003_devices_last_used_at.sql`. The consequence this record draws from the column
  list is untouched: the device table still has no `expires_at`, nothing still expires a device,
  and a reader grepping the schema for `expires_at` must still not conclude a device has one.
- **The "inactivity expiry" rejection covers enforcement, and the visibility half shipped.**
  That bullet rejects the column *plus* a write on a lookup that was read-only at the time, plus
  a sweep — the package that buys "a bounded staleness". The device-management card built the
  column and the write and **neither the threshold nor the sweep**: nothing in the tree branches
  on `last_used_at`, no device is retired for an old value, and no purge exists or is required.
  The lookup is also no longer read-only, and that was measured rather than assumed — the stamp
  is a conditional `UPDATE` whose `WHERE` clause *is* the throttle, so most requests write
  nothing at all, and a stamp failure fails open at `Warn` rather than breaking the request.
  Research F6 in `docs/research/device-management-list-and-revoke.md` carries the numbers,
  including the correction that the shape which ships — throttled and **unindexed** — is one that
  research never measured.

**What this record still decides, unchanged:** no expiry, no rotation, no positive-result cache,
no scope, and revocation-only retirement. A reader who wants inactivity expiry has to reopen this
ADR on its own evidence — the lockout-with-no-exit argument and the missing sweep
(`tsk_53979621`) both still stand — and not read the column's existence as a decision that was
already taken.

## Addendum — 2026-12-12: this record's own trigger fired, and the decision stands

The front-door card (ADR 0003) landed, and with it the exact event Consequences names as
reopening evidence: **a mint route that can authenticate now exists.** `POST /mint` in
`internal/web`, behind `RequireHumanSession`, mints a code FOR the signed-in human;
`POST /v1/pairing/code` is gone from `/v1` and answers the router's JSON 404. The record's
two load-bearing facts — "`POST /v1/pairing/code` is still the 501 seam
`pairingCodeHandler` is" and "`users` has no writer" — are no longer true: the mint route
shipped and `auth.UserService.Provision` populates `users`, backed by
`store.UpsertUser` over `(oidc_issuer_label, oidc_subject)`.

**The decision does not change, and nothing here re-derives it.** It stands on its remaining
grounds, each of which the front door left untouched:

- **There is still no root secret behind `auth.randomBytes`.** Device tokens are 32 random
  bytes with nothing to re-mint from; the bare-opaque-random category and its
  long-lived-and-revocation-only shape are unchanged. An authenticated mint route does not
  mint a signing key.
- **The deployment shape is unchanged.** lever is still not issuing tokens to many parties,
  which is the premise GitLab's and npm's caps were answering. A human minting codes for
  their own devices is what lever has always been for.
- **The sweep is still missing.** Nothing in the tree expires a device token. The three
  background sweepers `cmd/lever` owns and joins are the claim budget, the login budget and
  SESSION rows — `DeleteExpiredSessions` deletes sessions, and no code path deletes or
  expires devices. Card `tsk_53979621` still stands.

**What the trigger firing does reopen is the scope of the re-opening, not the answer.** The
Consequences bullet "the window closes at the first successful claim" is now live rather
than prospective: the first device to pair converts an additive `ALTER` into a retrofit
against live credentials, exactly as this record predicted — so if anyone ever wants scope,
the retrofit asymmetry is the argument to bring to the board, sooner rather than later.

**What this record still decides, unchanged:** no expiry, no rotation, no positive-result
cache, no scope, and revocation-only retirement. `status` and `superseded-by` are untouched.
The consequence a reader may be looking for — what the authenticated mint route changes for
token LIFETIME — is owned by card `#27` (`tsk_699964b3`), which follows this record and does
not rewrite it.
