---
status: accepted
date: 2026-12-06
superseded-by:
---

# lever has a users table; identity is federated, not password-based

Lever's pairing card needs to know *whose* settings a paired device will sync, so it adds a
`users` table and makes `devices.user_id` a foreign key from day one. Users do not sign up
to lever and do not have passwords: identity is federated (OIDC) and provisioned by the
website, which is a separate product from this backend. A pairing code is minted **for** a
user, and claiming it binds a device to that user. **The owner columns are nullable — a code
may be minted for no one — so this holds for a code that has an owner; see the refinement
under Consequences.**

Lever stays a no-password service. This decision is about *ownership*, not authentication:
the device token remains the only credential lever itself verifies, and the `users` row
exists so settings sync has a subject to attach to.

## Considered options

- **Single-operator, recorded as an explicit decision, no schema change.** The research found
  no precedent supporting "a users table is required now" for a no-password control plane:
  Grafana's tenant dimension was later *proposed for removal* as too expensive
  ([grafana#24588](https://github.com/grafana/grafana/issues/24588)), n8n's identity-column
  migration was still breaking upgrades years later
  ([n8n#20697](https://github.com/n8n-io/n8n/issues/20697)), and Actual Budget — lever's
  closest analogue — externalised identity to OIDC rather than building a table. Rejected
  because lever's product shape is a hosted webpage with an API, not a single-operator
  self-host, so the "one human" premise the research was arguing about does not hold.
- **An `owner`/`tenant` column with no `users` table.** Rejected: a column whose only legal
  value is one constant, on a table that will hold many rows, is a backfill decision deferred
  rather than avoided.
- **Passwords, or a signup form in lever.** Rejected: contradicts the settled decision from
  the scaffold card ("device pairing token, not email+password — no password storage").

## Consequences

- Adding the column later is the expensive direction. Research found the failure mode is not
  the `ALTER` — that is cheap and two-phase-able — but re-auditing every query for a tenant
  predicate, with silent cross-tenant reads as the observed failure.
- `0001_init.sql` is pinned by `internal/store/migrations/migrations_test.go` and must not be
  widened, so `users` and the `devices.user_id` FK land in `0002`, and `pairing_codes` needs
  its own `user_id` column so the claim can copy the owner onto the device.
- The website, OIDC and signup are **out of scope** for the pairing card. Until they exist,
  nothing populates `users`, so `POST /v1/pairing/code` stays a 501 seam rather than gaining
  an unauthenticated mint path.
- Settings sync (card `tsk_e40c702d`) can now hang off `devices.user_id`. Per VS Code's model,
  per-device *scope* (`user` / `machine` / `machine-overridable`) is a separate dimension that
  still needs deciding — and unlike an owner column, it is a pure additive `ALTER`.
- **Refinement, recorded after the pairing card was planned (not a supersession).** Owner columns are
  **nullable**, and both are `REFERENCES users (id) ON DELETE SET NULL`: `devices.user_id` and
  `pairing_codes.user_id`, the latter so the claim can copy the code's owner onto the device it
  creates in the same transaction. `userID` is a `string` throughout, `""` meaning "no owner". A code
  minted for an owner who was later deleted therefore still claims — its device becomes unowned —
  which is why the store's not-found and unknown sentinels collapse onto ONE message covering
  all three unusable states (expired, not claimable, never inserted) rather than being
  surfaced as a distinct answer.
- **`users` is `id` + `oidc_subject` UNIQUE only** (plus a `created_at` default): no email, no
  display name, no per-device scope. Research F8's asymmetry decides it — a scope column is a pure
  additive `ALTER`, an owner column is not, and neither email nor a display name earns a
  backfill-shaped migration before the website card exists to populate one.
- **This refines the consequences above; it does not replace the decision.** `superseded-by` stays
  empty on purpose: lever still has a `users` table and identity is still federated. A reader who
  wants the current column list should read
  `internal/store/migrations/0002_users_and_owner.sql`, which is the artefact a future migration
  author reads.

## Addendum — 2026-12-12: the front door landed, and two statements above are no longer complete

Neither decision here is reversed. Both statements below were true when written and are no
longer complete, and a reader who meets them against the tree will otherwise conclude one of
the two was ignored. The amendment is recorded in
`docs/decisions/0003-human-session-and-federated-subject-scoping.md` rather than made by
editing this file's accepted text.

- **"…provisioned by the website, which is a separate product from this backend."** The
  front-door card puts the website *in* lever, as its own `internal/web` package mounted by
  the composition root. Read this line as being about **provisioning and ownership
  authentication** — which is what this ADR was deciding — and it stands: lever still has no
  passwords, users still do not sign up to lever, and identity is still federated. What
  changed is the deployment shape, not the ownership model. The reason the website cannot
  live in `internal/server` is that package's stated invariant that every route answers in
  JSON, `respond.go`'s own doc comment; ADR 0003 records the contradiction rather than
  leaving it to be discovered.
- **"…the device token remains the only credential lever itself verifies."** A human session
  is now a credential lever verifies too: a server-side Postgres row, revoked by deleting the
  row, carrying the SHA-256 hash of an opaque session id. It is **not** a device token and
  must never be named as one — `CONTEXT.md`'s **Human session** entry carries the
  disambiguation, and the ban on calling a device token a "session" stays in force precisely
  so the two do not blur. The sentence above is still the right summary of what this ADR
  decided about *ownership*; it is simply no longer the whole list of credentials in the
  tree.

**What this record still decides, unchanged:** lever has a `users` table; identity is
federated and password-free; a pairing code is minted for a user and claiming it binds a
device to that user; the owner columns are nullable so a code may be minted for no one.
The column list has moved on twice since — `0002_users_and_owner.sql` added the owner
columns, `0004_users_provisioning_and_sessions.sql` scoped the subject — and the artefact a
future migration author reads is still the migration, not this file.

## Addendum — 2026-12-14: `users` gained an email address, and one Consequences bullet is reversed

**This ADR's `superseded-by` stays empty and its body is untouched.** lever still has a `users`
table, identity is still federated and password-free, and nothing here about *ownership* changed.
The amendment is recorded in
`docs/decisions/0008-users-email-and-the-oidc-email-scope.md` rather than made by editing this
file's accepted text — the mechanism this file's 2026-12-12 addendum used, which pointed at
ADR 0003 rather than at a third file, and which ADR 0008 names as the reason it does not name this
one either.

One Consequences bullet is now **false**, and it is quoted rather than paraphrased:

> - **`users` is `id` + `oidc_subject` UNIQUE only** (plus a `created_at` default): no email, no
>   display name, no per-device scope. Research F8's asymmetry decides it — a scope column is a pure
>   additive `ALTER`, an owner column is not, and neither email nor a display name earns a
>   backfill-shaped migration before the website card exists to populate one.

Read it as a record of what was decided on 2026-12-06 against the tree that existed then. Its
"before the website card exists to populate one" clause is the load-bearing half and it has since
been satisfied: the website exists, it provisions `users`, and a shipped feature now reads an
address off the row.

**What is NOT reversed.** The "no display name" half and the "no per-device scope" half both stand.
`users` still holds no display name and no scope column. And research F8's *cost asymmetry*
argument is not reopened here — `0002_users_and_owner.sql`'s own `CORRECTION` block already
dismantles its generalisation twice, on measurement, and ADR 0008 does not revisit it. What changed
is only that a column nobody could populate is now a column something reads.

The column list has moved on three times now: `0002` added the owner columns, `0004` scoped the
subject, and `0008_users_email.sql` added `email` and `email_verified`. The artefact a future
migration author reads is still the migration, not this file.
