---
status: accepted
date: 2026-12-12
amended: 2026-12-14
superseded-by:
---

# A human session is a server-side Postgres row, a federated subject is scoped by a configured label, and the OIDC library is go-oidc/v3

Lever gains a front door for humans: an OIDC login, a session for the signed-in browser, and
a `users` row provisioned from the federated subject. Six decisions were the owner's and are
made here; four more fell out of them and are recorded with them because a reader will meet
them in the same migration. The evidence base is `docs/research/oidc-human-front-door.md`
and the six angle reports beside it — `human-session-designs.md`,
`oidc-library-dependency-footprint.md`, `oidc-subject-scoping.md`,
`open-registration-login-threat-model.md`, `proxy-trust-and-login-threat-model.md` and
`website-inside-the-api-backend.md`.

**This ADR does not supersede ADR 0001.** It amends its *scope* the way ADR 0002's `amended`
key and `## Addendum` do: `superseded-by` stays empty, ADR 0001's accepted text is not
rewritten, and the one contradiction is recorded honestly in decision 5 and in an addendum
on that ADR rather than buried.

## Considered options

- **Human session = a server-side Postgres row.** **Accepted.** The owner's decision, and the
  reason is three things landing at once rather than a preference. Revocation becomes deleting
  a row, which is the only revocation story lever already has and the one its contract
  promises; multi-instance is free, because a shared Postgres is already shared state and the
  "sticky sessions" the IETF browser-apps BCP draft warns about are a property of in-memory
  sessions, not of a row; and the per-request-database-check cost profile is one ADR 0002
  already accepted for devices, so this adds no new kind of cost to the tree. The OWASP
  session-management material quoted in `human-session-designs.md` describes exactly this
  shape as canonical, and the survey's precedent set — coder/coder's `api_keys` row, gitea's
  server-side store — is the same shape at scale.
  - *Rejected: a signed or encrypted self-contained cookie.* Revocation then needs a
    deny-list, which is state anyway — so the "stateless" option is stateless only until
    someone logs out, and by then lever has built the table it was avoiding. Worse, a stolen
    copy survives logout, because the server never had a row to delete; the OWASP material is
    blunt that "deleting a cookie alone does not invalidate a stolen copy of the session ID".
    There is also a hard size ceiling in practice: oauth2_proxy self-limits its cookie store
    at 4000 bytes.
  - *Rejected: a bearer token plus a table.* This is design 1c, the shape coder/coder ships,
    and it was rejected for lever specifically: it doubles the token-hash hazard a later card
    exists to close, and under **open registration** every account would get one, so the
    blast radius of any leak is every stranger who has ever signed in. A session row is
    deleted on logout; a bearer token has to be revoked by hand and is usually not.
- **Subject scoping = two columns, `UNIQUE (oidc_issuer_label, oidc_subject)`, keyed on a
  *configured* namespace label, with the raw `iss` claim kept as a non-keyed audit column.**
  **Accepted.** Zero surveyed systems store a bare globally-unique `sub`: Keycloak's
  `FEDERATED_IDENTITY` is keyed `(IDENTITY_PROVIDER, USER_ID)`, GitLab on
  `UNIQUE (extern_uid, provider)`, Grafana on `(auth_module, auth_id)`, and Ory Kratos
  carries a per-provider subject and now *requires* the discriminator. None keys on the raw
  `iss` string, because discovery URLs and `iss` claims diverge constantly — across proxy
  re-hosting, trailing-slash drift and Google's scheme variance. The spec refuses the
  property the current column enforces: RFC 7519 §4.1.2 explicitly permits a `sub` that is
  only "locally unique in the context of the issuer", and OIDC Core §5.7 says the only
  guaranteed-unique identifier is the pair. `oidc-subject-scoping.md` records this against
  every cited system's actual keying rather than against its documentation.
  - **This is a change to the research's recommendation, and it is recorded as one.** The
    research keyed on the raw issuer and required it `NOT NULL` — `oidc-subject-scoping.md`
    closes with "the recommended shape for lever's migration: `oidc_issuer` (NOT NULL, the
    configured provider label …) + `oidc_subject`, `UNIQUE (oidc_issuer, oidc_subject)`,
    optionally a third non-keyed `oidc_iss text`", and its measured retrofit
    (`ADD COLUMN` 1.1 ms, `ADD CONSTRAINT … UNIQUE` 2.4 ms, `SET NOT NULL` 1.0 ms, ~5 ms
    total) *includes* the `SET NOT NULL` step. What shipped keys on an operator-chosen label
    under the column name `oidc_issuer_label`, and keeps the raw `iss` in `oidc_issuer`,
    unkeyed and nullable. The label is stable across proxy re-hosting and Google's scheme
    variance and `iss` is not, so the key is built from the former; a reader who compares
    the migration to the research should read this paragraph rather than looking for the
    diff.
  - *Rejected: keep the bare `UNIQUE (oidc_subject)`.* It is the one column in the schema
    whose uniqueness no standard and no surveyed system supports, and it is cheap to fix now
    — `users` is empty, so the retrofit measured ~5 ms and a fresh `CREATE UNIQUE INDEX`
    needs no `CONCURRENTLY`. It is expensive later: the same retrofit on a populated
    200 000-row table measured a 2 129 ms backfill plus a 134.5 ms dedup scan, and the label
    backfill would be a decision nobody has made.
- **OIDC library = `github.com/coreos/go-oidc/v3`.** **Accepted**, and the cost is stated
  rather than absorbed: **+2 direct modules** (`go-jose/go-jose/v4`, `golang.org/x/oauth2`),
  taking `go.mod` from three direct dependencies to five. That breaks a posture `AGENTS.md`
  calls settled, so the settled-stack line is amended in the same breath to name the new set
  and why, rather than left to rot into a lie. Chosen over hand-rolling on stdlib *despite*
  go-oidc's 2022–2024 CVE record, on the reasoning that **those CVEs are all validation
  policy** — audience, nonce, discovery, key rotation — and validation policy is exactly
  what lever then encodes as tests. Hand-rolling moves the same class of bug into code with
  no test suite behind it. The library does **not** decide the parts that matter most here:
  state, PKCE and nonce remain lever's to implement, which `oidc-library-dependency-
  footprint.md` establishes and which is why the "we used a library" answer is not a
  security answer.
- **Providers are pluggable, and the label policy is one label per trust root.**
  **Accepted.** A list of providers in configuration rather than one hard-coded IdP, because
  lever's operators do not share an IdP. The corollary is a policy the schema cannot enforce
  and this ADR states instead of hiding: **two Authentik instances configured under one
  label collide, and the collision is silent.** `LEVER_OIDC_PROVIDERS` rejects a duplicate
  label at startup, which catches a typo within one list and catches nothing across two
  deployments — that half is the operator's to get right.
- **The website lives in a separate `internal/web` package**, mounted by the composition
  root. **Accepted, and it contradicts ADR 0001 — recorded as such.** `internal/server`'s
  `respond.go` states as a package invariant that "every route — the 404 and the 405
  included — answers in JSON"; emitting `text/html` there would contradict a doc comment the
  review reads, so the website cannot live in that package. ADR 0001 says the website "is a
  separate product from this backend". This card puts the website *in* lever. The
  amendment is to read ADR 0001's line as being about **provisioning and ownership
  authentication**, which is what that ADR was actually deciding; ADR 0001's accepted text
  is not rewritten, and `docs/decisions/0001-users-table-and-federated-identity.md` carries
  an `## Addendum` recording both statements it no longer fully covers.
  - *Rejected: HTML inside `internal/server`.* It would make one package answer two content
    types and retire a stated invariant to avoid one new package.
- **The trusted-peer resolver lands in this card, ahead of the login budget.** **Accepted.**
  An address-keyed limiter whose key is `X-Forwarded-For` is a control the attacker renames
  at will, and open registration means the accounts a budget protects are strangers'. So the
  allowlist of proxies whose forwarded headers lever believes comes first, and
  `LEVER_TRUSTED_PROXIES` defaults to empty — trust nothing — so the un-configured case is
  the safe one. This is the smaller change `proxy-trust-and-login-threat-model.md` describes
  (chi v5.5.0 deprecates `RealIP` outright), and it is a precondition for the budget rather
  than a neighbour of it.

## Also settled here

Four things were not on the owner's list and are recorded because the migration and the
config surface both encode them.

- **`users.id` generation is `gen_random_uuid()::text`**, the established pattern — with a
  correction to record rather than propagate. The pattern is established in **store SQL**,
  not in migrations: `0001` through `0003` contain no `gen_random_uuid` call, because
  migrations create tables and the store inserts rows. `gen_random_uuid()` is core since
  PostgreSQL 13, which is this repo's schema floor, and the schema is tested on 16.
- **`users` stays minimal.** No email, no display name. The driver list is still empty —
  notifications go to channels the human configures, not to their OIDC email of record — and
  adding a column because the website now *could* populate one is the exact trap ADR 0001's
  research F8 asymmetry was written against. This decision is **live, not deferred**: the
  deferral that ADR 0001 recorded was about a website that did not exist, and now that one
  does the answer is still no.
- **`state` is bound by an HttpOnly cookie, never by client address.** A well-built OIDC
  implementation does not bind `state` to IP; adding address matching as "defence in depth"
  is void against a renamer — the same argument that puts the trusted-peer resolver first —
  and its *presence* invites the false confidence that a CSRF check exists when it only
  looks like one.
- **The callback carries no per-address budget.** Every surveyed source puts the limit on
  *initiation* and the correctness burden on the callback. The budget goes on
  `GET /auth/login`, which is the route that allocates flow state and can trigger provider
  traffic; throttling the callback would bound the wrong thing and risk dropping a
  legitimate completion.

## Consequences

- **`oidc_subject` is no longer globally unique, and that is the correct direction.** The
  bare `UNIQUE (oidc_subject)` created by `0002_users_and_owner.sql` is dropped in
  `0004_users_provisioning_and_sessions.sql` and replaced by a unique *index* on
  `(oidc_issuer_label, oidc_subject)`. The same `sub` string may now appear under two
  labels. What replaces the old key is stronger on the axis that matters — one human cannot
  be provisioned twice by one provider — and weaker on the axis the old key only appeared to
  cover, because the pair is only as strong as the operator's labelling. Both halves are in
  the migration.
- **The unique index must stay unqualified, permanently.** PostgreSQL infers a `ON CONFLICT`
  target from a unique index, and will **not** infer a *partial* index unless the query's
  `WHERE` clause implies the index's. A `WHERE oidc_issuer_label IS NOT NULL` on that index
  would look redundant beside the column's `NOT NULL` and would break the upsert at runtime
  with "no unique or exclusion constraint matching the ON CONFLICT specification". A test
  greps the statement for `WHERE` so the mistake cannot be made quietly.
- **`oidc_issuer_label` is `NOT NULL DEFAULT ''`, and the `NOT NULL` is load-bearing.** A
  nullable column does not dedupe inside a unique index, because PostgreSQL treats NULLs as
  distinct, so `ON CONFLICT` would never fire and *every login would insert a new row
  forever, with no error*. Measured on PG 16.16: two identical upserts with a NULL label and
  no competing constraint returned two rows and two distinct ids; the same pair with `''`
  returned one row. The empty label is a legal-but-meaningless value that still dedupes, and
  the writer rejects `""` before it reaches the store — so the failure mode is a loud error,
  not a silent duplicate.
- **Sessions store a hash, and the reason hashing was never a question is that the plaintext
  only needs to exist in the cookie.** A pairing code is shown once and lost, so the user
  needs it and the database cannot keep it. A session id is the opposite: the browser
  presents it on every request, so the human never has to see it again. `sessions.id_hash`
  therefore holds the lowercase hex SHA-256 the same construction produces everywhere else
  in this schema — `0001_init.sql`'s `token_hash` and `code_hash`, and the unexported
  `hashToken` in `internal/store`, which is byte-identical to `internal/auth.HashToken` and
  is duplicated there because `internal/store` must never import `internal/auth`. A
  plaintext `sessions.id` would make `SELECT * FROM sessions`, or any leaked backup, hand an
  attacker every signed-in browser at once. If the value is ever compared rather than looked
  up by index, compare in constant time.
- **`ON DELETE CASCADE` on `sessions.user_id` is a deliberate asymmetry against `SET NULL` on
  the two owner columns.** A device whose owner was deleted keeps its row and becomes
  unowned — ADR 0001's recorded choice, and the only one that keeps a claim working. A
  session for a deleted user is meaningless: it authenticates a browser as somebody who no
  longer exists. Two columns, two answers, both deliberate, and both written down because
  the asymmetry looks like an oversight otherwise.
- **The session id is hex-encoded, not base64url.** `internal/auth`'s `mint()` produces
  `base64.RawURLEncoding`; the session id is 32 random bytes hex-encoded, minted by
  `internal/web` and hashed by the store. Nothing in this ADR's prose should be read as
  inheriting the device-token encoding.
- **A client secret that is not added to `Safe()` is logged in plaintext.** `cmd/lever`'s
  `logStartup` prints `Config.Safe()` at Info on every boot, so the mask is the only thing
  between an OIDC client secret and the journal. `Safe()` renders one line per provider with
  the secret masked in the `[set]`/`[unset]` shape `LEVER_SMTP_PASSWORD` already uses, and a
  test asserts no rendered value contains any configured secret. This is the single most
  consequential line in the card's config surface.
- **`config.go` was split in the commit that grew it, not left for the next card.** Six new
  keys cost eight registration points each, and `config.go` was 509 lines against a
  600-line tripwire — `oidc-human-front-door.md`'s own headroom table measured 91 lines of
  room and priced a key at eight registration points. The parser and its validator went to
  `config_oidc.go`, and the two files that still crossed the line were split along their
  existing seams: `config_load.go` and `config_validate.go` from `config.go`,
  `config_claim_test.go` from `config_test.go`. Every pre-existing test is preserved by name.
- **`internal/web` does not exist yet, and this record does not pretend otherwise.** The
  package home is decided here; the routes, the callback, the CSRF cookie and the session
  writer are later cards. What lands with this record is the schema, the configuration and
  the vocabulary those cards are written against. *(Landed 2026-12-12, by the cards this
  bullet pointed at: `internal/web` exists and is mounted, the front-door routes and the
  CSRF cookie ship, and `auth.UserService.Provision` is the session writer's user side. This
  bullet is kept as the record of what this card shipped — the tree it describes has moved
  on, and `ARCHITECTURE.md`'s package table is where the current shape is read.)*

## Addendum — 2026-12-14: `users` gained an email address, and one bullet above is reversed

**This ADR does not supersede itself and its `superseded-by` stays empty.** Six of its seven
decisions stand untouched — the server-side session model, subject scoping by a configured label,
the choice of go-oidc/v3, the label policy, the state-cookie binding and the callback budget — and
none of them is edited here. The amendment is recorded in
`docs/decisions/0008-users-email-and-the-oidc-email-scope.md` rather than made by rewriting this
file's accepted text, which is the mechanism 0001's `:18-21` and 0002's `:64-68` already use.

One bullet of this record's Consequences is now **false**, and it is quoted rather than paraphrased
because a reversal that reads as a quiet contradiction is exactly the thing `docs/decisions/`
exists to prevent:

> - **`users` stays minimal.** No email, no display name. The driver list is still empty —
>   notifications go to channels the human configures, not to their OIDC email of record — and
>   adding a column because the website now *could* populate one is the exact trap ADR 0001's
>   research F8 asymmetry was written against. This decision is **live, not deferred**: the
>   deferral that ADR 0001 recorded was about a website that did not exist, and now that one
>   does the answer is still no.

The two premises that bullet rests on no longer hold, and the record that reverses it says so in
those terms rather than claiming the research was wrong: notifications now exist in this tree as a
seam with a `Notifier` interface and two channels, so "the driver list is still empty" is false;
and the owner decided to notify the human's OIDC email of record, so "the answer is still no" is no
longer the answer.

**What landed, and where to read it.** `internal/store/migrations/0008_users_email.sql` adds
`users.email text` and `users.email_verified boolean`, both nullable with no default and neither
indexed; ADR 0008 records the delivery gate on `email_verified`, the authentik cost of it, the
global widening of `flowScope` to `"openid email"` and the consent-screen cost of that, the absence
of any audit history for the first mutable `users` column, and the fact that both columns are
permanent because `migrations.Down` refuses.

**The "no display name" half of the bullet is NOT reversed and still stands.** Only the email half
is. `users` still holds no display name, no scope column and nothing a website could merely
"populate because it could".
