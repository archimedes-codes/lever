# Subject scoping — pluggable issuers colliding on a globally `UNIQUE` column

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

Investigated in the worktree `/home/daniel/Coding/Archimedes/lever-feature-oidc-human-front-door`
at `main`, HEAD `0bbb940`. The question this settles: the `users` table is about to become the
place where a pluggable set of OIDC issuers (Google, GitHub, a stranger's own Authentik) writes
user rows, and `oidc_subject text NOT NULL UNIQUE`
(`internal/store/migrations/0002_users_and_owner.sql:47-51`) keys those rows on a bare `sub`.
Migrations are forward-only and irreversible (`Down` returns `DownUnsupported`,
`internal/store/migrations/runner.go:260-261`), so the shape must be right before it is written.

**Bottom line, stated up front:** every surveyed real system scopes the federated subject by its
issuer or provider. A bare globally-unique `sub` has no surveyed precedent. But the repo's own
stated reason for the `UNIQUE` ("a UNIQUE constraint added later to a populated table is the
expensive direction", `0002_users_and_owner.sql:43-45`) loses most of its force here, because
**nothing populates `users` today** — the retrofit of the two-column shape is currently free
(verified: ~1 ms of `ALTER`s on an empty table), and even on a populated 200 000-row table the
non-blocking path exists (`CREATE UNIQUE INDEX CONCURRENTLY` + `UNIQUE USING INDEX`, measured).
Shape B — two columns, `UNIQUE (issuer, sub)` — is the shape that matches every surveyed system
and the spec's uniqueness model. The F8/0002 argument for `UNIQUE` now was right about
`devices.user_id` (an FK) and wrong to generalize it to a uniqueness key on a table with no rows.

---

## F1. Do real systems scope the subject by issuer? Yes — all of them.

No surveyed system stores a bare `sub` as globally unique across providers. **Verified** against
primary sources unless marked otherwise.

**Spec layer.** OIDC does not define `sub` as globally unique; it defines it as unique *within
the issuer* (see F2). OpenID Connect Core 1.0 §2 (glossary, "Subject Identifier") and §5.7
(the `sub` claim table) both say "locally unique and never reassigned identifier **within the
Issuer**". The only guarantee the spec makes is about the *pair* (F2). Pairwise `sub` (Core §8)
goes further and makes `sub` unique per **client** within an issuer — the scope can be finer
than issuer, never coarser. A schema that assumes bare-`sub` global uniqueness is assuming a
property the spec explicitly refuses to grant.

**Keycloak** (`FED_USER_ID` / `IDENTITY_PROVIDER` / `USER_ID`). The `FEDERATED_IDENTITY` table
is keyed by a composite of provider and user. `FederatedIdentityEntity.java` on `main`
(https://github.com/keycloak/keycloak/blob/main/model/jpa/src/main/java/org/keycloak/models/jpa/entities/FederatedIdentityEntity.java):

```java
@Id
@ManyToOne(fetch = FetchType.LAZY)
@JoinColumn(name = "USER_ID")
private UserEntity user;
...
@Id
@Column(name = "IDENTITY_PROVIDER")
protected String identityProvider;
@Column(name = "FEDERATED_USER_ID")
protected String userId;
```

`@Id` on both `user` and `IDENTITY_PROVIDER` — the identity-provider discriminator is part of
the composite identity key. A real incident confirms the constraint shape: H2 error
`"PRIMARY_KEY_40 ON PUBLIC.FEDERATED_IDENTITY(IDENTITY_PROVIDER, USER_ID)"` in
https://github.com/keycloak/keycloak/issues/35059. And the same tracker shows Keycloak
*still fighting* about the scope of this key — issue #29317 ("Do not allow same federated user
id to be linked to multiple users") notes `(realm_id, federated_user_id)` uniqueness is not
enforced, i.e. even the *realm* dimension is contested, and #54288 shows the match on
`FEDERATED_USER_ID` is exact and case-sensitive against a stored value that came with a
provider. **Verified** (entity source + issue quotes).

**GitLab** (`extern_uid` + `provider`). The historical schema was literally a unique pair on the
`users` table — commit `fa5a53f5ed2914052e07ef8fd46879576c978563`
("Change identification of users with extern auth provider (LDAP)",
https://github.com/gitlabhq/gitlabhq/commit/fa5a53f5ed2914052e07ef8fd46879576c978563):

```ruby
validates :extern_uid, :allow_blank => true, :uniqueness => {:scope => :provider}
add_index "users", ["extern_uid", "provider"], :name => "index_users_on_extern_uid_and_provider", :unique => true
```

Today GitLab moved this to a dedicated `identities` table (`user_id`, `provider`, `extern_uid`,
`saml_provider_id`) resolved by provider+UID at login
(https://docs.gitlab.com/development/authentication). The provider discriminator never left.
**Verified.**

**Grafana** (`auth_module` + `auth_id`). The `user_auth` table is a separate link table, not a
column on `users`, with a `(auth_module, auth_id)` index from day one —
`pkg/services/sqlstore/migrations/user_auth_mig.go` at tag `v9.5.0`
(https://github.com/grafana/grafana/blob/v9.5.0/pkg/services/sqlstore/migrations/user_auth_mig.go):

```go
userAuthV1 := Table{
    Name: "user_auth",
    Columns: []*Column{
        {Name: "id", Type: DB_BigInt, IsPrimaryKey: true, IsAutoIncrement: true},
        {Name: "user_id", Type: DB_BigInt, Nullable: false},
        {Name: "auth_module", Type: DB_NVarchar, Length: 190, Nullable: false},
        {Name: "auth_id", Type: DB_NVarchar, Length: 100, Nullable: false},
        {Name: "created", Type: DB_DateTime, Nullable: false},
    },
    Indices: []*Index{{Cols: []string{"auth_module", "auth_id"}}},
}
```

Two honest caveats (both **verified**): the index is **non-unique** (a known wart — see
https://github.com/semaphoreui/semaphore/blob/cd83c818c4c43ae960469a29bf5220c4db1e2b2d/AGENTS/plans/2_20/external-identity-linking.md,
which catalogues Grafana's `user_auth` flaws and fixes them with `UNIQUE (provider, external_uid)`),
and modern Grafana no longer stores an `auth_id` for generic OAuth at all
(`pkg/services/authn/authnimpl/sync/user_sync.go` on `main`: "Generic OAuth never stores one").
The direction is still provider-discriminated linkage; it is just not enforced at the DB level
anywhere anymore.

**Ory Kratos.** Credentials carry a per-provider subject: `CredentialsOIDCProvider{Subject,
Provider}` (`selfservice/strategy/oidc/strategy.go` on `master`,
https://github.com/ory/kratos/blob/master/selfservice/strategy/oidc/strategy.go), and the
internal identifier is `identity.OIDCUniqueID(provider.Config().ID, claims.Subject)` — the same
identifiers slice in `strategy_registration.go`. The documented import example puts the *same*
subject string `"12345"` under two providers in one identity
(https://ory.com/docs/kratos/manage-identities/import-user-accounts-identities):

```json
"providers": [
  {"provider": "github",  "subject": "12345"},
  {"provider": "google",  "subject": "12345"}
]
```

…and Kratos recently hardened the discriminator itself: v26.4.22 changelog
(https://ory.com/docs/self-hosted/oel/kratos/changelog/v26.4.22) — "Ory Kratos Identities now
rejects a sign-in with a provider ID that more than one provider uses", and its `external_id`
uniqueness had to be rebuilt as `UNIQUE (external_id, nid)` *with a network dimension* — "they
still have to be unique **per network**" (v26.4.2 changelog). Even the escape-hatch column got
scoped. **Verified.**

**Authentik.** The `sub` is generated per OAuth2 provider from a configurable mode, and the
issuer itself is per-provider by default — `authentik/providers/oauth2/models.py` (permanently
citable at commit `2f311d9705de0f74dbd3fd785ea62212200dad9c`,
https://github.com/goauthentik/authentik/blob/2f311d9705de0f74dbd3fd785ea62212200dad9c/authentik/providers/oauth2/models.py):

```python
class SubModes(models.TextChoices):
    HASHED_USER_ID = "hashed_user_id", _("Based on the Hashed User ID")
    ...
    sub_mode = models.TextField(choices=SubModes.choices, default=SubModes.HASHED_USER_ID, ...)
```

and on the issuer side, `IssuerMode.PER_PROVIDER` (the default) yields
`https://<host>/application/o/<application_slug>/` per provider, versus `GLOBAL` which uses one
issuer for all providers (same file; docs:
https://docs.goauthentik.io/add-secure-apps/providers/oauth2). Authentik's *own* design treats
the issuer as a per-application namespace — which matters for lever, because lever's "stranger's
own Authentik" will present a slug-derived issuer unless it is configured in GLOBAL mode
(see F4).

**GitHub (as an IdP).** GitHub's user-facing OIDC (`https://github.com/login/oauth`) issues
`sub` = the numeric GitHub user ID, `iss` = `https://github.com/login/oauth`. Verified live:
fetched the discovery document during this investigation —
`https://github.com/login/oauth/.well-known/openid-configuration` returns
`"issuer":"https://github.com/login/oauth","subject_types_supported":["public"]` (fetched
2026; cache not kept). GitHub's Copilot OIDC docs show the same shape:
`{"sub":"<github-user-id>", …, "iss":"https://github.com/login/oauth"}`
(https://docs.github.com/en/copilot/building-copilot-extensions/using-oidc-with-github-copilot-extensions).

**Google (as an IdP).** `sub` is the opaque account ID (e.g. `"110169484474386276334"`),
unique within Google's issuer only. Verified from Google's own docs (F4 for the `iss` variance).

**Is there one surveyed system storing a bare `sub` as globally unique across providers? No.**
Seven systems surveyed (Keycloak, GitLab, Grafana, Kratos, Authentik, plus the spec itself and
the two reference IdPs), zero counterexamples. **Verified for what was surveyed; the survey is
not exhaustive — see Gaps.**

One structural note for lever specifically: Keycloak, GitLab, Grafana and Kratos all keep the
federated identity in a **separate link table** (one local user, many provider identities),
while lever's `users.oidc_subject` is one identity per row. Lever's question today is only about
the *collision* (two issuers producing the same `sub`), not multi-provider-per-user, and the
two-column fix answers the collision without pre-deciding the link-table question — but the
link-table question will arrive (a human who signs in with both Google and GitHub is two
`users` rows today, and no surveyed system considers that correct). **Inference.**

---

## F2. Is the collision real? The spec says the key is `iss`+`sub`; no documented *cross-issuer* collision was found — and the reason is worth stating precisely.

**RFC 7519 §4.1.2, quoted exactly** (fetched
https://www.rfc-editor.org/rfc/rfc7519.html, May 2015):

> The "sub" (subject) claim identifies the principal that is the
> subject of the JWT.  The claims in a JWT are normally statements
> about the subject.  The subject value MUST either be scoped to be
> locally unique in the context of the issuer or be globally unique.
> The processing of this claim is generally application specific.  The
> "sub" value is a case-sensitive string containing a StringOrURI value.

So RFC 7519 does **not** require global uniqueness — it explicitly permits "locally unique in
the context of the issuer". A conforming issuer may legally emit `sub = "12345"` that means
nothing outside its own issuer. **Verified.**

**OIDC Core is stricter about scope and says the pair is the key.** §5.7 `sub` table
(https://openid.net/specs/openid-connect-core-1_0.txt, December 2023 revision):

> sub
>    REQUIRED.  Subject Identifier.  A locally unique and never
>    reassigned identifier within the Issuer for the End-User, which is
>    intended to be consumed by the Client, e.g., "24400320" or
>    "AItOawmwtWwcT0k51BayewNvutrJUqsvl6qs7A4".  It MUST NOT exceed 255
>    ASCII [RFC20] characters in length.  The "sub" value is a case-
>    sensitive string.

And §2.4 (ID Token Validation / the uniqueness discussion, near the end of §5.7's surrounding
material — the txt fetched here, line 4037):

> Therefore, the only guaranteed
> unique identifier for a given End-User is the combination of the
> "iss" Claim and the "sub" Claim.
>
> All other Claims carry no such guarantees across different issuers in
> terms of stability over time or uniqueness across users, and Issuers
> are permitted to apply local restrictions and policies.

That is the sentence lever's schema violates: the spec's *only* guaranteed unique identifier is
the combination. A `UNIQUE (oidc_subject)` index enforces uniqueness across issuers — a
property neither RFC grants nor any surveyed system wants. **Verified.**

**Does GitHub's `sub` change format or get recycled?** Two separate facts, both documented:

- *GitHub user IDs (the `sub` for `github.com/login/oauth`)*: the numeric account ID is treated
  as immutable and never reused — third-party auditors state "immutable, never reused, and not
  forgeable" (https://github.com/stefanpenner/gh-audit/blob/main/Architecture.md), and one
  research paper observed "identifiers are not recycled upon account deletion or administrative
  removal"
  (https://arxiv.org/pdf/2604.14014, "Analysis of Commit Signing on GitHub"). **Verified as
  documented claims; not independently measured.** The *login* string, by contrast, is recycled
  (documented attack: https://bounty.xe.network/XE-6777 — "GitHub recycles the login to a
  brand-new account with a different numeric id").
- *GitHub Actions OIDC `sub` (a different `sub`, but the recycling proof)*: GitHub
  **documented** that its old Actions `sub` was recyclable and changed its format because of
  it — https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens
  and https://docs.github.com/en/actions/reference/security/oidc: "Previously, the default `sub`
  format used only organization and repository names. If a namespace was recycled, a different
  owner could create the same subject value." The format changed twice in 2026 (delimiter `-`
  then `@`; immutable IDs appended; default for repos created after 2026-07-15). This is
  *within*-issuer recycling with a documented fix, but it is direct evidence that a major issuer
  considers subject-value recycling a real threat and treats `sub` as a format it may migrate —
  which is exactly why keying a permanent row on the raw string deserves suspicion. **Verified.**

**Do Google's `iss` values vary?** Yes, documented. Google's own reference says the modern
value is `https://accounts.google.com` "however, `accounts.google.com` is also returned for
legacy implementations"
(https://developers.google.com/identity/openid-connect/reference), and the verification
instruction is to accept either
(https://developers.google.com/identity/protocols/CrossClientAuth). The classic implementation
breakage is go-oidc issue #125 ("//accounts.google.com",
https://github.com/coreos/go-oidc/issues/125) — the same user is presented under two different
issuer strings depending on how the token was obtained. If lever keyed on raw `iss`, one Google
user could produce two different key strings for the same account. **Verified.**

**The honest negative result.** No documented case was found of two *different real issuers*
actually emitting the *same* `sub` value for colliding identities in the wild. That is not
surprising and should not be read as reassurance:

- `sub` namespaces are chosen locally. Numeric-sequential IDs are the norm at big IdPs (Google,
  GitHub user IDs). Two small self-hosted IdPs both defaulting to small integers or
  `uuid-at-user-creation` in the same range will collide with probability that grows with user
  count — nothing coordinates namespace choice between issuers.
- Keycloak's own issue #54288 shows the *same IdP's* `sub` arriving in different case, and
  GitHub's Actions change shows a *format migration* within one IdP. If same-issuer stability
  is this contested, cross-issuer disjointness is not a property anyone maintains.
- The spec's pairwise mode means one issuer alone can produce unbounded `sub` values per
  client; "the set of subs from issuer X" is not even well-defined in advance.

**Verdict:** the collision is a *category error* the spec warns about ("the only guaranteed
unique identifier … is the combination"), the pluggable-provider premise makes it a design
centre, and the absence of a wild collision report is survivorship of small deployments, not
evidence of disjointness. **Inference** on the probability; **verified** on every quoted
wording above.

---

## F3. The two shapes, costed — with this repo's own measurements and fresh ones.

Environment for all fresh numbers: `postgres:16-alpine` (the repo's own test image,
`Makefile:155-164`, `README.md:32-35`), PostgreSQL 16.16, Docker on this machine, 200 000-row
`users` table matching the real shape (`id text PRIMARY KEY, oidc_subject text NOT NULL UNIQUE,
created_at timestamptz DEFAULT now()`). Same scale as F6's measurements. **Verified [T4],
fresh, reproducible from the statements quoted here.**

### The crux, verified: `NOT VALID` is impossible for UNIQUE

F8 and `0002_users_and_owner.sql:42-44` invoke "the two-phase `NOT VALID` + `VALIDATE
CONSTRAINT` dance" for the later-added constraint. For a **foreign key** that dance exists. For
a **UNIQUE constraint it does not**. Verified empirically on PG 16.16:

```
lever=# ALTER TABLE t_notvalid_crux ADD CONSTRAINT uq_a UNIQUE (a) NOT VALID;
ERROR:  UNIQUE constraints cannot be marked NOT VALID
lever=# ALTER TABLE t_u ADD CONSTRAINT uq_ab UNIQUE (a,b) NOT VALID;
ERROR:  UNIQUE constraints cannot be marked NOT VALID
lever=# ALTER TABLE t_pk ADD CONSTRAINT pk_a PRIMARY KEY (a) NOT VALID;
ERROR:  PRIMARY KEY constraints cannot be marked NOT VALID
lever=# ALTER TABLE t_notvalid_crux ADD CONSTRAINT ck CHECK (a IS NOT NULL) NOT VALID;
ALTER TABLE   -- CHECK constraints CAN be NOT VALID; UNIQUE cannot
```

(The single- and multi-column cases were both run; the error is in the grammar, not a
version-specific quirk — `NOT VALID` is documented as applying to CHECK constraints and FKs
only.) **Verified.** The consequence: for a UNIQUE key the only non-blocking build is
`CREATE UNIQUE INDEX CONCURRENTLY` followed by `ALTER TABLE … ADD CONSTRAINT … UNIQUE USING
INDEX` — a path F8 never considered because it was arguing about FKs. That path works
(measured below), so "UNIQUE later" is *survivable* even on a populated table; it is just no
longer the two-phase dance the comments describe.

### What each ALTER takes (lock modes verified live via `pg_locks`)

| Statement | Lock observed | Duration (200 000 rows, warm cache) |
| --- | --- | --- |
| `ADD COLUMN` (nullable, no default) | `AccessExclusiveLock` | 4.1–5.1 ms |
| `ADD CONSTRAINT … UNIQUE (a,b)` | `AccessExclusiveLock` (plus `ShareLock` on the table for the dedup scan) | **134.5 ms** |
| `ALTER COLUMN … SET NOT NULL` | `AccessExclusiveLock` + full validation scan | 25.4 ms (200 k rows) |
| `DROP CONSTRAINT` | `AccessExclusiveLock` | ~10 ms |
| `CREATE UNIQUE INDEX CONCURRENTLY` | none blocking (no `AccessExclusive` for the build) | **167.5 ms** wall, non-blocking |
| `ADD CONSTRAINT … UNIQUE USING INDEX <built idx>` | brief `AccessExclusive` (catalog attach only) | 4.6 ms |

These are consistent with — and do not contradict — the repo's own measurement that
`ADD COLUMN` "takes ACCESS EXCLUSIVE … 0.88 ms for the bare statement … 1.23 ms with a
non-volatile default" (`0003_devices_last_used_at.sql`, [T4]). Mine ran under Docker with a
warm-but-shared cache; the lock *modes* are the transferable fact, the millisecond figures are
not comparable across machines and should not be quoted side by side with 0003's.

### Shape A from scratch: one column, value `issuer#sub`, still `UNIQUE`

- Insert of 200 000 rows: 1 648 ms. Single-column unique index: **7 952 kB** at 200 k rows.
- Equality lookup via the unique index: **0.046 ms** (index scan).
- The retrofit story for A is *worse* than it looks: there is no in-place way to make an
  existing `sub` column mean `issuer#sub`. You add a new column, `UPDATE` every row to
  concatenate (measured: 363 ms for 200 k rows on a text column, plus WAL and dead tuples),
  drop the old column, rename, drop and re-add the `UNIQUE` constraint — every step an
  `AccessExclusive` rewrite-or-scan. A's "one column forever" advantage is an illusion at
  migration time.

### Shape B from scratch: two columns, `UNIQUE (issuer, sub)`

- Insert of 200 000 rows: 1 782 ms (+8 % vs A — the cost of the second B-tree column, partly
  paid up front in the wider index).
- Composite unique index: **15 MB** at 200 k rows, vs 8 MB for A's single column — the
  23-character issuer URL repeated per row is real bytes. On a `users` table (one row per human,
  not per request) this is noise at any plausible scale. **Verified measurement; the
  "noise at plausible scale" part is inference.**
- Equality lookup: **0.043–0.063 ms** (index scan on `(oidc_issuer, oidc_sub)`). B-tree
  prefix semantics give you "all rows from one issuer" from the same index, which A cannot
  express at all without a second index.
- Fresh 5 000-row inserts: A 50.6 ms vs B 49.3 ms — indistinguishable at this scale; the write
  amplification concern that dominates F6's indexed-column story does **not** transfer, because
  F6's cost was *updating an indexed column on every request* (`last_used_at`), whereas the
  `users` uniqueness key is written once per human at provisioning and never updated. **Inference,
  grounded in F6's own HOT rule** (`device-management-list-and-revoke.md:419-425`: HOT is lost
  only when a write modifies "columns referenced by the table's indexes"; provisioning-time
  inserts touch every index anyway).

### The retrofit cost of B — and the "free right now" fact

**`users` is empty in any deployed instance today, and the tree says so in four places:**

- `docs/decisions/0001-users-table-and-federated-identity.md:47` — "Until they exist, **nothing
  populates `users`**".
- `internal/auth/pairing.go:325` — "the `users` table has nothing in it yet (ADR 0001), so every
  code minted today is ownerless".
- `internal/auth/pairing.go:453` — same claim at the mint site.
- The only `INSERT INTO users` anywhere in the tree is a test fixture
  (`internal/store/store_pairing_device_integration_test.go:130,168`).

**Verified by grep; the deployment claim is inference from the tree — if an operator hand-inserted
rows, no artefact in the tree would show it (see Gaps).**

Measured on the empty table (the real today-state): `ADD COLUMN oidc_issuer text` → 1.1 ms;
`ADD CONSTRAINT … UNIQUE (oidc_issuer, oidc_subject)` → 2.4 ms; `SET NOT NULL` → 1.0 ms. Total
retrofit: **~5 ms, free, before anyone writes a row.** And on a *populated* 200 000-row table
the same retrofit costs: backfill `UPDATE` 2 129 ms + `ADD CONSTRAINT UNIQUE` 134.5 ms +
`SET NOT NULL` 25.4 ms — real, but seconds, and the `CONCURRENTLY` + `USING INDEX` path bounds
the only statement that blocks anything to a 4.6 ms catalog attach.

**This inverts F8's asymmetry for this table.** F8's "adding a column later is the expensive
direction" argument was about `devices.user_id` — a `SHARE ROW EXCLUSIVE` FK plus re-auditing
every query for a tenant predicate, with the Grafana/n8n backfill stories behind it. That
argument stands for FKs. It does not stand for a uniqueness key on a table with zero rows and
zero readers: there is no query to re-audit (the only readers of `users` today are FK
resolution and `ON CONFLICT DO NOTHING` fixtures), and the migration window that makes UNIQUE
expensive — a populated table — does not exist yet. Writing shape B *now* costs nothing that
writing shape A costs; writing shape A now and discovering the collision later costs either the
5 ms retrofit (if `users` is still empty) or a seconds-scale migration with a
cannot-`NOT VALID`-constraint caveat (if it isn't). The decision must be settled before the
migration is written precisely because the cheap option is the one available today.

### Composite vs single-column at scale — the summary

Single-column wins on index bytes (~2× at 200 k rows, mostly the repeated issuer string) and
loses everything else: no issuer dimension in the key, no prefix query, a worse retrofit story,
and — decisively — it enforces a uniqueness property the spec refuses to grant. Composite wins
read parity (0.043 vs 0.046 ms — both are one B-tree descent), write parity (never-updated
columns), prefix queries for free, and correctness. **Verified measurements; the recommendation
is inference.**

---

## F4. Separator and issuer normalisation — the separator question is where implementations break, and the answer is "don't put the issuer in the value at all" (shape B), plus a namespace label (shape B′).

**Can `#` appear in an `iss` URL? No — by definition.** OIDC Core §2 requires the Issuer
Identifier to be "a case-sensitive URL using the 'https' scheme that contains scheme, host, and
optionally, port number and path components and **no query or fragment components**"
(https://openid.net/specs/openid-connect-core-1_0.txt). The fragment (`#…`) is exactly what is
banned, and RFC 3986 §3.5 puts `#` only in the fragment, so a conforming `iss` never contains
one. **Verified.** In practice, non-conforming issuers exist — Authentik's `GLOBAL` issuer mode
returns `request.build_absolute_uri("/")` (commit `2f311d9…`, `authentik/providers/oauth2/models.py`)
which is well-formed, but plenty of self-hosted setups produce odd URLs behind proxies. `#` is a
*bad choice* for the separator even though it is legal-ish in `sub`: it is a fragment marker in
every tool that touches URLs, it appears in `sub` examples nowhere but cannot be ruled out for
`sub` (RFC 7519's `sub` is any StringOrURI-compared string; OIDC caps it at 255 ASCII but does
not restrict the alphabet), and Grafana already namespaces by `:` (auth-proxy logins stored as
`accounts.google.com:user@example.com` — the manual SQL cleanup in
https://community.grafana.com/t/grafana-with-google-iap-broken-after-9-2/76056/5 shows operators
stripping the `accounts.google.com:` prefix by hand after the namespacing changed). A separator
that collides with real values is a latent corruption bug: `issuer#sub` for
`iss=https://a#b` and `iss=https://a`, `sub=b#c` vs `iss=https://a#b`, `sub=c`… — unambiguous
only if the issuer side is guaranteed `#`-free, which the spec guarantees but reality does not
audit. **Verified on the grammar; the corruption-risk framing is inference.**

**Can `sub` contain arbitrary characters?** Effectively yes. OIDC says case-sensitive string,
≤255 ASCII chars, no alphabet restriction; GitHub Actions `sub` values already contain `:`,
`/`, `@` (`repo:octo-org@123456/my-repo@456789:ref:refs/heads/main` —
https://docs.github.com/en/actions/reference/security/oidc). Any fixed separator chosen for
`issuer#sub` can in principle appear in the `sub` half. With two *columns* (shape B) the whole
class of questions disappears — there is no separator, no parsing, no ambiguity. **This is the
strongest practical argument for B and it costs nothing.**

**Is `issuer` the discovery URL or the `iss` claim? They diverge in the wild, constantly — this
is the documented gotcha.** The `iss` claim is what the token asserts; the discovery URL is what
you configured to find keys. Documented divergences found:

- **Google**: `iss` is `https://accounts.google.com` *or* `accounts.google.com` (scheme-less!)
  depending on how the token was obtained (F2, verified). The discovery document lives at
  `https://accounts.google.com/.well-known/openid-configuration`.
- **Keycloak**: the realm `iss` is derived from `frontendUrl`, which operators forget to set
  behind reverse proxies, producing `iss` values like the internal hostname while clients expect
  the public one — "Expected 'https://XXXX-internal…' but was 'https://XXXX…'"
  (https://forum.keycloak.org/t/invalid-token-issuer/4683/10;
  https://github.com/keycloak/keycloak/issues/17634 "Exposing Keycloak over multiple Frontend
  URLs"; and an mlflow integration note that Keycloak "derives the `iss` claim from the external
  request URL" unless `frontendUrl` is pinned in the realm JSON —
  https://github.com/burakince/mlflow/blob/main/CLAUDE.md). One Keycloak realm, several
  observed `iss` strings, all legitimate to the server. **Verified.**
- **Authentik**: per-provider issuers end in a trailing slash —
  `https://auth.example.com/application/o/<slug>/` — and "Clients compare issuers as plain
  strings, so `https://auth.example.com/application/o/argocd` without the slash fails with an
  issuer mismatch" (https://stdout.adegoodyer.com/posts/authentik-oauth2-and-openid-connect-providers;
  docs: https://docs.goauthentik.io/add-secure-apps/providers/oauth2). Trailing-slash equality is
  a live footgun.
- **GitHub**: `iss` = `https://github.com/login/oauth` — verified against the live discovery
  document (F1). Fine, but note it is a *path-bearing* issuer, so any scheme that assumes
  issuer == host breaks.

The go-oidc library's own history encodes this: issue #125 is literally about accepting both
Google issuer spellings, and the common client-side fix is a list of accepted issuers per
provider. **Verified.**

**The sturdier answer: key on a configured namespace label, not the raw `iss`.** Every surveyed
system that survives this does exactly that:

- **Keycloak** stores `IDENTITY_PROVIDER` — the operator-configured provider alias — not the
  URL (F1).
- **GitLab** stores `provider` (`google_oauth2`, `ldapmain`, …) — a config label (F1).
- **Grafana** stores `auth_module` — a config label (`oauth_generic_oauth`, `jwt`, …) (F1).
- **Kratos** stores the provider **ID the operator chose in config** and now *requires it to be
  unique across providers*, rejecting ambiguous configuration at startup
  (v26.4.22 changelog, F1).

None stores the `iss` string. The label is stable across proxy re-hosting, trailing-slash
drift, and Google's scheme variance, because it is chosen once by the operator and never derived
from a token. The raw `iss` should still be *stored* (an audit column — "which exact issuer
string did this row's token carry?"), but it should not be *keyed*. The recommended shape for
lever's migration: `oidc_issuer` (NOT NULL, the configured provider label, e.g. `google`,
`github`, `authentik-acme`) + `oidc_subject`, `UNIQUE (oidc_issuer, oidc_subject)`, optionally a
third non-keyed `oidc_iss text` for the raw claim value. **Inference on the recommendation;
verified on every cited system's actual keying.** One consequence to decide with the owner: a
label is a *policy* decision — two Authentik instances configured under one label `authentik`
would collide again. The label must be one-per-trust-root, which is the same rule the spec's
`iss` uniqueness encodes, just stated in operator language.

---

## F5. `users.id` generation — the card's claim checks out, with one correction about where the pattern lives.

**The established pattern is `gen_random_uuid()::text`, and there is exactly one site.** Grep of
all migrations and store SQL:

- `internal/store/store_pairing.go:105` — `INSERT INTO devices (id, name, user_id, token_hash)
  VALUES (gen_random_uuid()::text, $1, $2, $3) RETURNING id`. This is the **only** production
  SQL site in the tree that generates an id.
- `internal/store/store_pairing.go:86-87` — the rationale comment: "The id is generated IN the
  transaction, not in Go: gen_random_uuid()::text is core since PG 13, ::text sidesteps pgx's
  uuid scan target, and a rolled-back claim leaves no orphan id."
- `internal/store/store_pairing_test.go:307` — a test asserts the literal string
  `gen_random_uuid()::text` appears in the device SQL, so the pattern is pinned.
- **No migration SQL generates ids** — `0001_init.sql`–`0003` contain no `gen_random_uuid` call
  (grep-verified); ids arrive from the application SQL above.

So "the established pattern is `gen_random_uuid()::text`" is **verified for the tree**, with the
correction that it is established in *store SQL*, not in migrations, and it has one instance.
Whatever migration adds `users` provisioning should follow it — the same in-transaction
generation, the same `::text` cast (the `id` column is `text`, and `store_pairing.go:100-104`
documents the 42P18 parameter-renumbering trap that the expression's position creates).

**When did `gen_random_uuid()` become built-in?** PostgreSQL 13 (October 2020), when the
`pgcrypto` extension's generator was absorbed into the core
(PostgreSQL 13 release notes / core function reference — the repo's own comment at
`store_pairing.go:86` says "core since PG 13" and this matches the upstream history; **verified
against the repo's claim + upstream release notes, not re-measured**). Before 13 it required
`CREATE EXTENSION pgcrypto`.

**The repo's PostgreSQL floor:** "PostgreSQL **14 or newer**. That is pgx/v5's own floor … the
schema needs only 13, for `gen_random_uuid()`, and this repo is developed and tested against
`postgres:16-alpine`" (`README.md:32-35`; `Makefile:155-164` runs `postgres:16-alpine`). So the
floor is 14 (pgx-driven), the schema's own minimum is 13, and every fresh measurement in F3 was
run on 16.16 — the tested version. **Verified.**

---

## Evidence

Spec / standards (T1, primary):

- RFC 7519 (JWT), May 2015 — §4.1.2 quoted verbatim. https://www.rfc-editor.org/rfc/rfc7519.html
- OpenID Connect Core 1.0 errata, December 2023 revision — §2, §5.7, §8, and the "only
  guaranteed unique identifier" passage, quoted verbatim from the fetched txt.
  https://openid.net/specs/openid-connect-core-1_0.txt
- RFC 3986 §3.5 (URI fragment grammar — the `#`-absence argument). Well-known; not re-fetched
  here — marked **inference-by-grammar** rather than re-verified.

Vendor docs (T1 for their own behaviour):

- Google — https://developers.google.com/identity/openid-connect/reference and
  https://developers.google.com/identity/protocols/CrossClientAuth (the `iss` variance).
- GitHub — https://docs.github.com/en/actions/reference/security/oidc and
  https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens
  (recycling + format change); https://docs.github.com/en/copilot/building-copilot-extensions/using-oidc-with-github-copilot-extensions
  (user `sub`/`iss` shape); live discovery doc
  https://github.com/login/oauth/.well-known/openid-configuration (fetched during this work).
- Authentik — https://docs.goauthentik.io/add-secure-apps/providers/oauth2 (issuer modes,
  trailing slash).

Code, permalinked (T1 for schema facts):

- Keycloak `FederatedIdentityEntity.java` —
  https://github.com/keycloak/keycloak/blob/main/model/jpa/src/main/java/org/keycloak/models/jpa/entities/FederatedIdentityEntity.java
  (fetched via raw at HEAD of `main` during this work; issue-side corroboration at
  keycloak/keycloak#35059, #29317, #54288, #17634 — issue bodies quote actual DDL errors).
- GitLab commit `fa5a53f5ed2914052e07ef8fd46879576c978563` —
  https://github.com/gitlabhq/gitlabhq/commit/fa5a53f5ed2914052e07ef8fd46879576c978563 (the
  `unique => {:scope => :provider}` validation and the unique composite index); current shape at
  https://docs.gitlab.com/development/authentication.
- Grafana `pkg/services/sqlstore/migrations/user_auth_mig.go` at tag **v9.5.0** —
  https://github.com/grafana/grafana/blob/v9.5.0/pkg/services/sqlstore/migrations/user_auth_mig.go
  (fetched at that tag); current auth-module behaviour at
  https://github.com/grafana/grafana/blob/main/pkg/services/authn/authnimpl/sync/user_sync.go.
- Ory Kratos `selfservice/strategy/oidc/strategy.go` and `strategy_registration.go` at
  `master` (fetched during this work); changelogs
  https://ory.com/docs/self-hosted/oel/kratos/changelog/v26.4.22 and `…/v26.4.2`; import example
  https://ory.com/docs/kratos/manage-identities/import-user-accounts-identities.
- Authentik `authentik/providers/oauth2/models.py` at commit
  **2f311d9705de0f74dbd3fd785ea62212200dad9c** —
  https://github.com/goauthentik/authentik/blob/2f311d9705de0f74dbd3fd785ea62212200dad9c/authentik/providers/oauth2/models.py
  (`SubModes`, `IssuerMode`).

Local code and measurements (T1 for the repo, T4 for fresh measurements):

- `internal/store/migrations/0002_users_and_owner.sql:42-51`;
  `docs/decisions/0001-users-table-and-federated-identity.md:40,47`;
  `internal/store/migrations/runner.go:260-261` (`DownUnsupported`);
  `internal/store/migrations/0003_devices_last_used_at.sql` (lock + F6 attribution);
  `docs/research/device-management-list-and-revoke.md:383-465` (F6);
  `docs/research/pairing-codes-device-login.md:377-435` (F8);
  `internal/store/store_pairing.go:86-106`; `internal/store/store_pairing_test.go:306-307`;
  `internal/auth/pairing.go:325,453`; `README.md:32-35`; `Makefile:155-164`.
- Fresh measurements [T4]: PostgreSQL 16.16 (`postgres:16-alpine`), 200 000-row table, all
  statements quoted inline in F3. Reproducible; the container was torn down after the run, the
  numbers are in this document.

**Credibility note.** The spec quotes are verbatim from fetched primary text. The schema quotes
are from source at pinned commits/tags or from issue bodies quoting DDL errors — the strongest
form available for Keycloak, whose JPA entities are not hand-written DDL. The authentik
sub-mode/issuer-mode quote is from a permanently citable commit SHA, not `main`, because
`main`'s copy moved. The fresh measurements are single-run, warm-cache, single-machine; treat
the lock *modes* and the *relative* ordering as reliable, and the absolute milliseconds as
approximate. The one place this report relies on non-fetched third-party claims (GitHub user-ID
immutability from gh-audit and the arXiv paper) is marked as such and is corroborating, not
load-bearing — the load-bearing GitHub fact (recycling happened, format changed) is from
GitHub's own docs.

## Unresolved contradictions

1. **F8's asymmetry vs F3's finding.** `0002_users_and_owner.sql:43-45` says the `UNIQUE` now is
   right because "a UNIQUE constraint added later to a populated table is the expensive
   direction". F3 verifies the premise half-right and the conclusion half-wrong for this table:
   the expensive direction does exist (134 ms blocking `ADD CONSTRAINT UNIQUE` at 200 k rows,
   and `NOT VALID` is impossible for it), **but** the table is empty, so the premise's
   condition ("a populated table") is false today and the retrofit is ~5 ms. The contradiction
   is not with F8's evidence — it is with F8's *scope*: the argument was made for the
   `devices.user_id` FK (a `SHARE ROW EXCLUSIVE` backfill plus query re-audit) and was
   generalised to a uniqueness key on a table with no rows and no readers. The ADR/migration
   comments should be corrected when the issuer migration lands; until then a reader of 0002
   will draw the wrong conclusion from it.
2. **Shape A is defended by nobody among the surveyed systems, but the `issuer#sub`-in-one-column
   shape is not obviously worse than today's bare `sub` at the DB level** — both are a single
   unique column. The case against A in this report is retrofit cost, spec-correctness, and the
   separator ambiguity class, not runtime cost (runtime is at parity). A reader who weights
   "never migrate again" over "match the spec's key" could rationally prefer A; the report does
   not think that weighting is right, but flags that the runtime numbers do not settle it.
3. **Grafana's `(auth_module, auth_id)` index is non-unique** (v9.5.0 source), while the
   summary sentence in F1 ("scopes the subject by issuer") implies enforcement. Grafana scopes
   the *lookup* by module; it does not enforce uniqueness, and Semaphore's plan document treats
   the missing UNIQUE as a flaw to fix. Cited honestly in F1; listed here so the summary can't
   be quoted back without the caveat.

## Gaps

- **The survey is not exhaustive.** Realman, Zitadel, Dex, Ory Hydra-as-IdP, Pomerium,
  Keycloak's `USER_ID` mapping table beyond the entity source, and the "stranger's own
  Authentik" case (a specific deployment, not Authentik in general) were not examined. The
  claim "no surveyed system stores a bare globally-unique `sub`" is bounded by the seven
  examined.
- **`users` emptiness in deployed instances is inferred from the tree, not observed.** No
  deployed database was inspected (none is reachable from this worktree's config; `LEVER_
  DATABASE_URL` is unset-by-default per `README.md:113`). If an operator seeded `users` by hand,
  F3's "free right now" degrades to the populated-table numbers — still survivable, but the
  framing changes. A one-line check against any live instance (`SELECT count(*) FROM users`)
  settles it.
- **No wild cross-issuer collision case was found** (stated plainly in F2). The report cannot
  produce an occurrence; it produces the spec's refusal to guarantee disjointness and the
  documented within-issuer recycling/format-migration behaviour instead.
- **Fresh measurements are single-run** on one machine, one PG version (16.16), warm cache.
  PG 14 (the stated floor) was not re-measured; no reason to expect lock-mode differences, but
  untested. `CREATE UNIQUE INDEX CONCURRENTLY` failure semantics (it leaves an `INVALID` index
  on failure, requiring `DROP INDEX` before retry) are known upstream behaviour and were not
  exercised.
- **The pairwise-sub scenario was not costed.** If lever ever accepts pairwise providers, the
  same human gets different `sub`s per client *within one issuer label*, and no
  `(issuer, sub)` key dedupes them — the fix would be a link table (the Keycloak/GitLab shape),
  which is a larger decision than this card's.
- **GitHub user-ID immutability** rests on third-party documentation (gh-audit, the arXiv paper,
  community consensus), not a GitHub commitment found in official docs; the Copilot docs call
  `sub` "the GitHub user ID" without a stability guarantee. Marked in F2.