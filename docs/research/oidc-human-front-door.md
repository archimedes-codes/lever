---
status: current
last-verified: 2026-12-12
verified-by: web research + local code audit — 6 angles, 2026-12-12; underlying reports in `docs/research/`
task: tsk_f66fe848-97ff-4ecc-a126-3bde15b0804a
---

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

# The human front door: six decisions, and the one the card has to make first

Six research angles ran against this worktree at `0bbb940`. Each wrote its own report; this
one synthesises them and states what each decision costs. Nothing here is decided — the
card's open question ("what is a human session?") and its four sub-decisions are put to the
owner at the end, with the evidence laid out so the choice can be made rather than guessed.

**The settled question, in one sentence:** for a Go backend that serves its own website with
open registration against pluggable OIDC providers, what is lever's human session, which OIDC
library does it use given a three-direct-dependency budget, how is a federated subject scoped
so providers cannot collide on a globally `UNIQUE` column, what does a public login surface
need that a family tool does not — and what does trusting `RealIP` do to all four?

**Two owner decisions reframed this research** and are treated as inputs, not questions:
lever **serves its own website** (Go templates, one binary — which *contradicts* ADR 0001 and
is itself a decision to record), and providers are **pluggable/any-of-many**, not Google-plus-
GitHub. The second is what turns subject scoping from a footnote into the load-bearing item.

---

## Executive summary

1. **The card's central claim survives, and is under-stated.** The owner plumbing to mint a
   code *for a user* is already wired end to end — store, claim, and a data-level test pinning
   the argument order — and only one line hardcodes `""`
   (`internal/auth/pairing.go:457`). The genuinely new work is the OIDC verification side, the
   `users` writer, and the human-session concept. None of those exists anywhere in the tree.
2. **The subject-scoping decision is inverted by a fact the card did not know: `users` is
   empty.** F8's "UNIQUE now is the cheap direction" argument was made for a *foreign key on
   `devices`* and generalised to a *uniqueness key on a table with no rows*. Measured: the
   two-column shape retrofits in **~5 ms today** and matches every surveyed system, while a
   bare globally-unique `sub` has **no surveyed precedent and the spec explicitly refuses to
   grant it**. There is also a hard technical fact underneath: **`UNIQUE` constraints cannot
   be added `NOT VALID`** — verified — so the two-phase dance the migration comments describe
   does not exist for this constraint class.
3. **The session shape has a clean precedent and a clean cost.** A server-side Postgres row
   gives delete-the-row revocation, free multi-instance, and inherits the per-request-DB-check
   cost profile lever already accepted for devices in ADR 0002. The three real Go services
   examined split: gitea hand-rolls a server-side reference session, coder makes the browser
   session an `api_keys` row, oauth2-proxy hand-rolls a signed cookie and **cannot revoke it
   server-side**. OWASP makes expiration mandatory and server-side-enforced, and its
   mandatory-expiration rule is scoped to *sessions* — exactly the scoping ADR 0002 already
   recorded for device tokens.
4. **The library question is a real fork, not a formality.** `go-oidc/v3` costs **+2 modules**
   (`go-jose/v4`, `x/oauth2`), breaks the defended three-dependency posture, and *still* leaves
   `state`, PKCE wiring and `nonce` to lever — its own doc says "Verify does NOT do nonce
   validation, which is the caller's responsibility." Hand-rolled stdlib costs zero modules and
   five real repos ship exactly that. The 2022–2024 CVE record is in **validation policy**, not
   signature math — which cuts both ways and is why this is the owner's call, not mine.
5. **CSRF has a zero-dependency answer the card did not know about: Go 1.25's
   `http.CrossOriginProtection`.** Verified present in the toolchain that builds this tree
   (`go 1.27.4`). That matters because `SameSite=Lax` is *mandatory* here — `Strict` breaks the
   OIDC callback, which is a cross-site top-level GET — and OWASP says Lax is "defense in
   depth … not a replacement for a CSRF token".
6. **Proxy trust is a genuine one-directional blocker, and it is smaller than `#12`.** The
   minimal change is a config-gated trusted-peer resolver replacing `chimw.RealIP`, default off
   so boot-with-no-config and `/healthz 200` survive. It must land **before or with** this card
   and only if this card ships an address-keyed login limiter. chi v5.5.0 has **deprecated
   `RealIP` outright**; RFC 7239 is dead.
7. **The card will invalidate six existing statements in the tree.** Listed in full below.
   `AGENTS.md`'s "Nothing here claims to be implemented that is not" cuts in that direction:
   the retirements are part of the change, not follow-up.

---

## Findings

### F1. What already exists, and what the card is really adding

Every one of the card's nine factual claims about the tree was checked. **All nine are
verified.** Two carry precision notes that change how the card should be written.

**The plumbing is deeper than the card claims** (`docs/research/oidc-subject-scoping.md`,
local audit):

- `MintPairingCode(ctx, deviceName)` takes no user — `internal/auth/pairing.go:438`.
- `PairingStore.InsertPairingCode(ctx, userID, codeHash, deviceName, expiresAt)` takes a
  `userID` — `internal/auth/pairing.go:329`, documented `""` means no owner at `:324`.
- The hardcoded `""` is **one line**: `internal/auth/pairing.go:457`.
- And the value already travels the whole way: the store writes it through `toNullableText`
  (`internal/store/store_pairing.go:196-200,208`), the claim reads it back with
  `COALESCE(user_id, '')` (`:83`), scans it (`:402-404`) and writes it onto the device
  (`:425`). `TestInsertPairingCodeBindsUserIDFirst` is a *data-level* proof of the argument
  order — a swapped pair puts a code hash into a foreign key (`store_pairing_device_integration_test.go:154-160`).

So the delta for "mint a code with an owner" is: add a `userID` parameter, delete one `""`.
**One warning:** `internal/store/store_pairing.go:172-180` declares the argument order
*binding* — "Do not 'tidy' this into alphabetical or by-importance order; the order is an
interface fact." A `MintPairingCode` refactor must not drift into reordering
`InsertPairingCode`'s.

**Two precision notes:**

- **There is genuinely no `users` writer.** Exhaustive grep finds exactly two `INSERT INTO
  users`, both test fixtures in one file (`store_pairing_device_integration_test.go:130,168`).
  Three docs assert this as standing policy: `ARCHITECTURE.md:167-168`, ADR 0001 `:46-48`, and
  `internal/auth/pairing.go:325`. This card is the first writer, and every one of those
  statements becomes false.
- **`TestReadBaseline` is a weaker pin than "pins `0001_init.sql`" suggests.** It reads that
  one file and asserts seven required and three forbidden substrings *over that file only*.
  It would **not** catch anyone widening a different file, and the tree says so itself in
  detail at `0002_users_and_owner.sql:11-15`. The card's phrasing is fine; "enforces the
  baseline is immutable" would be contradicted.

**File-size headroom is thin, and the card lands in the thin place.** Measured with the
mandated command:

| file | lines | to 600 |
|---|---|---|
| `internal/auth/pairing_service_test.go` | 599 | 1 |
| `internal/config/config_test.go` | 596 | 4 |
| `internal/server/claim_budget_test.go` | 594 | 6 |
| **`internal/auth/pairing.go`** | **574** | **26** |
| `internal/store/store_pairing.go` | 544 | 56 |
| **`internal/config/config.go`** | **509** | 91 |
| `internal/server/server.go` | 305 | 295 |
| `internal/server/routes.go` | 177 | 423 |

`AGENTS.md` is explicit — "a file you are about to grow past ~600 lines is split in the same
commit that grows it." `pairing.go` is 26 from it and the `MintPairingCode` signature change
lands there. The precedent to copy is the device-management card, which put its new type in
`device_reader.go` *and wrote down why* (`device_reader.go:4-9`). `config.go` at 509 has
room, but a new `LEVER_` key costs about **eight registration points**
(`store_pairing.go:164`) — budget that per key, not per feature.

**The 503-vs-501 rule, stated precisely enough to honour.** The distinction is *whether the
handler body exists*, not which env var is missing:

- **501** — the route is registered but the handler is unwritten; the feature does not exist
  in this build. (`handlers_seams.go:30-32`, `:42-44`.)
- **503** — the handler is real but a required collaborator is nil in this deployment.
  Checked as the **first statement, before the body is read**
  (`handlers_pairing.go:165-169`, `handlers_devices.go:106-111`), with a fixed message
  constant. The middleware-level variant is `unconfiguredVerifier` (`auth/pairing.go:252-260`).
- **Never** a plausible fake, never a 404 (`ARCHITECTURE.md:204-206`).

For this card: human routes registered in a build with no OIDC configured are the **503** case.

**`CONTEXT.md` needs a new entry before any code is written.** The ban is exact — Device
token, `_Avoid_: access token, API key, **session**` (`CONTEXT.md:49`) — and "session" is
*already* used elsewhere in the file for the human/agent work session (`CONTEXT.md:3-4`). So
the word is simultaneously forbidden as a device-token synonym and informal for a human
activity. A column or type named `session` will be read against both meanings. The fix is the
file's own established pattern: every load-bearing noun gets a definition and an Avoid list,
and none exists yet for the human-login concept. This is a prerequisite, not polish.

---

### F2. What is a human session — the card's open question

**All three candidates inherit the same obligations and the same cookie attributes. They
differ only in where state lives, and that single fact fixes revocation cost.**
(`docs/research/human-session-designs.md`)

| | state | revocation | logout | multi-instance | expiry |
|---|---|---|---|---|---|
| **Postgres row** | DB | delete row, immediate | delete row + clear cookie | free (shared DB) | policy, enforced server-side |
| **Signed cookie** | browser | deny-list / cutoff date / key rotation — **all reintroduce state** | cookie-clear only; a stolen copy survives | free, but keys must be shared | embedded ts, server-checked |
| **Bearer + table** | DB | delete row, immediate (existing device machinery) | delete row + clear cookie | free | per-row `expires_at` |

The normative rules are quoted in that report and are not ambiguous. Expiration is mandatory:
*"it is mandatory to set expiration timeouts for every session."* Enforcement is
server-side: *"Session timeout management and expiration must be enforced server-side. If the
client is used to enforce the session timeout … an attacker could manipulate these to extend
the session duration."* Regeneration on privilege change: *"The session ID must be renewed or
regenerated … after any privilege level change."* Cookie attributes — `Secure`, `HttpOnly`,
`__Host-`, no `Domain` — are L1/L2/L3 in ASVS v4 V3.4.1–V3.4.5.

**Two scoping facts that matter here, both verified:**

- All of it is scoped to **sessions**, not static bearer credentials. ADR 0002 already recorded
  exactly this ("OWASP's mandatory-expiration rule is scoped to *sessions*, not to a headless
  device presenting a static credential"). Do not let the website's session rules leak into
  the device-token decision or vice versa.
- **No normative source covers "a session that gains ownership powers."** Both documents were
  read in full; neither names the device-owner transition. The nearest anchors are
  ASVS V7.2.4 / V3.2.1, which are about *authentication*, not ownership transfer. Treating
  "anonymous browser → session that can mint pairing codes" as a privilege change is a
  **reasonable inference**, not a citation — and it is the right inference, because the
  fixation rationale (an attacker-influenced pre-auth id surviving into an authenticated
  state) transfers exactly.

**What real services do, at pinned SHAs:**

- **gitea** `9cf23ed5` — server-side reference session, 16-char opaque id (>80 bits entropy,
  comment quoted in source), `HttpOnly` hardcoded, 24 h default, **revocable**, and it has an
  explicit `Regenerate` on sign-in: *"moves the session data to a new session ID, so an ID
  known before sign-in is never authenticated."* That is the OWASP rule implemented.
- **coder** `e4dcd234` — the human browser session *is* an `api_keys` row, SHA-256 hash-only,
  carried in `coder_session_token`; logout deletes the row. 24 h, auto-refreshing. Hand-rolled
  on stdlib.
- **oauth2_proxy** `b5f2ba9e` — hand-rolled signed+encrypted cookie, 168 h default, and
  **not revocable in cookie mode**: `VerifyConnection` "always return[s] no-error, as there's
  no connection in this store." The project itself ships a Redis store alongside, i.e. both
  designs side by side.

The IETF browser-apps BCP draft warns server-side sessions are *"only recommended in
small-scale scenarios"* needing *"sticky sessions"* or *"session replication."* **That warning
is written for in-memory sessions.** A shared Postgres row *is* the replication it worries
about, paid up front — and lever already has Postgres, already does a per-request DB lookup
for devices, and already rejected a positive-result cache in ADR 0002 for exactly the
liveness reason. A session row inherits a cost profile lever has already accepted.

**The one hard constraint across all three: `SameSite` cannot be `Strict`.** The OIDC callback
is a cross-site top-level GET redirect from the IdP. Headscale's commit comment says it in
one line: *"Lax, not Strict: the OIDC callback is a cross-site top-level GET redirect from the
IdP that must still carry this cookie. Strict would drop it and break login."* Same failure
in Quarkus #30625 and better-auth #5243. So OWASP's "Strict (preferred) or Lax" needs a
per-cookie judgement: the pre-login `state`/nonce cookie must be Lax; the session cookie is
*Lax too*, because it must survive the same redirect.

**A correction worth recording:** the widely-repeated "Safari 2-minute `None` exemption" does
not exist. The real rule is **Chromium's Lax+POST** mitigation, which applies to cookies set
*without* a `SameSite` attribute and created ≤2 minutes ago, and Chromium's own FAQ calls it
*"purely a temporary solution and will be removed."* **An explicitly-set `SameSite=Lax` does
not get the exemption.** Safari's actual behaviour is ITP blocking third-party cookies
outright. This matters because it removes a reason to be nervous about explicit Lax.

**Hand-rolling a signed cookie is defensible but the checklist is the bill** — eight items,
each sourced in that report: constant-time compare (`hmac.Equal`, not `==`), replay/timestamp,
key rotation (securecookie's README documents the restart-logs-everyone-out failure), clock
skew (oauth2_proxy bakes in 5-minute slack), the size budget (RFC 6265's 4096-byte *minimum*;
oauth2_proxy self-limits at 4000 — and the 4093 figure is folklore), `SameSite` vs the
callback, subdomain scope (`__Host-`), and the fact that `http.Cookie` is a serialiser, not a
security control. The code is ~90 lines. The checklist is the cost, and every line is a place
a future contributor gets it silently wrong.

**The vocabulary trap: negative result, stated as such.** No found case of a system naming its
human session and its machine credential with the same word and publicly regretting it. What
exists instead are systems that separate deliberately: gitea uses three words and three tables
(`session` / `access_token` / `auth_token`); coder shares storage but splits the *product*
words ("Short-Lived Tokens (Sessions)" vs "Long-Lived Tokens (API Tokens)"); AWS STS is the
counter-example, calling machine credentials sessions. lever's own glossary ban is the
strongest local evidence, and it is already the right call.

---

### F3. Subject scoping — the decision the card must settle before the migration is written

This is the item where the research changed the answer. (`docs/research/oidc-subject-scoping.md`)

**Every surveyed system scopes the federated subject by its issuer or provider. Zero store a
bare globally-unique `sub`.** Verified against primary sources:

- **Keycloak** — `FEDERATED_IDENTITY`, `@Id` on both `user` and `IDENTITY_PROVIDER`.
- **GitLab** — `UNIQUE (extern_uid, provider)`.
- **Grafana** — `user_auth (auth_module, auth_id)`. *Caveat, stated so this can't be
  over-quoted: Grafana's index is **non-unique**. It scopes the lookup; it does not enforce
  uniqueness.*
- **Ory Kratos** — per-provider `(provider, subject)` pairs, and v26.4 now *requires* the
  provider id to be unique across providers, rejecting ambiguous config at startup.
- **Authentik** — per-provider issuers.

**The spec refuses to grant the property the current column enforces.** RFC 7519 §4.1.2:
*"The subject value MUST either be scoped to be locally unique in the context of the issuer or
be globally unique."* — an issuer may legally emit `sub = "12345"` meaning nothing outside
itself. OIDC Core §5.7 says `sub` is *"a locally unique and never reassigned identifier within
the Issuer"*, and:

> *"Therefore, the only guaranteed unique identifier for a given End-User is the combination of
> the `iss` Claim and the `sub` Claim."*

`UNIQUE (oidc_subject)` enforces uniqueness *across* issuers — a property neither RFC grants
nor any surveyed system wants.

**Is the collision real? The honest answer has two halves.** No documented case was found of
two different real issuers emitting the same `sub` for colliding identities. That is not
reassurance: `sub` namespaces are chosen locally with no coordination, numeric-sequential ids
are the norm at big IdPs, and Keycloak #54288 shows the *same* IdP's `sub` arriving in
different case. GitHub's Actions OIDC is the smoking gun for *format* instability — GitHub
documented that its old `sub` was recyclable and changed the format twice in 2026 *because*
*"if a namespace was recycled, a different owner could create the same subject value."* A
major issuer treats `sub` as a format it may migrate. Verdict: the collision is a **category
error the spec warns about**, and the absence of a wild report is survivorship of small
deployments, not evidence of disjointness.

**The technical crux, verified empirically on PG 16.16 — `NOT VALID` is impossible for
UNIQUE:**

```
ALTER TABLE t ADD CONSTRAINT uq_a UNIQUE (a) NOT VALID;
ERROR:  UNIQUE constraints cannot be marked NOT VALID
ALTER TABLE t ADD CONSTRAINT ck CHECK (a IS NOT NULL) NOT VALID;
ALTER TABLE   -- CHECK can be NOT VALID; UNIQUE cannot
```

F8 and `0002_users_and_owner.sql:42-44` invoke "the two-phase `NOT VALID` + `VALIDATE
CONSTRAINT` dance." **That dance exists for foreign keys and does not exist for UNIQUE.**
The only non-blocking build for a UNIQUE key is `CREATE UNIQUE INDEX CONCURRENTLY` followed by
`ADD CONSTRAINT … UNIQUE USING INDEX` — a path F8 never considered because it was arguing
about FKs. It works (measured: 167 ms non-blocking, then a 4.6 ms catalog attach at 200k rows),
so "UNIQUE later" is *survivable* — just not the shape the comments describe.

**And the fact that inverts the asymmetry: `users` is empty.** The tree says so in four places
(ADR 0001 `:47`, `auth/pairing.go:325`, `:453`, and the grep result above). Measured on the
empty table — the real today-state: `ADD COLUMN` 1.1 ms + `ADD CONSTRAINT UNIQUE (a,b)`
2.4 ms + `SET NOT NULL` 1.0 ms = **~5 ms, free, before anyone writes a row.** On a populated
200k-row table the same retrofit is seconds (backfill 2 129 ms + constraint 134.5 ms +
`SET NOT NULL` 25.4 ms) with the `CONCURRENTLY` path bounding the only blocking statement to
a 4.6 ms attach.

So F8's argument was **right about `devices.user_id`** — a `SHARE ROW EXCLUSIVE` FK plus
re-auditing every query for a tenant predicate, with the Grafana and n8n backfill stories
behind it — **and wrong to generalise it to a uniqueness key on a table with zero rows and
zero readers.** There is no query to re-audit; the only readers of `users` today are FK
resolution and test fixtures.

**The separator question dissolves if you do not concatenate.** `#` is excluded from `iss` by
the URL grammar (OIDC Core requires no query or fragment component; RFC 3986 §3.5) but *not*
from `sub`, which OIDC caps at 255 ASCII with no alphabet restriction — and GitHub Actions
`sub` values already contain `:`, `/` and `@`. Any fixed separator can in principle appear in
the `sub` half. Two columns remove the whole class: no separator, no parsing, no ambiguity.

**And the issuer value itself is a trap.** Discovery URL and `iss` claim diverge constantly:
Google returns `https://accounts.google.com` **or** scheme-less `accounts.google.com`
(go-oidc issue #125 is literally about this); Keycloak derives `iss` from `frontendUrl` and
operators forget to set it behind proxies, producing internal hostnames; Authentik's
per-provider issuers end in a trailing slash and *"clients compare issuers as plain strings, so
…without the slash fails with an issuer mismatch."*

**Every surveyed system that survives this keys on a configured namespace label, not the raw
`iss`:** Keycloak stores `IDENTITY_PROVIDER` (the operator's alias), GitLab stores `provider`
(`google_oauth2`), Grafana stores `auth_module`, Kratos stores the operator-chosen provider id.
**None stores the `iss` string.** The label is stable across proxy re-hosting, trailing-slash
drift and Google's scheme variance, because it is chosen once and never derived from a token.
The raw `iss` is worth *storing* as a non-keyed audit column; it should not be *keyed*.

One consequence for the owner: a label is a **policy** decision. Two Authentik instances
configured under one label collide again. The label must be one-per-trust-root — the same rule
the spec's `iss` uniqueness encodes, stated in operator language.

**`users.id`: the card's claim checks out, with one correction.** `gen_random_uuid()::text` is
the established pattern at **exactly one** site — `internal/store/store_pairing.go:105` —
pinned by a test asserting the literal string (`store_pairing_test.go:307`). The correction:
it is established in **store SQL, not in migrations** — `0001`–`0003` contain no
`gen_random_uuid` call. It is core since PostgreSQL 13; this repo's floor is 14 (pgx-driven),
schema minimum 13, tested on 16.16.

---

### F4. Which OIDC library, given three direct dependencies

(`docs/research/oidc-library-dependency-footprint.md`; dependency counts resolved locally via
the module proxy, not read from READMEs)

**`go-oidc/v3` v3.22.0 costs +2 modules** — `go-jose/go-jose/v4` and `golang.org/x/oauth2` —
**neither already in lever's graph.** (The graph shrank: ≤v3.15 also dragged `x/net` and
`x/crypto`; dropped since v3.16.) `go-jose` is a full JOSE stack and is the real surface being
added; `x/oauth2` is thin. Maintenance is good: v3.22.0 released 2026-12-03, 2 520 stars, 30
open issues, maintainers at Google and Red Hat, ~monthly tags, 2 082 importing modules.

**What it gives lever and what it does not** — read from source, not the README:

| | go-oidc v3.22.0 |
|---|---|
| discovery | ✅ `NewProvider(ctx, issuer)` |
| ID-token verification | ✅ signature, `iss` (with a documented Google special case), `aud`, `exp`, `nbf` |
| JWKS + rotation | ✅ `RemoteKeySet`, **miss-driven not TTL-driven**, single-flight dedupe |
| `iat` freshness | ❌ not checked |
| **`nonce`** | ❌ **"Verify does NOT do nonce validation, which is the caller's responsibility."** |
| **`state`** | ❌ not in go-oidc at all |
| **PKCE** | ❌ `x/oauth2` provides `S256ChallengeOption`; nothing enforces its presence |
| authorize URL / session / redirect | ❌ entirely yours |

So even importing it, `state`, PKCE wiring and nonce comparison are lever's code. Its own
`SECURITY.md` declines to treat some stricter validations (the `azp` issue) as
vulnerabilities, and `RemoteKeySet.VerifySignature` is documented "MUST NOT call directly …
skips critical validations such as 'alg'."

**Everything else is the wrong shape.** `zitadel/oidc/v3` has **17 direct requires** including
an OpenTelemetry stack, gorilla/securecookie and testify — it is a provider+client SDK.
`luikyv/go-oidc` is an *Authorization Server* (the mirror image of what lever needs).
`golang-jwt` is a JWT lib with **zero** external deps that still leaves discovery, JWKS, PKCE
and `state` to you.

**The hand-rolled option is real, and five repos ship it.** `OpenTodoApp/opentodo`,
`econumo/econumo`, `sift`, `dockwell` and `deepteams/akerdock` all document an
`internal/oidc` package implemented with the standard library alone. The Go stdlib already
does the primitives correctly — `crypto/rsa`, `crypto/ecdsa`, `crypto/subtle`,
`crypto/sha256`, `encoding/base64` (`RawURLEncoding` for both JWT segments and PKCE S256).

**Where hand-rolling is genuinely risky is *not* the signature math.** The risk ranking, from
that report: (1) signature math — low, stdlib is correct; (2) claims checks
(`iss`/`aud`/`exp`/`nonce`) — medium, mechanical but easy to skip one; (3) algorithm
allow-listing and `kid`-scoped key selection — **where the real CVEs live and where a subtle
bug is silent.**

**The CVE record is in validation policy, and that cuts both ways.** `golang-jwt`
CVE-2024-51744: `ParseWithClaims` returned a combined error, so *"if users only check for the
`jwt.ErrTokenExpired` … they will ignore the embedded `ErrTokenSignatureInvalid` and thus
potentially accept invalid tokens."* `node-jsonwebtoken` CVE-2022-23540: insecure default
`none` algorithm. `authlib` CVE-2024-37568: algorithm confusion. `jwt-go` CVE-2020-26160:
`aud` of `[]string{}` silently passing audience verification. **Every one is validation
policy — exactly what a disciplined stdlib implementation with an explicit algorithm
allow-list also encodes, and exactly what a library is *supposed* to have handled.** That is
why the research refuses to resolve this: smallest-deps says hand-rolled, safest-as-framed says
library, and the honest framing is lever's own — *hand-rolling is defensible if and only if the
allow-list, the claims checks and the miss-triggered rotation are all encoded **and tested***,
which is the same justification shape `go.mod` already uses for `x/time`.

**Where the package lives is not a close call.** `internal/auth` imports nothing of ours and
has zero deps. The strongest precedent found is almost lever's exact situation —
`apohor/rivolt`'s `internal/oidc` doc comment: *"Adding a third issuer in the same package
would couple every code path to the OIDC dependency chain (go-oidc, go-jose,
golang.org/x/oauth2). Keeping OIDC out here means a self-host build that doesn't enable OIDC
pays zero runtime cost."* Same shape at `gardenlinux/feos`, `Silo-Server/*`, Grafana
(`pkg/login/social`) and dex (`connector/`). **A new `internal/oidc` package wired through
`server.Deps`, leaving `auth` untouched, is the pattern the ecosystem converged on.**

**Multi-provider cost is a non-event.** go-oidc is one `Provider` per issuer, each with its own
JWKS cache and single-flight fetch; N issuers ≈ N small concurrent-safe structs, no goroutines
until a `kid` miss. The citable config precedent is dex's `connectors:` — literally a YAML
list of providers each with `issuer`, `clientID`, `clientSecret`, `redirectURI`. Notably,
**oauth2-proxy's own `go.mod` depends on `coreos/go-oidc/v3`** — the canonical multi-provider
gateway is built on exactly the library in question.

---

### F5. What a public login surface needs that a family tool does not

(`docs/research/open-registration-login-threat-model.md`)

**The normative requirements, quoted rather than paraphrased.** RFC 9700 §2.1:
*"authorization servers **MUST** utilize exact string matching"* for redirect URIs, and §4.1
explains why patterns are the enemy — *"Several successful attacks exploiting flaws in the
pattern-matching implementation or concrete configurations have been observed in the wild."*
On CSRF: *"Clients **MUST** prevent Cross-Site Request Forgery (CSRF)"*, and §2.1.1 carries
the binding clause every login-CSRF bug violates — *"the PKCE challenge or OpenID Connect
nonce **MUST** be transaction-specific and securely bound to the client and the user agent in
which the transaction was started."* Public clients **MUST** use PKCE. RFC 9207 makes `iss`
comparison a MUST-with-simple-string-comparison, and RFC 9700 makes a mix-up defence
**required** once a client talks to more than one AS — which pluggable providers means from
day one. OIDC Core §3.1.3.7 lists the MUSTs: exact `iss` match, `aud` contains the
`client_id`, `exp` in the future, signature validated against issuer-provided keys, and
`nonce` present and matching when one was sent.

**One honest negative:** the literal phrase "confused deputy" appears **nowhere** in RFC 9700
or RFC 9207 (grep-verified). The regulated cousin is mix-up (§4.4).

**The breakage record, mapped to the lever-side decision that prevents each:**

| Bug class | Advisory | Lever-side prevention |
|---|---|---|
| redirect-URI prefix/wildcard matching | Keycloak CVE-2023-6927, CVE-2024-1132, CVE-2023-6291, CVE-2026-3872; oauth2-proxy CVE-2021-21291 (`.example.com` suffix-matched) | one exactly-compared constant: its own callback URL. lever serves its own site, so it needs **zero** configured redirect URIs |
| `state` not bound to the session → login CSRF | fastify/oauth2 CVE-2026-110008 (state cookie survives the callback; *"the documented single-use guarantee … does not hold"*) | per-flow `state`, bound to the pre-login cookie, **consumed once** in the same transaction — the shape lever's claim path already implements and tests |
| `nonce` not validated | authlib GHSA-c5mf-xmp2-59rc — `parse_id_token()` read `nonce_supported` **from the untrusted token** | the lesson is not "validate the nonce", it is **"never let the token influence the validation policy."** RFC 9700 §4.5.3.2: all tokens disregarded until the check passes |
| `aud`/`iss` not checked | golang-jwt CVE-2024-51744, CVE-2025-30204; jwt-go CVE-2020-26160; jsonwebtoken CVE-2022-23540 | the library argument in F4, or an explicit algorithm allow-list and error checks that treat signature failure as fatal first |

**Three different abuse problems, and only one is new.**

- **Login-flow abuse.** `state` flooding is a per-flow allocation an attacker can drive —
  bound it per client address and give rows a short TTL, swept by the ctx-joined goroutine
  pattern `pairing-abuse-protection-design.md` already mandates. Caching discovery and JWKS at
  startup matters so every `/login` hit cannot trigger an outbound fetch. **And the provider is
  lever's real throttle, not lever:** GitHub documents a per-app-per-user **10 sign-ins/hour**
  limit, and Google documents *"a new user authorization rate limit"* and *"a total new user
  cap"*, surfacing as `403: rate_limit_exceeded`. An open-registration product that trips
  Google's new-user limit is a Google problem with lever's UX attached.
- **Provisioning abuse — the one the premise change actually creates.** OWASP classifies bulk
  account creation as **OAT-019** and its Bot Management sheet says *"Rate limiting is the
  foundational control. Apply it at multiple keys, not just IP."* Does `users` join the
  `tsk_53979621` unbounded-growth problem? **No, with one caveat.** `pairing_codes` is
  *inherently* ephemeral — every row is minted to die. A `users` row is created once per human
  per identity, so re-login is an upsert-no-op; under *benign* open registration the table is
  bounded by "number of strangers who ever existed", the same kind of bound `devices` has. The
  caveat: under *adversarial* registration that bound is attacker-chosen, because every Google
  account is free. **That is a rate-limit problem at the login-initiation route, not a sweeper
  problem.** Possibly a `created_at` index for a "signups per hour" anomaly query — and
  `0002_users_and_owner.sql:78-80` already sets the rule for when to add one.
- **Enumeration.** lever's own convention already answers it: `errDeviceNotRevocable`
  deliberately collapses "unknown or already revoked" (`store_pairing.go:329-334`) and the
  claim route collapses expired/unlabelled/never-inserted into one 410
  (`claim_budget.go:37-39`). The login analogue: a callback for a subject lever has never seen
  must be **indistinguishable** from one that fails validation — same status, same body, same
  timing envelope — because "provision vs reject" is precisely the distinction an enumerator
  wants. OWASP's Authentication Cheat Sheet and WSTG §4 back it; **there is no RFC here**, and
  the report says so plainly.

**The redirect-URI allowlist collapses to a constant.** For a server serving its own website
there is no per-client registration table — lever is simultaneously the RP and the origin of
the redirect target. The surveyed spread supports one answer: dex compares with
`reflect.DeepEqual`, argo-cd does scheme+host equality plus a CRLF guard, oauth2-proxy uses a
config-file domain list *and its suffix matching shipped CVE-2021-21291*, and authentik is the
anti-example (regex-by-default, then CVE-2024-52289, fixed by a breaking migration to explicit
`strict`/`regex` modes — its current docs say *"Strict matching is what you want almost
always"*). **Exact match against its own URL, compared as a string, is the whole answer.**

**On rate limiting the callback: nobody does, and that is the finding.** Every surveyed source
puts the limit on **initiation** and the *correctness* burden on the callback — TanStack's auth
primitives describe one-time `state` plus a short-lived signed cookie and mention rate
limiting one section later, about *password* endpoints (*"a login endpoint without rate
limiting is a credential-stuffing target"*). GitHub's own model limits sign-ins, i.e. flow
*entry*. The draft that updates RFC 9700 states the callback duty as binding + validation, not
throttling. So the shape that follows is:

1. **Budget on `GET /auth/login` (initiation)** — the route that allocates the state row and
   can trigger provider traffic. The claim budget's numbers (burst 5 / 2m) are sized for
   256-bit codes; a human re-trying a botched login needs more headroom, so the numbers are
   lever's risk decision again.
2. **The callback gets no per-address budget** but gets one-time session-bound `state`, a
   bounded TTL'd state table swept by the existing pattern, and a fixed-vocabulary audit record
   like `claimRejected` — oauth2-proxy's GHSA-hhqp-vx7f-5c6m (callback error path dumping full
   requests *with credentials* into logs) is the cautionary case, and it corroborates lever's
   existing "log `URL.Path`, never `RequestURI`" rule as load-bearing rather than stylistic.
3. **Do not design as if the provider's limits protect lever's database.** They sit behind
   lever as a backstop lever does not control.

---

### F6. The website inside the API backend

(`docs/research/website-inside-the-api-backend.md`)

**`html/template` gives contextual auto-escaping, typed trusted strings, and
`template.ParseFS` straight off an `embed.FS`** — the mechanism lever already relies on for
migrations (`migrations/runner.go:28`). It gives **no layout system**; `{{define}}` /
`{{template}}` / `{{block}}` are the whole vocabulary and every repo hand-rolls base+block.
Two documented footguns: parsing all pages into one tree lets same-named `content` blocks
silently overwrite each other (the fix is one `ParseFS(base, page)` per page), and pattern
order matters when names collide.

**The closest analogue in the wild is `tailscale/golink`** — chi + stdlib templates + embed, a
small multi-page site: `tmpl/base.html` plus one file per page, one
`//go:embed static tmpl/*.html`, and `template.New(files[0]).ParseFS(fs, "tmpl/base.html",
"tmpl/<page>.html")` — layout first, page second, one Template per page. `go-shiori/shiori`
takes the other shape: HTML in `internal/view` with its own embed, a render seam in
`internal/http/templates`, handlers in `internal/webserver` — **API and HTML in separate
packages**.

**CSRF has a zero-dependency answer: `http.CrossOriginProtection`, verified present in the
toolchain that builds this tree** (Go 1.25+; lever is on `go 1.27.4`, and the local toolchain
reports `go1.27.5`). It rejects non-safe methods when `Sec-Fetch-Site` says cross-origin, falls
back to comparing `Origin` against `Host`, and allows requests carrying neither header. OWASP's
cheat sheet now names it as the built-in option. The caveat is real and documented by someone
else's revert: **golink replaced `xsrftoken` with `Sec-Fetch-Site` validation in April 2025 and
reverted nine days later** — *"Sec-Fetch-Site headers are not sent over plaintext HTTP making
this unsuitable for non-TLS deployments."* Fetch Metadata is only sent to potentially
trustworthy URLs. So: over HTTPS, stdlib CSRF protection is sufficient and costs nothing; over
plain HTTP, the `Origin`-vs-`Host` leg partially covers it but fails open on old browsers, and
a real token is the honest answer.

Real Go services use both: gorilla/csrf (HMAC double-submit, per-request masked), coder
(`nosurf` **plus** `SameSite=Lax` together), pomerium (a csrf fork with explicit
`UnsafePaths` for OAuth callbacks that RFC 6749 §10.12 forces to GET), mokey
(`x/net/xsrftoken`), caddy (hand-rolled `Origin` allowlist). **`golang.org/x/csrf` does not
exist** — verified 404 — and `x/net/xsrftoken` is legacy (SHA-1-based).

**Forms vs JSON is a real collision, not a preference.** lever's contract is emphatic:
`respond.go` — *"every route — the 404 and the 405 included — answers in JSON so a client can
parse any response without sniffing"*; `routes.go` — *"JSON, because this is a JSON API."* A
browser hitting a mistyped path renders `{"error":"route not found"}` as page text, and the
`recoverer` answers a panicking page with a JSON 500. Both are real and both are baked into
the current contract. The middle path with precedent is plain form POST + PRG redirect, with
the handler branching on `Accept` or `HX-Request` when the same endpoint must also serve JSON
(troglobit/go-templates does exactly this).

**Security headers are a small hand-rolled job**, matching lever's existing style (`requestID`
is already read-set-next). One trap: `unrolled/secure` advertises
`X-XSS-Protection: 1; mode=block`, which is **deprecated and counter-indicated** — Chrome
removed the XSS auditor in v78, and MDN marks the header deprecated. Also verified:
`chimw.Compress(5, "application/json")` has an explicit type list that overrides chi's
defaults, **so HTML responses will not be compressed** until that list is widened.

**The file-size rule does not force anything, and the real question is package placement.**
Measured in-tree: `internal/server` is 23 files / 5 373 lines, largest production file 305,
and *nothing in the tree is over 600 today*. The website is roughly 7–10 new Go files under
300 lines each plus ~5 template files. But putting HTML handlers in `internal/server` grows
the package whose `respond.go` doc says its *"contract is one Content-Type for every route"* —
mixing two response contracts inside the package that owns the JSON-only claim. shiori's shape
(separate package, mounted by the composition root) keeps that claim intact and fits
`ARCHITECTURE.md`'s one-way graph without inventing a seam.

---

### F7. Proxy trust — the `#12` dependency, and it is smaller than `#12`

(`docs/research/proxy-trust-and-login-threat-model.md`)

**What the tree does today, verified from chi's source.** `chimw.RealIP` sits unconditionally
in the global chain (`middleware.go:66`) and trusts **three** headers in this precedence:
`True-Client-IP` → `X-Real-IP` → **leftmost** `X-Forwarded-For`. It mutates `r.RemoteAddr` with
no trust check. chi v5.5.0 — also in the local module cache — marks `RealIP`
**Deprecated**: *"vulnerable to IP spoofing — it mutates `r.RemoteAddr` to the leftmost
`X-Forwarded-For` value, or to True-Client-IP / X-Real-IP whether or not your infrastructure
actually sets them."* The advisory is GHSA-3fxj-6jh8-hvhx (chi `>=5.2.1, <5.3.0`, CVSS 6.9),
whose stated impact names *"Rate Limiting Evasion: Circumventing rate limiters that use
`RemoteAddr` as a key."*

**Why it is worse here than on the claim route, in one line from the report:** *on the claim
route a spoofed client address costs the attacker their own rate bound; on the login route it
costs lever its rate bound, its audit trail, and — if this card adds it — a defence the card
will believe it has.* The attacker's cost is identical either way: one header. Open
registration means there is no account to lose.

Two structural points worth keeping:

- **`state` must bind via cookie, never via client address.** A well-built OIDC implementation
  does not bind `state` to IP. Many hand-rolled ones add address matching as defence in depth,
  and the report flags that explicitly as a **trap for this card**: the check is void against a
  renamer, and its *presence* invites false confidence. The correct binding is the one lever
  already has — an HttpOnly cookie the rename cannot reach.
- **The redirect-URI check is *not* address-keyed** and a renamer does not weaken it. Flagged
  so nobody assumes address-keyed anything near the callback.
- An amplification the prior docs did not spell out: leftmost-XFF means renaming costs *less*
  than rotating — an attacker can rotate on every request and the limiter never sees two
  requests from the same key twice. `ratelimit.Memory`'s ~112 B/entry sizing is computed for a
  realistic address population, not one entry per request.

**The rule the authorities converge on:** trust only headers from a **configured peer list**,
walk `X-Forwarded-For` right-to-left, skip trusted peers, take the first untrusted address; if
the TCP peer is not in the list, **ignore all headers** and use the peer. nginx
(`set_real_ip_from` + `real_ip_recursive`), Caddy (`trusted_proxies`), Traefik
(`forwardedHeaders.trustedIPs`) and chi v5.5.0's `ClientIPFromXFF` — which its own comment says
*"mirrors nginx, Apache, and Caddy"* — all state it. **There is no authority anywhere for
"trust the leftmost" or "trust any peer"** except Traefik's explicitly-labelled `insecure`
escape hatch and gin's disclaimed trust-all mode. "Rightmost N" is the degenerate case and
weaker, because N is a guess about topology.

**RFC 7239 is dead.** Adopted June 2014 as *the* normative replacement for `X-Forwarded-*`, it
has no live update draft, Traefik's docs state it passes `Forwarded` through **unprocessed and
untrusted**, chi's replacement reads `X-Forwarded-*` only, and the one significant production
consumer found is zitadel — notable precisely because it is the exception. Plan on
`X-Forwarded-For` + peer list; parse `Forwarded` as a secondary signal at most.

**Two corrections to the brief's own citations, recorded rather than silently dropped:**
`liil/go-trusted-proxy` **does not exist** (pkg.go.dev and GitHub API both 404), and Go's
`net/http` genuinely has no trusted-proxy concept — golang/go#51493 is still open.

**The minimal change, as a candidate for `#12`'s plan:**

- `config.go` — `LEVER_TRUSTED_PROXIES`, a comma-separated CIDR list, **default unset ⇒ trust
  nothing ⇒ the client address is the TCP peer**, which is exactly how `CONTEXT.md:26-27`
  already defines it. Validate with `netip.ParsePrefix` at load time and return the existing
  typed `*Error` — where chi v5.5.0's "panics at startup" behaviour must become a config error,
  because lever's boot contract forbids panics.
- `middleware.go` — replace `chimw.RealIP` with a lever-owned resolver: peer in the list ⇒
  right-to-left XFF walk; peer not in the list ⇒ ignore all headers. Resolved address into the
  request **context**; no peer list configured ⇒ pass-through, so boot-with-no-config and
  `/healthz 200` are untouched.
- Consumers repointed in the same commit: `claim_budget.go:89` and `:167`, and
  `middleware.go:146`. **`internal/ratelimit` needs no change** — its `Allow(ctx, key, now)`
  seam already takes the key as an opaque string, which is exactly right.
- Dependency shape: bump chi to v5.5.0+ and use `ClientIPFromXFF`/`GetClientIP` (upstream
  maintained, and it is the advisory's own fix path at 5.3.0), or keep v5.2.3 and write the
  ~40-line resolver. A `#12` decision; the bump is preferred if clean.

**Ordering: it lands before, and only conditionally with, this card.** The dependency is
one-directional — `#12`'s minimal change ≤ this card — and it does **not** depend on the full
`#12` topology (PROXY protocol, unix socket, TLS termination are later `#12` work; the peer
check works identically whether the proxy is remote-TCP or a same-box socket). The condition:
**if this card ships an address-keyed login limiter, that limiter must not ship before the
resolver**, or it ships a control F7's table says is void. The card's `state` and redirect-URI
controls do not depend on it at all.

> **Closed by ADR 0004 (2026-12-12).** This sentence lists "TLS termination" among the later
> `#12` work. It is not later work and never became work: ADR 0004 **rejects** in-process TLS
> outright — no `TLSConfig`, no cert files, no ACME client, no HSTS and no HTTP→HTTPS redirect —
> because a reverse proxy the operator runs terminates public TLS and lever never does. What did
> ship from `#12` is the part this paragraph actually depends on: `internal/server/clientip.go`
> plus the `LEVER_TRUSTED_PROXIES` list, so the peer check works as predicted.

**Five things already wrong in the tree because of this**, worst first: (1) the limiter key is
header-resettable — documented, not new; (2) the **global request logger's `"remote"` field
records an attacker-chosen value with no disclosure comment**, while the claim record at
`claim_budget.go:164-166` explicitly warns about the same value — an inconsistency in
disclosure; (3) `README.md:141` lists the headers in the **reverse** of the code's precedence
and under-states that `True-Client-IP` is trusted *first* and stripped by nobody by default;
(4) `ratelimit.Memory`'s sizing comment is silent about the rename amplification; (5)
`RemoteAddr`'s shape split (bare IP for header-resolved, `IP:port` for TCP-peer) is a latent
trap for any future `SplitHostPort` consumer. And `CONTEXT.md:24-31` defines client address as
one *"a trusted proxy resolved"* — aspirational today, since there is no trusted-proxy concept
in lever. That is fine for a glossary, but the card that makes it true is `tsk_bdee67d5`.

> **Closed by ADR 0004 (2026-12-12).** `tsk_bdee67d5` landed. `CONTEXT.md`'s "trusted proxy
> resolved" is now executable code rather than an aspiration: `internal/server/clientip.go`
> resolves the client address behind the `LEVER_TRUSTED_PROXIES` CIDR list, and the answer
> rides on the request context (`ClientIPFrom`), never written back to `r.RemoteAddr`. The
> other half of that card shipped the opposite of what this paragraph assumes — lever never
> terminates TLS, and that is a **decision, not a deferral**: a reverse proxy the operator runs
> terminates public TLS, with no `TLSConfig`, no cert files and no ACME client.

`/healthz` is unaffected in every case: not keyed on the address, no limiter, pinned by
`TestHealthzIsNeverRateLimited`. The spoofable resolution cannot make the probe lie about
liveness — only about *who* knocked.

---

## What the card will invalidate

`ARCHITECTURE.md:165` — *"Nothing here claims to be implemented that is not"* — cuts both ways.
Six existing statements become false the moment this card lands, and retiring them is part of
the change, not a follow-up:

1. **`handlers_seams.go:23-28`** justifies the mint 501 with *"no route in lever is
   authenticated, and the only credential that exists is a device token — circular for the
   first device."* A human front door **is** "something authenticated."
2. **`ARCHITECTURE.md:166-169`** gives the sharper reason — *"no writer for `users` and no OIDC
   yet"* — and this card breaks both halves.
3. **ADR 0001, twice.** *"The website, OIDC and signup are out of scope"* (`:46-48`) and — the
   sharper one — *"the device token remains the only credential lever itself verifies"*
   (`:17-19`). An OIDC login means lever verifies a second credential class. ADR 0001's
   `superseded-by` is deliberately empty, so this card must be phrased as **provisioning and
   ownership authentication**, or it silently amends an accepted ADR with no amendment record.
   **And the owner's "lever serves its own website" decision contradicts ADR 0001's
   "the website … is a separate product from this backend" directly** — that needs recording.
4. **`claim_budget.go:141-143`** asserts *"No user_id either: it is `""` (ADR 0001) … No
   counter field: OWASP's records key on an account, and there is none."* Post-card, claimed
   codes may carry a real user id. The premise needs a sentence.
5. **Five places call the claim route "lever's only unauthenticated route"** —
   `ARCHITECTURE.md:194-198`, `limiter.go:1-2`, `claim_budget.go:87`, `server.go:73-74`. A
   login endpoint is definitionally unauthenticated pre-session. A grep-able claim to sweep.
6. **ADR 0002's expiry argument leans on the seam staying shut:** *"no renewal path exists:
   `POST /v1/pairing/code` is still the 501 seam … and `users` has no writer — so every expiry
   option ships a lockout with no exit."* This card removes both premises. The **decision**
   (no expiry) does not need revisiting — it was reversible and multi-causal, resting also on
   the missing root secret and the deployment shape — but a reader checking the argument later
   will find its load-bearing facts deleted, so the card should note that the decision stands
   on the remaining grounds.

Plus the naming prerequisite from F1: `CONTEXT.md` gains a **human session** entry with its own
Avoid list before any identifier is chosen.

---

## Unresolved contradictions

1. **F8's asymmetry vs the empty-table finding.** Not a contradiction with F8's *evidence* —
   a contradiction with its *scope*. The argument was made for a foreign key on `devices` and
   generalised to a uniqueness key on a table with no rows and no readers. `0002_users_and_owner.sql:43-45`
   should be corrected when the issuer migration lands; until then a reader of that file draws
   the wrong conclusion from it.
2. **Shape A is not refuted on runtime cost.** At the DB level, "one column holding
   `issuer#sub`" and "one column holding a bare `sub`" are the same shape; the case against A
   in F3 is retrofit cost, spec-correctness and the separator-ambiguity class, not runtime. A
   reader who weights "never migrate again" over "match the spec's key" could rationally prefer
   A. The research does not think that weighting is right, but flags that the numbers do not
   settle it.
3. **Grafana's `(auth_module, auth_id)` index is non-unique.** F3's summary sentence "scopes
   the subject by issuer" implies enforcement; Grafana scopes the *lookup* only. Cited so the
   finding cannot be over-quoted.
4. **Smallest-deps vs safest, deliberately unresolved.** Hand-rolled stdlib wins on modules
   (zero, five repos shipped); a maintained library wins on the 2022–2024 CVE record. Both
   facts are verified and they pull opposite ways. The tiebreaker is whether lever will encode
   the allow-list, claims checks and rotation **as tests** — which is lever's own `go.mod`
   justification shape for `x/time`.
5. **`README.md:141` vs the code's header precedence.** Not a lie — a mis-ordering that invites
   a reader to think XFF dominates, when `True-Client-IP` is trusted first.
6. **`CONTEXT.md`'s client-address definition vs the shipped code.** Prescriptive vs
   descriptive. The glossary is right about what the term should mean and silent that the code
   does not honour it yet.

---

## Gaps

- **All six angle reports are on disk.** `docs/research/human-session-designs.md`,
  `oidc-library-dependency-footprint.md`, `oidc-subject-scoping.md`,
  `open-registration-login-threat-model.md`, `proxy-trust-and-login-threat-model.md` and
  `website-inside-the-api-backend.md`. Three angles returned their findings only in their own
  transcript on the first pass and were re-dispatched; the website angle's report was written
  from its transcript after the fact, so **F6's citations there are second-hand** — the primary
  sources (golink, shiori, the Go 1.25 `src/net/http/csrf.go` source, chi's `compress.go`) are
  named in that file and worth a direct check before anyone builds on them.
- **`users` emptiness in *deployed* instances is inferred from the tree, not observed.** No
  live database was inspected (`LEVER_DATABASE_URL` is unset by default). If an operator
  hand-seeded rows, F3's "free right now" degrades to the populated numbers — still survivable,
  different framing. **A one-line `SELECT count(*) FROM users` against any live instance
  settles it, and it is cheap enough to do before the migration is written.**
- **No wild cross-issuer collision case was found.** The report produces the spec's refusal to
  guarantee disjointness plus documented within-issuer recycling — not an occurrence.
- **Fresh PG measurements are single-run**, one machine, PG 16.16, warm cache. PG 14 (the floor)
  untested. `CREATE UNIQUE INDEX CONCURRENTLY` failure semantics (it leaves an `INVALID` index
  needing `DROP INDEX` before retry) are known upstream but were not exercised.
- **Pairwise `sub` was not costed.** If lever ever accepts pairwise providers, the same human
  gets different `sub`s per client *within one issuer label* and no `(issuer, sub)` key
  dedupes them. The fix is a link table (the Keycloak/GitLab shape) — a larger decision than
  this card.
- **GitHub user-ID immutability rests on third-party documentation**, not a GitHub commitment
  in official docs.
- **authentik's web layer, actual-budget's server and smallstep/certificates were not
  examined** for the session question. coder is the only design-1c precedent examined.
- **No quantified cost data for hand-rolled vs library cookies** — no CVE or incident
  statistics found. Negative result.
- **ASVS edition drift.** The cheat sheet now references v5.0 in places while v4 carries the
  `__Host-` L1 rule. Both cited; lever should pick one edition explicitly when it writes its
  own requirement.
- **No measurement of the rename amplification's memory ceiling** — an inference from entry
  size and sweeper interval. A test driving 10⁵ distinct XFF values through the real chain
  would make it a number; it belongs in `#12`'s card as a regression pin.
- **The redirect-URI, `state` and audit designs this research assumes do not exist yet.** F5
  and F7's attack tables are constructed from lever's *stated* shape, not from a design that
  ships. Treat them as a checklist to confirm or rebut.
- **HSTS emission policy for the no-peer-list case is a judgement call**, not a verified fact.
- **Two brief citations did not resolve:** `relab/oidc` (GitHub, pkg.go.dev and the module
  proxy all 404) and `openid-certifier/*` (the resolvable `openid-certification` org hosts
  conformance test tooling, not an RP dependency). No 2025–2026 lean-RP newcomer was found at
  either path; the strongest signals are libraries that *depend on* go-oidc rather than replace
  it.

---

## The decisions this puts to the owner

Four of these are the card's own open questions; the fifth is forced by the "lever serves the
website" decision and is not in the card's list.

1. **What is a human session?** Postgres session row / signed cookie / bearer-plus-table.
   Evidence in F2. Note the constraints that hold regardless: server-side-enforced expiry is
   mandatory, `SameSite` cannot be `Strict`, and regeneration at sign-in has a working
   precedent in gitea.
2. **Subject scoping.** `oidc_issuer` + `oidc_subject` with `UNIQUE (oidc_issuer,
   oidc_subject)` keyed on a **configured namespace label**, plus a non-keyed raw-`iss` audit
   column — or shape A, one concatenated column. Evidence in F3, including the `NOT VALID`
   impossibility and the ~5 ms empty-table retrofit. **This one must be settled before the
   migration is written**, because it is irreversible.
3. **OIDC library.** `go-oidc/v3` (+2 modules, breaks the defended three, still leaves `state`,
   PKCE and `nonce` to lever) or hand-rolled stdlib (zero modules, five repos shipped, and the
   checklist becomes lever's test burden). Evidence in F4. Package placement is not in doubt:
   a new `internal/oidc`, `auth` untouched.
4. **How many providers, and what the namespace label is.** Pluggable is decided; the label
   *policy* is not — one label per trust root, and two Authentik instances under one label
   collide.
5. **Where the website lives** — `internal/server` (strains the JSON-contract claim in
   `respond.go`) or a separate package mounted by `cmd/lever` (shiori's shape, fits the
   one-way graph). Evidence in F6.

**And one ordering decision that is not the owner's to make twice:** `#12`'s minimal
trusted-peer resolver lands **before or with** this card, and only if this card ships an
address-keyed login limiter. Evidence in F7.

**Next step:** these five decisions plus the ADR-0001 website contradiction are what planning
needs settled. The natural shape is one ADR for the session and scoping decisions (this card
produces at least one, per its own constraints) and a `specify` session started from this card
to turn the answers into a plan. Start planning from the scoping decision — it is the
irreversible one.