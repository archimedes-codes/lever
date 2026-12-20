---
status: current
last-verified: 2026-12-17
verified-by: local code research — 5 angles over the tree at a5612bb, plus 2 executable probes
re-verified: 2026-12-17 — a second grounding pass over `main` at `13a3b57` re-read the
  mint/claim/store surface, the migration census, the route table and every living and historical
  scope passage, and confirmed both executable probes' findings before this plan was written
task: tsk_5a56a60a-13c6-4e6a-b96d-965891bc8bb9
---

# A distinct device scope: the mint path cannot express one, and the lockout is narrower than the card says

Card #39 (`tsk_5a56a60a-13c6-4e6a-b96d-965891bc8bb9`). The question this answers is the one the
card asks: **can a minted pairing code carry a scope other than `lever:device`, and if so should
the `/v1/sync` routes be narrowed to it?**

The card is right about the shape of the change and wrong about the consequence that justifies
it. Both halves matter, and the second half changes what the card is for.

## Executive summary

Five facts, in the order they constrain the work.

1. **The mint path cannot express a scope, and the card's list of why is accurate.**
   `MintPairingCode` takes `(ctx, userID, deviceName)` and no scope parameter
   (`internal/auth/service.go:135`); `PairingStore.InsertPairingCode` takes none either
   (`internal/auth/pairing.go:402`); `store_pairing.go` hard-codes `defaultDeviceScope`
   (`internal/store/store_pairing.go:79`, bound at `:326-327`); `0005_devices_scope.sql:51` pins
   `DEFAULT 'lever:device'`; and `internal/cmd/mintpair/main.go` has no scope handling. Verified.

2. **The "403 every device in existence" argument is over-broad, and the over-broadness is the
   finding.** It is true of a **disjoint** scope and false of a **widened** one. Because
   `ScopeSet.Covers` is exact set membership (`internal/auth/scope.go:53-62`) and the call site
   asks `needed.Covers(device.Scope)` (`internal/auth/pairing.go:322`), a route requiring
   `{lever:device, lever:sync}` admits a device holding *either* value. Executed probe, at
   `a5612bb`:

   ```
   route requires {lever:device, lever:sync}:
     holds lever:device (every device today) -> admitted=true
     holds lever:sync only (disjoint)        -> admitted=true
     holds "lever:device lever:sync" (pair)  -> admitted=FALSE
   ```

3. **The third row is the real trap, and no document in this repo records it.** `Device.Scope` is
   a **single `string`** (`internal/auth/pairing.go:141-143`), read whole out of one column by one
   statement (`internal/store/store_device_lookup.go:84`), and **nothing in the tree ever splits
   it** — `grep -rn "strings.Fields\|strings.Split" internal/auth/` has no scope hit. A device
   therefore cannot hold two scopes, and the space-delimited pair that RFC 6749 §3.3's list
   semantics would have you write matches **nothing**. Card #39's Done-when — "at least one device
   in the tree holds it" — describes a device that is then locked out of every route it does not
   name.

4. **`TestDevicesScopeColumnIsAddedOnceAndNowhereElse` blocks the migration by design, and it
   trips twice.** Reproduced: a `pairing_codes.scope` column fails both the "exactly one file"
   assertion (`migrations_scope_test.go:173-177`) and the "not another table" assertion
   (`:161-166`), because `mentionsDevices` does not match inside `pairing_codes` (`_` is a word
   character). Worse: `scopeColumnDDL` runs over **raw file text with comments unstripped**, so a
   *prose* line quoting the declaration fails the census with no DDL at all — and this repo quotes
   DDL in prose as a house style.

5. **No scope value is validated anywhere, and no test asserts the post-claim one.** No `CHECK`
   constraint, no `ValidateScope`, no allowlist. And no test in the tree — unit or integration —
   reads `devices.scope` after a claim. `NOT NULL` does not close this: it admits `""`, and `""`
   covers nothing, so a claim that writes `""` produces a device that authenticates and is 403'd on
   every protected route, passing the entire test suite on the way.

**What follows.** The widening is cheap and additive at the *route* boundary, exactly as ADR 0012
claims — but that claim is verified only for `ScopeSet`, and unexamined for the single-string
column a device actually holds. Making "a device holds a scope narrower than `lever:device`" a real
state is a **two-change** problem, not the one the card describes. Whether to make it is the
decision this report hands forward.

## Findings

### Q1. What is the blast radius of a `scope` parameter on the mint path?

**The two methods have very different radii, and only one of them is an interface.**

| | `MintPairingCode` | `InsertPairingCode` |
|---|---|---|
| Declaration kind | **concrete method only** — no interface anywhere | **interface method** (`auth.PairingStore`) |
| Declarations to change | 1 | 1 interface + **9 implementations** |
| Production callers | **2** | **1** (from `MintPairingCode` itself) |

- `MintPairingCode`: `internal/auth/service.go:135`, doc block `:111-134`. Reached only through a
  concrete `*auth.PairingService` field. Two production callers:
  `internal/cmd/mintpair/main.go:117` (passes `""` for owner explicitly) and
  `cmd/lever/web.go:104`.
- `InsertPairingCode`: declared at `internal/auth/pairing.go:402`. **`*store.PG` satisfies
  `auth.PairingStore` structurally** — there is no `var _ auth.PairingStore = (*store.PG)(nil)`
  anywhere (`internal/store/store_pairing.go:15-23`, `internal/store/store.go:54`), so the compiler
  will not report `*PG` falling out of the interface; only the composition-root assertion does, and
  that one lives in a *test* file (`cmd/lever/pairing_test.go:44`).
- The nine implementations: `internal/store/store_pairing.go:200`, `cmd/lever/pairing.go:161`,
  `internal/auth/pairing_fake_store_test.go:101`, `cmd/lever/web_test.go:646`,
  `cmd/lever/pairing_test.go:641`, `cmd/lever/verifier_test.go:185`,
  `internal/server/auth_middleware_test.go:294`, `internal/server/devices_fake_store_test.go:136`,
  `internal/server/pairing_fake_store_test.go:57`. Four of the nine are `panic`/error stubs whose
  only job is to satisfy the interface.
- The website's mint form reaches the service through a *differently named* seam —
  `web.Minter.MintForUser` (`internal/web/device_lister.go:86-90`), adapted at `cmd/lever/web.go:103-105`.
  That seam is pinned in two places (`cmd/lever/web.go:174`, `cmd/lever/web_test.go:965`), so it
  cannot silently drift.

**The binding-argument-order hazard is real and gets worse, not better.** Both methods are documented
as having binding order precisely *because* every parameter after `ctx` is a string, so a reordering
would not fail to compile (`internal/auth/service.go:116-122`,
`internal/store/store_pairing.go:176-184`). An appended `scope string` multiplies that hazard:
`userID` ↔ `codeHash` stays undetectable, and a new `userID` ↔ `scope` swap is **undetectable
exactly when the scope is `""`** — indistinguishable from the tree's existing `""`-means-no-owner
state.

What bounds it, and what does not:

- `TestPairingStoreMethodShapesArePinned` (`internal/store/store_pairing_test.go:103-155`) pins
  arity and type by `reflect` and **fires on this change by design**. Its own caveat is the
  authoritative answer to the reorder question, at `:96-102`: *"reflect sees types, not parameter
  NAMES, so it cannot distinguish (userID, codeHash, deviceName) from (codeHash, userID,
  deviceName) … It catches arity and type drift only."*
- `TestInsertPairingCodeBindsUserIDFirst`
  (`internal/store/store_pairing_device_integration_test.go:165-215`) is the data-level proof — and
  it proves **its three** arguments. It says nothing about a fourth, and it needs live Postgres.
  Reusing it as evidence that a scope binds correctly would be a gap.
- **There is no shape pin on `MintPairingCode` or `Minter.MintForUser` anywhere.** `internal/web`
  has zero `reflect` usage.

**File sizes** (AGENTS.md puts the breakpoint at 600–800): nothing this change touches is over the
line. Two are effectively at the wire — `cmd/lever/web.go` at **561** (39 lines of headroom, and
this repo has split a file for fewer) and `internal/store/store_pairing.go` at **487**, whose header
already records that it crossed and was split. Note a live contradiction to flag rather than
resolve: `internal/auth/scope.go:8-9`, `internal/auth/user.go:9-11` and
`internal/auth/user_test.go:8` all describe `internal/auth/pairing.go` as being *past* the
tripwire, yet it measures **462**. The likely reading is that the judgement is about subject count
(AGENTS.md:89, "under 600 is not 'correct'"), not raw lines — and the two readings give different
answers, both citable.

### Q2. What does the migration collide with, and is the shape permanent?

**`pairing_codes` today has six columns and no scope**: `code_hash` (text PK), `device_name` (text
NOT NULL), `created_at`, `expires_at`, `consumed_at` (nullable), `user_id` (nullable FK)
(`0001_init.sql:47-53`, `0002_users_and_owner.sql:105-107`). No CHECK, no UNIQUE besides the PK,
one index.

**Both prose prohibitions scope to a *different table*, and neither is actually in the way:**

- `0005_devices_scope.sql:35-38` "NO pairing_scope COLUMN 'FOR THE FUTURE'" forbids a column on
  **`devices`**. It is a **handoff, not a barrier**: its third sentence says *"Per-code scope is the
  follow-up card's additive ALTER"* — and this card is that follow-up card. What it does impose is
  an argument burden (the "which query needs it" rule it quotes from `0002:116-118`).
- `0006_settings_sync.sql:126-134` "NO `scope` COLUMN, DELIBERATELY" forbids one on
  **`user_settings`**. Its load-bearing half for this card is `:130` — *"the word 'scope' stays
  ADR 0005's"* — which a per-code scope genuinely runs against, since it reuses the word for a
  different dimension.

**The blocker is a test.** `TestDevicesScopeColumnIsAddedOnceAndNowhereElse`
(`migrations_scope_test.go:151-178`) fails on **two** assertions, verified by reimplementing both
regexes and the statement walk-back:

1. `:173-177` — `adding` becomes two entries, so "exactly one file, and it is 0005" fails.
2. `:161-166` — for `ALTER TABLE pairing_codes ADD COLUMN … scope`, the recovered statement does not
   match `mentionsDevices`, because **`_` is a word character, so there is no boundary after
   `devices`** inside `pairing_codes`. Confirmed: the pattern matches `"the devices table"` and does
   **not** match `"0005_devices_scope.sql"`.

And a precision point that matters more than either assertion: **`scopeColumnDDL` runs over raw file
text with comments unstripped** (`migrations_scope_test.go:53`, verified against the package's own
`stripSQLComments`, which this file does *not* use). Executed probe:

```
plain ALTER on pairing_codes     scopeColumnDDL=true
prose line quoting the DDL       scopeColumnDDL=true
commented-out DDL                scopeColumnDDL=true
```

Given the repo's habit of quoting DDL in comments, **the new migration's own prose would fail the
census with no DDL in it at all.**

**Numbering: `0011` is free.** The runner regex is `^\d{4}_[a-z0-9_]+\.sql$` (`runner.go:34`) and
`TestMigrationNamePattern` explicitly accepts `0042_…`, so nothing bounds the number. Four count
pins break, all reading "want 10": `migrations_test.go:201`, `migrations_email_test.go:126`,
`migrations_queue_test.go:182`, `0010_control_commands_test.go:161` — and three newest-file pins
break with them. `migrations_queue_test.go:160-163` warns these are **not greppable**: "there is no
test named for the count and no constant for it, the two integer literals are the whole pin."
`0011` also collides in name with `docs/decisions/0011-*.md` — separate namespaces, no test fails,
but readers cross-reference both.

**The shape is permanent**, by four mechanisms: `Down()` returns `DownUnsupported` with no body
(`runner.go:268-270`); nothing anywhere deletes a `schema_migrations` row; `Pending()` keys on
**name alone**, so editing an applied file changes nothing on any deployed database
(`runner.go:129-145`); and `Up()` runs on every boot, which is why the duplicate-column case is a
**42701 boot failure** rather than a style violation. The forward-fix rule is quoted verbatim in
`0008_users_email.sql:110-112` and pinned twice.

### Q3. How would a per-code scope reach the device row, and what breaks on the way?

**The claim transaction has exactly two injection points.** `claimSQL` carries no RETURNING clause
deliberately (`store_pairing.go:87-90`) and `claimStateSQL` is on the failure path only, so a scope
must travel through `claimedCodeSQL` (`:100`) into `deviceSQL` (`:128-130`).

**It must be COPIED, not generated or held constant** — and the argument is the code's own:

- `device_name` and `user_id` are already **copied**: minted onto the code by `insertCodeSQL`, read
  back by `claimedCodeSQL` (`SELECT device_name, COALESCE(user_id, '')`), written onto the device by
  `deviceSQL`'s `$1`/`$2`. The intent is stated three times
  (`store_pairing.go:97-99`, `0002_users_and_owner.sql:101-104`, `auth/service.go:170-172`).
- Generation is unavailable: nothing in the transaction could *produce* a scope. It is a policy
  input from the trusted caller, and the code row is the only trusted-caller channel into a claim.
- `defaultDeviceScope`'s stated justification is precisely that the code **cannot** express a scope
  (`auth/scope.go:29-31`). Once it can, the constant's premise evaporates and the value has one
  source of truth.

**The placeholder numbering, which the code spends a paragraph on.** `gen_random_uuid()::text`
occupies the first `VALUES` slot and is *not* a parameter, so the first **bound** parameter is `$1`
and a renumbered-to-`$2` statement fails with **SQLSTATE 42P18** (`store_pairing.go:117-127`). A
fifth parameter must be **`$5`, appended** — appending is the one change that cannot renumber
anything.

| Misnumbering | Failure | Caught without a database? |
|---|---|---|
| Renumbered to start at `$2` | 42P18, every claim fails | yes — AST walk |
| A gap (`$1,$2,$3,$5`) | 42P18 on the skipped number | yes — AST walk |
| Correct `$5`, Go call keeps 4 args | pgx "expected N arguments" | **no — runtime only** |
| `$5` bound but value is `""` | **nothing** | **no — silent** |

The AST walk is `TestStoreStatementsUseContiguousPlaceholders`
(`internal/store/store_sql_placeholders_test.go:79-110`), a `go/parser` walk over the package's own
`.go` files needing no database. Its stated blind spot at `:50-54` is the argument-count row above:
"a wrong count fails loudly on the first execution — whereas a GAP fails in a way a green test suite
happily hides."

**A test forbids the correct edit.** `TestDeviceSQLBindsFourParameters`
(`internal/store/store_device_lookup_test.go:35-60`) pins the literal `"VALUES (gen_random_uuid()::text,
$1, $2, $3, $4)"` and asserts explicitly `if strings.Contains(deviceSQL, "$5") { t.Errorf(...) }`
(`:56-59`). It reddens by design and must be widened in the same commit — which is the point of it.
`claimedCodeSQL`'s projection, by contrast, is **pinned by nothing**; only pgx's runtime Scan-arity
error guards it.

**The third way to be born scope-less.** `NOT NULL` on a `text` column admits `""`, and three routes
lead there silently: a mint that passes `""` (one string away from `mintpair`'s existing `""`-for-
owner); `COALESCE(scope, '')` in `claimedCodeSQL` converting "no scope" into the empty string; and
`toNullableText` applied by reflex. The tree already knows the consequence, in a *fake*:
`internal/auth/pairing_fake_store_test.go:147-152` — *"an empty scope covers nothing, so the
middleware would 403 a device the test believes it just claimed."* Compare the two existing columns,
both of which are protected against their own failure mode and a scope is not:

| Column | Empty/absent protection |
|---|---|
| `device_name` | `NOT NULL` **and** `sanitizeDeviceName` rejects empty (`auth/service.go:104-108`) |
| `user_id` | `""` *is* the documented meaning; `toNullableText` maps it to `NULL` |
| `scope` | `NOT NULL` only. No sanitizer, no validator, no CHECK |

### Q4. Is a narrower scope semantically safe, and what do others do?

**`Covers` is exact, case-sensitive equality with no prefix, wildcard or trimming**
(`internal/auth/scope.go:45-62`), pinned in both directions by `scope_test.go:44-49`. Cumulativity
lives in the *list*, never in the *match* — so no implication rule can rescue a disjoint scope.

**The route side is a set; the credential side is not.** `ScopeSet` is a `[]string` whose `String()`
joins with spaces, because it renders a `WWW-Authenticate` attribute. `device.Scope` is one `string`
compared as one `string`. So RFC 6749 §3.3's "list of space-delimited, case-sensitive strings" is
honoured on the requirement side and **cannot be represented on the credential side**. Executed
probe (above) shows the consequence: the pair spelling matches nothing.

**Verdict on the two shapes the question poses:**

- **Disjoint** (`lever:sync` alone on the sync routes) — **fatal**, and this is the lockout four
  ADRs and `docs/api-v1.md:188-205` describe. Pinned as a real 403 case at
  `internal/auth/pairing_test.go:217-227`.
- **Widened set** (`{lever:device, lever:sync}`) — **works today with zero code change**, because
  `Covers` is already set membership and `scope_test.go:40` pins the multi-member case. This is the
  shape the records call "an additive entry" (`0012:236`, `api-v1.md:210-212`).
- **Cumulative** (a device holding both) — needs **two changes**, not one: the claim to store a list
  *and* `Covers` to split its argument. **No document in the tree proposes this, and no test would
  catch it as missing.**

**External precedent agrees with lever's check side and locates the divergence precisely.** Every
provider surveyed matches an endpoint's declared requirement against the credential's *stored list*
by exact membership, and none does prefix, wildcard or trimming: GitHub
(`X-OAuth-Scopes` vs `X-Accepted-OAuth-Scopes`, with cumulativity resolved at *issuance* by
normalising a known hierarchy — "requesting `user,gist,user:email` will result in a token with `user`
and `gist` scopes only"); GitLab deploy tokens (a seven-value closed enum, endpoint prerequisites
demanding *both* scopes); Cloudflare (flat enumerated permissions across policies); Stripe
(per-resource `{None, Read, Write}`, with one narrow rule — write implies read *within a resource*);
Auth0 (granted = requested ∩ ceiling, stored flat, checked exactly). **None re-derives implication at
check time.** lever's exact-equality `Covers` is therefore the correct and standard check; what
diverges from RFC 6749 §3.3 is that lever cannot *hold* the list the RFC's ABNF admits.

**Nothing validates a scope value, in SQL or in Go.** No `CHECK` on `devices.scope`
(`0005_devices_scope.sql:50-51` is the whole DDL). The schema's only `CHECK` is
`notification_queue.status` (`0009:360`), and `0009:154-167` argues *against* a `CHECK` on
`kind` precisely because a growing enum would make it "a SECOND place to update when a THIRD KIND
LANDS" — an argument that lands harder on scope than on `kind`, since ADR 0005 already names three
future members. The only enforcement is three byte-identical spellings, each pinned
(`auth/scope_test.go:19-26`, `store_device_lookup_test.go:103-107`,
`migrations_scope_test.go:313-338`).

### Q5. What would narrowing the `/v1/sync` routes touch?

**Five handlers behind three patterns — confirmed, and the trap is real.** `routeSync`
(`internal/server/routes.go:375-389`) registers exactly five leaves, all flat:

| Method | Pattern | Handler |
|---|---|---|
| POST | `/v1/sync/records` | `handlePushSyncRecords` (`handlers_sync.go:273`) |
| GET | `/v1/sync/records` | `handlePullSyncRecords` (`handlers_sync.go:349`) |
| GET | `/v1/sync/manifest` | `handleSyncManifest` (`handlers_sync.go:421`) |
| GET | `/v1/sync/vault` | `handleGetVault` (`handlers_sync_vault.go:184`) |
| PUT | `/v1/sync/vault` | `handlePutVault` (`handlers_sync_vault.go:246`) |

The card's warning is correct and the file states the rule at
`internal/server/scope_resolver.go:46-60`: the key is a **pattern**, and per-method scope is an
`auth.ScopeResolver` contract change — *"Do not reach per-method scope by adding a second key that
differs only in a way Find never produces."*

**What fails on a value change versus a key change — the asymmetry that matters:**

| Change to `routeScopes` | Tests that fail |
|---|---|
| Value of a `/v1/sync*` entry changes | **NOTHING in `internal/server` fails.** No test asserts a sync scope value |
| A new key added | `TestUndeclaredRouteScopeTableHasNoWebEntries` fails unless its allowlist (`scope_resolver_test.go:551-555`) is edited too |

`TestEveryProtectedRouteHasADeclaredScope` (`:378-466`) checks **key presence only** (`:405`) and
never walks table→router, so an orphan key is invisible to it. `TestResolverResolvesEachProtectedRoute`
(`:46-83`) is the one test asserting a scope *value* — and its table (`:53-68`) has **no sync row**,
which also cannot be added cheaply: `resolveOn`'s fixture router registers only
devices/notifications/settings (`:597-613`).

This has a documentation consequence. `docs/api-v1.md:1765` claims the proof for "the three
`/v1/sync*` scope keys" is `scope_resolver_test.go` "(the pinned route list carrying all five
`POST`/`GET`/`PUT` sync rows)". That list pins **presence, not the scope** — the claim is stronger
than the test.

**The lockout's invisibility is confirmed in two independent ways.** (a) In `internal/auth`, the
*requirement* side of every middleware test is a literal, not `server.routeScopes` —
`pairing_test.go:277-280` defaults the resolver to `ScopeSet{ScopeDevice}`. (b) In `internal/server`,
every scope-supplying fake returns `auth.ScopeDevice` unconditionally, including
`sync_service_fake_store_test.go:219-230` behind all 25 router-driven sync tests, whose own doc says
why: *"a Device with an empty Scope answers 403 and no handler in this file would ever run."* So
neither direction is observable in CI: not narrowing-without-issuance, and not issuing-the-new-scope.

**The stale-comment debt is large and mechanical.** Eleven Go comment blocks assert "cannot be
issued" and name card #39 as the fix: `scope_resolver.go:90-99`, `:101-105`, `:115-123`,
`:150-161`, `:189-204`; `routes.go:368-374`; `handlers_sync.go:48-53`; `auth/scope.go:27-34`;
`auth/service.go:250-258`; `store_pairing.go:75-79`; `0005_devices_scope.sql:33-35`;
`auth/device_reader.go:84-89`. Six passages in `docs/api-v1.md` (`:188-205`, `:212-213`,
`:311-313`, `:1049-1051`, `:1638-1645`, `:1765`), eleven accepted-ADR passages that are **history
and must not be edited**, five `docs/research/*` files, and one living glossary term
(`CONTEXT.md:115-123`).

## Unresolved contradictions

1. **The lockout warning is stated more broadly than it holds.** Four ADRs and
   `docs/api-v1.md:188-205` say a second scope "would 403 every device in existence." Precisely: a
   *disjoint* value does; a *member of a widened set* does not. The warning is right about the shape
   the card proposed and wrong as a general claim. Both readings are citable; the report takes the
   narrow one because the probe settles it.
2. **"Widening costs nothing at the boundary" is verified for half the boundary.** `0005:97-98` and
   `0012:237-238` both claim it, citing `Covers`' exactness. True for `ScopeSet`; unexamined and
   false for the single-string `devices.scope` a device actually holds.
3. **ADR 0005's reopening condition has already fired — twice — and been answered twice.** The
   condition is "the first non-self-scoped protected route, or `devices` gaining its first row,
   whichever comes first" (`0005:197-203`). ADR 0006 (`:212-234`) and ADR 0012 (`:201-210`) both read
   the first half as **fired** on the owner/data sense, and both answered "reuse
   `{auth.ScopeDevice}`". `scope_resolver.go:80-90` argues the opposite on the device-sense reading,
   and `0006:217-229` deliberately leaves the disagreement standing. So the trigger is **spent, not
   open** — but its two senses still disagree in the tree.
4. **Two stale counts, unrelated to this card.** `ARCHITECTURE.md:313-320` says FOUR protected
   groups; `grep -c 'requireDeviceToken()' internal/server/routes.go` is **5**. And
   `internal/server/routes.go:372` cites "ADR 0005's Decision 12" — a heading that does not exist;
   0005's headings are `## Why this reopens ADR 0002`, `## Considered options`, `## Consequences`,
   `## Supersedes`. Decision 12 is ADR **0006**'s (`0006:151`), and 0012's Decision 3 is the control
   analogue.

## Gaps

1. **Whether `devices.scope` should become a list is undecided, and it is the question the whole
   card turns on.** Today it cannot hold two values and nothing says whether it should. This is a
   two-change problem (the claim stores a list; `Covers` splits its argument), not the one-change
   widening the card describes.
2. **Whether any deployment has ever paired a device is unverifiable from the tree.** No
   `LEVER_DATABASE_URL`, no `psql`, no runbook, no deployment note. The repo names this itself and
   calls it "the one fact worth confirming before acting"
   (`docs/research/adr0002-reopening-deferral-re-scored.md:618-624`), and
   `internal/cmd/mintpair` exists specifically to mint an ownerless code by hand. The second half of
   ADR 0005's condition — and therefore the additive-`ALTER` window — can only be confirmed by
   someone with the database. **This is the one fact worth obtaining before any implementation
   starts.**
3. **No test asserts `devices.scope` after a claim.** The single largest hole on the path, and the
   one a per-code scope walks straight into. A claim writing `""` passes the unit suite *and* the
   integration suite.
4. **No regression pin exists to update for a narrowed scope.** `scope_resolver_test.go`'s value
   table has no sync row and its fixture router cannot host one without a change. If the card wants
   "a `lever:sync` device is admitted / a `lever:device` device is refused", both must be written.
5. **The semantic question has never been argued.** ADR 0007 records at `:626-628` that its design
   "never considered a narrower scope for these routes" — the fork arrived from ADR 0005's
   issuance-side constraint. So *what `lever:sync` should mean*, and whether a sync device is also a
   device, is open in every record.
6. **Not verified at runtime.** No build or integration test was run (no Postgres in this
   environment). The 42P18 and 42701 behaviours are the repo's own measured accounts, not
   re-derivations. The two probe results above *were* executed, at `a5612bb`, with the default
   suite green.

## Next step

**Do not plan this card yet — it holds one owner decision and one external fact.**

Plan the migration in a session started from this card, and open with the decision rather than the
migration: **is a device holding a scope narrower than `lever:device` a real state lever wants to be
able to express?** If yes, the work is two changes (a list-valued `devices.scope` plus a splitting
`Covers`), the card's Done-when is insufficient as written, and an ADR is warranted — `0014` is the
next number, and it must contradict-forward eleven accepted-ADR passages rather than rewrite them.
If no — if the goal is only that a minted code *can* name a scope while every route keeps accepting
`lever:device` — then the change is the one the card describes, and the route-narrowing half should
be dropped rather than deferred, because it is the half that carries the lockout.

Either way, obtain fact (2) first: **confirm no device has ever paired.** The entire additive
argument, in ADR 0005, `0005_devices_scope.sql:5-11` and this card, rests on a window the tree cannot
verify and a hand tool exists to close.

## Evidence

**Verified facts** — read directly at `a5612bb` in worktree `feature/39-distinct-device-scope`:
`internal/auth/{scope.go,pairing.go,service.go,scope_test.go,pairing_test.go,pairing_fake_store_test.go,user.go,device_reader.go}`;
`internal/store/{store_pairing.go,store_device_lookup.go,store_devices.go,store_sql_placeholders_test.go,store_pairing_test.go,store_device_lookup_test.go,store_pairing_device_integration_test.go}`;
`internal/store/migrations/{0001_init.sql,0002_users_and_owner.sql,0005_devices_scope.sql,0006_settings_sync.sql,0009_notification_queue.sql,runner.go,migrations_scope_test.go,migrations_test.go,migrations_content_test.go,migrations_email_test.go,migrations_queue_test.go,0010_control_commands_test.go}`;
`internal/server/{scope_resolver.go,scope_resolver_test.go,routes.go,handlers_sync.go,handlers_sync_vault.go,sync_service_fake_store_test.go}`;
`internal/web/{device_lister.go,handlers_mint.go}`; `internal/cmd/mintpair/main.go`;
`cmd/lever/{web.go,pairing.go,pairing_test.go}`; `docs/api-v1.md`;
`docs/decisions/{0002,0005,0006,0007,0012}-*.md`; `CONTEXT.md`; `ARCHITECTURE.md`; `AGENTS.md`;
`docs/research/adr0002-reopening-deferral-re-scored.md`.

**Executed probes** (both run at `a5612bb`, default suite green before and after; probe files
removed): a `ScopeSet.Covers` table over three held-value shapes, and a regex reproduction of
`scopeColumnDDL`/`mentionsDevices` over three migration-text variants including prose and
commented-out DDL.

**External sources:** RFC 6749 §3.3 — <https://datatracker.ietf.org/doc/html/rfc6749>;
OAuth 2.1 draft-18 — <https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18>;
RFC 6750 §3.1 — <https://www.rfc-editor.org/rfc/rfc6750.html>;
GitHub OAuth-app scopes incl. "Normalized scopes" — <https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps>;
GitHub fine-grained PAT permissions — <https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens>;
Cloudflare token permissions — <https://developers.cloudflare.com/fundamentals/api/get-started/create-token/>;
GitLab deploy tokens — <https://docs.gitlab.com/user/project/deploy_tokens/>;
Stripe restricted API keys — <https://docs.stripe.com/keys/restricted-api-keys>;
Auth0 API scopes — <https://auth0.com/docs/get-started/apis/scopes/api-scopes>;
Clerk M2M tokens — <https://clerk.com/docs/guides/development/machine-auth/m2m-tokens>.

**Credibility note, and one correction to an existing record:** Clerk is cited inside this repo as
M2M *scope* precedent (`0005:72-75`, `0005_devices_scope.sql:11-15`). Its retrofit sentence is
verbatim correct, but Clerk's "scopes" are a **communication graph** — which machine may talk to
which — and its token `scopes` field holds a subject id, not a permission set. The citation supports
"granted at issuance, exact, closed" and does **not** support "a vendor describing a machine
credential structurally like lever's" in the permission sense. RFC 8693's intersection rule is
secondary-sourced here and was not primary-verified.