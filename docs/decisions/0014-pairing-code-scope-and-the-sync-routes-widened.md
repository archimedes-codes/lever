---
status: accepted
date: 2026-12-17
amended:
superseded-by:
---

# A minted pairing code can carry a scope, and the sync routes widen to accept it rather than narrow to it

**The evidence base is `docs/research/device-scope-mint-path.md`**, which read the mint/claim/store
surface, the migration census, the route table and every living and historical scope passage in the
tree, and ran two executable probes. This record is 0014: ADRs run 0004…0013 in the tree, 0014 was
free at `13a3b57`, and no existing ADR is renumbered or retitled by this one. **No accepted ADR is
edited** — `0005-device-token-scope.md:84-86` states the rule this record follows ("Neither file is
edited — an accepted ADR is history"), and the ten passages below are named and contradicted
FORWARD rather than amended in place, which is the addendum convention `0002:141` and `0006:430`
already set.

**Card:** #39 (`tsk_5a56a60a-13c6-4e6a-b96d-965891bc8bb9`).

## The decision

**The mint path gains a `scope` parameter, and the sync routes widen to accept what it can mint.**
Five pieces, and the fifth is the one the card is about:

1. `auth.PairingService.MintPairingCode` takes a `scope string` as its LAST parameter. `""` means
   "the default" and the mint substitutes `auth.ScopeDevice` for it before the value reaches the
   store, exactly as `sanitizeDeviceName` maps a blank name to an error. A device is never born
   scope-less.
2. `pairing_codes` gains a `scope` column — `0011_pairing_code_scope.sql`,
   `NOT NULL DEFAULT 'lever:device'` — and `auth.PairingStore.InsertPairingCode` takes the scope too.
   Its signature is `(ctx context.Context, userID, codeHash, deviceName, scope string, expiresAt time.Time)`, so
   `scope` precedes `expiresAt`; the store's `Exec` arguments separately follow the SQL column order
   `(user_id, code_hash, device_name, expires_at, scope)`.
3. **The claim COPIES the code's scope; it does not generate one.** `device_name` and `user_id` are
   already copied the same way, and the intent is stated three times
   (`internal/store/store_pairing.go`'s claim comment, `0002_users_and_owner.sql`'s ownership
   paragraph and `internal/auth/service.go`'s mint doc). Nothing inside the claim's transaction could
   *produce* a scope: it is a policy input from the trusted caller, and the code row is the only
   trusted-caller channel into a claim. `defaultDeviceScope`'s stated justification
   (`internal/auth/scope.go`'s `ScopeDevice` doc, before this card) was precisely that the code
   cannot express one; once it can, **the constant stops being load-bearing — it does NOT become the
   claim's fallback.** The claim COPIES the code's scope and NO fallback is added, because a fallback
   would be dead code no reachable state reaches: `pairing_codes.scope` is `NOT NULL DEFAULT
   'lever:device'`, so the value the claim reads is never absent and never blank — the mint
   substitutes `auth.ScopeDevice` for `""` before the store ever sees it (Decision 1). Both
   constants' docs in `internal/store/store_pairing.go` state this and agree with it:
   `defaultDeviceScope`'s is "ITS ONLY JOB IS THE DEFAULT … It is NOT the claim's fallback", and
   `defaultSyncScope`'s is "NOTHING IN THIS PACKAGE'S NON-TEST FILES READS THIS CONSTANT, and the
   claim does not consult it" — `deviceSQL`'s `$4` moved from binding `defaultDeviceScope` to
   binding the copied string.
4. The vocabulary has a SECOND member: `auth.ScopeSync = "lever:sync"`, and `store`'s
   `defaultSyncScope` as its byte-identical twin. `lever:sync` is the spelling every living comment
   and `docs/api-v1.md` already used in the negative, and it satisfies `CONTEXT.md`'s
   `resource:action` form. No ADR named a sync member — 0005 named `devices:read`, `devices:revoke`,
   `notifications:write`; 0006 added `settings:read`/`settings:write`; 0012 a control scope — so the
   NAME is this card's to choose.
5. **The three `/v1/sync*` keys in `routeScopes` become `{auth.ScopeDevice, auth.ScopeSync}`, and NO
   ROUTE IS NARROWED.** The five sync handlers keep sharing three keys, because `routeScopes` is
   keyed on the chi pattern and one key covers every verb on it
   (`internal/server/scope_resolver.go`'s "The key is a PATTERN" section).

## Why widen and not narrow

**The evidence is the probe, not the ADRs.** A disjoint requirement — a key whose value is
`{auth.ScopeSync}` alone — 403s every device that exists, and the tree says so four times over
(`internal/server/scope_resolver.go`'s "a live lockout", ADR 0005, ADR 0006 Decision 12, ADR 0012).
A **member of a widened set** does not, because `ScopeSet.Covers` is exact set membership over a
space-delimited list (`internal/auth/scope.go:54-61`, pinned both directions by
`scope_test.go`'s exact-match table) and the call site compares the device's ONE scope string against
the requirement at `internal/auth/pairing.go:322` (`needed.Covers(device.Scope)`). That is the only
non-test read of `Device.Scope` in the tree, and nothing anywhere splits the string. So a route
requiring `{lever:device, lever:sync}` admits a device holding **either** value.

⚠️ **Do not cite ADR 0005's or ADR 0012's "widening the set costs nothing at the boundary" as
corroboration for this.** Both claim it, and the research report this record rests on withdraws that
claim for half the boundary, verbatim: *"True for `ScopeSet`; unexamined and false for the
single-string `devices.scope` a device actually holds."* The two claims are about different halves —
the ADRs are right about the *requirement* side, which is what `Covers` compares, and wrong to extend
it to the *credential* side. The probe settles the requirement side; the credential side is the
out-of-scope item below.

**The card's original framing — narrow `/v1/sync` to a disjoint scope — is refused, and the reason is
recorded here rather than silently dropped.**

## What this decision does NOT close

**A device holds ONE scope string, so a `lever:sync`-only device is locked out of eleven of the
fourteen `routeScopes` keys.** `Device.Scope` is a single `string`
(`internal/auth/pairing.go:141-143`), read whole by one statement
(`internal/store/store_device_lookup.go`'s scoped device lookup), and **nothing in the tree ever
splits it**. A device minted with `lever:sync` **alone** therefore passes the five sync routes and is
403'd on every other protected route — control, notifications, settings, devices — and no mint path
this card produces reaches that state by default, because `""` substitutes `ScopeDevice`.

**Making the cumulative state real is a TWO-change problem and is a separate decision:** the claim
would store a LIST, and `ScopeSet.Covers` would have to split its argument. Both rewrite a hot path
in `internal/auth`, and the second contradicts `CONTEXT.md:115-123`'s glossary term for **Scope**,
which defines it as "a closed `resource:action` string, **not a list a client picks from**". That is
the glossary entry the change would break, so it is a decision for its own card rather than a
consequence slipped in here.

**The widening is a PRECONDITION for that follow-up, not its conclusion.** What this record ships is
a scope that is *issuable* and sync routes that are *tolerant* of it.

Three more things this record does **not** do, named so they are not read as deferred:

- **Narrowing any route.** The five sync routes keep accepting `lever:device`.
- **A `lever:control`, `lever:notifications` or `lever:settings` scope.** ADR 0012's Decision 3 and
  ADR 0006's Decision 12 each name their own additive entry as follow-up work. This card adds ONE
  value and touches ONE route group.
- **A scope selector on the website mint form.** `internal/web/handlers_mint.go` reads only
  `device_name` and `internal/web/templates/mint.html:10` has one input, so the website keeps
  minting the default. Adding a form field is a UX decision with its own card.
- **A `CHECK` constraint on `devices.scope` or `pairing_codes.scope`.** Validation lives in Go, and the
  precedent runs the OTHER WAY from the one this bullet used to cite. ⚠️ **This passage previously
  claimed `0009_notification_queue.sql` "argues against a `CHECK` on a growing enum" and that ADR
  0005 "already names six future members". Both halves were false, and they are corrected here rather
  than left in a record a future reader cannot revise** (`migrations.Down` returns `DownUnsupported`,
  so nothing below may be edited into these migrations later):

  - **The count is FIVE, not six, and neither figure is what ADR 0005 alone says.** `0005` names
    THREE — `devices:read`, `devices:revoke`, `notifications:write` (`0005-device-token-scope.md:90`
    and `:216`) — and `0006` adds TWO more, `settings:read`/`settings:write`
    (`0006-settings-sync.md:153` and `:259`). `docs/research/device-scope-mint-path.md:293`'s "three
    future members" is right about ADR 0005 **ALONE**; no source in the tree says six.
  - **`0009` does not argue against a `CHECK` on a growing enum. It SHIPS one.** Its section 3 is
    headed "`status` IS A `text` COLUMN WITH A `CHECK`, AND THIS IS THE FIRST `CHECK` IN THE SCHEMA"
    and the migration emits `CHECK (status IN ('pending','sending','sent','dead'))` at `:360`. The
    quoted line is real but belongs to the **REJECTED** alternative for `kind` (`0009:161-163`), not
    to anything 0009 concluded about constraints in general.
  - **The asymmetry 0009 itself states is the reason that `CHECK` is not a precedent against this
    decision, and the correct half of its reasoning is what carries this bullet.** `0009:166-167`: "a
    status is lever's own internal state machine with no external vocabulary, so a CHECK there costs
    nothing to keep correct; `kind` mirrors a Go type that already validates itself, so a CHECK there
    is pure duplication." **A scope is an EXTERNAL VOCABULARY, not an internal state machine** — the
    same kind of externally-quoted string `kind` is — so the `status` `CHECK` says nothing either way
    about one. What does the work is 0009's reason for refusing the `kind` `CHECK`: a scope is a
    vocabulary a later card is expected to EXTEND, and a `CHECK` would be "a SECOND place to update
    when a THIRD KIND LANDS", shipping a schema that rejects the very rows the new code writes —
    irreversibly, since these migrations cannot be edited after the fact.

## Contradictions to accepted records, named

**Every accepted-ADR passage this record supersedes, with file and line. NONE IS EDITED.** The count
follows from the list rather than the other way round: there are **ten**.

1. `docs/decisions/0005-device-token-scope.md:87-98` — the enum "TAKEN AS THE VOCABULARY, shipped as
   one value", and "a second scope is unreachable by construction". The construction is gone: a code
   can carry a scope now.
2. `docs/decisions/0005-device-token-scope.md:212-217` — "Out of scope … **per-code scope** (no
   `pairing_scope` column exists and nothing writes one; the mint takes no scope parameter, so a code
   cannot express one)". Both halves are now false: the column exists (`0011_pairing_code_scope.sql`)
   and the mint takes a parameter.
3. `docs/decisions/0006-settings-sync.md:151-157` — Decision 12, "No scope split". Its *reason*
   ("a narrower route requirement would 403 every caller that exists") is untouched and still binds;
   what is superseded is the claim that no split is *reachable*.
4. `docs/decisions/0006-settings-sync.md:259` — the rejected-options row: "`settings:read` /
   `settings:write` scope split | BLOCKED, not rejected". Still BLOCKED — this record does not ship a
   settings scope — but the row's stated blocker ("`MintPairingCode` takes no scope parameter and no
   `pairing_scope` column exists") no longer holds.
5. `docs/decisions/0007-total-sync-e2ee.md:524-528` — follow-up-card item 3, naming #39 as "the
   widening of the CLAIM the scope bullet in `## Consequences` names as missing". That card is this
   one, and the widening is what ships.
6. `docs/decisions/0007-total-sync-e2ee.md:630-634` — correction four: "#39 is not in its
   rejected-options table". Still true of the design; it is now in lever's own tree.
7. `docs/decisions/0007-total-sync-e2ee.md:746-760` — the sync scope bullet, whose premise is that
   "The scope is not a shortcut and no narrower one can be issued". Falsified by the mint parameter
   and the codes-table column.
8. `docs/decisions/0007-total-sync-e2ee.md:759-760` — **given its own bullet, because it is the
   single sentence in the tree a future reader will grep for and the one most directly falsified:**
   "**There is no `lever:sync` scope anywhere in this tree**, not in the enum, not in the table, not
   in a migration." After this record there is one in the enum (`auth.ScopeSync`), in the store
   (`defaultSyncScope`) and reachable through a migration's column. Swallowing it inside a
   `:746-760` range citation would hide it.
9. `docs/decisions/0007-total-sync-e2ee.md:754` — "a `lever:sync` requirement on any of the five
   would **403 every device in existence**". **TRUE of a DISJOINT scope and FALSE of a WIDENED one.**
   The sentence is right about `{lever:sync}` alone and wrong as a reason to refuse
   `{lever:device, lever:sync}`, which is what ships.
10. `docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md:212-223` —
    "A second scope value **cannot be issued**". It can.

⚠️ **And a citation correction rather than a decision:** `internal/server/routes.go:372` cites "ADR
0005's Decision 12", and ADR 0005 has no numbered decisions — Decision 12 is ADR **0006**'s
(`docs/decisions/0006-settings-sync.md:151`). Fixing that citation is Task 3's, not this record's.

## 0012's invitation is for a CONTROL scope, and this record does not take it

`docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md:233-238` is an
INVITATION, and it **survives this change untouched**: "When it lands, a control scope is an additive
entry in `routeScopes` and a value in the enum, and nothing in this record has to be unwound." That
is still ahead of us, not discharged here.

What this record actually contradicts in 0012 is the sentence at **`:231`** — *"lever has exactly one
value to offer for the first question until the claim widens"* — and it is worth naming which is
which, because the two are easy to conflate: `:233-238` invites the follow-up, `:231` states the
present tense that made the invitation necessary. **The seven control keys stay
`{auth.ScopeDevice}`.** A control scope is a separate additive entry, and ADR 0012's Decision 3 owns
it.

## The window this ships inside

`0005_devices_scope.sql` called the timing load-bearing: the additive-`ALTER` window closes at the
first successful claim, because `ClaimPairingCode` is the only path that inserts a `devices` row.

**The card owner stated, in the session that commissioned this record, that no device has ever
paired, so the window is open and the additive `ALTER` with a `DEFAULT` is the cheap direction.**
**(`UNVERIFIED`, per the idiom `0013-database-leg-tls-and-the-prod-refusal.md` uses: this is a human
answer given in conversation, not a fact the repository can check. No file in this repo confirms it
— there is no deployment note, no runbook, no `LEVER_DATABASE_URL` to inspect, and no migration
history outside a live database. It is recorded here, in a document a reader can argue with, rather
than in a migration's header.)**

**Why that split is deliberate rather than fastidious.** A migration is permanent:
`migrations.Down` returns `DownUnsupported` (`internal/store/migrations/runner.go`'s `Down`), and
`Pending()` keys on a file's name alone, so a future reader cannot correct what its header asserts.
So `0011_pairing_code_scope.sql`'s header carries only what the tree can prove — that
`ClaimPairingCode` is the only path that inserts a device row, and therefore that whether the window
is open is a claim about whether that path has ever run in a deployment, which no file here can
answer — and the answer itself lives here, marked as one.

## Facts a future reader would otherwise re-derive

- **The scope strings are spelled four times on purpose, plus two SQL defaults.**
  `auth.ScopeDevice` and `auth.ScopeSync` on the verification side; `store.defaultDeviceScope` and
  `store.defaultSyncScope` on the write side; `0005_devices_scope.sql`'s `DEFAULT` and
  `0011_pairing_code_scope.sql`'s `DEFAULT`. `internal/store` may not import `internal/auth`
  (ARCHITECTURE.md's dependency rule, restated in both store files' headers), so the duplication is
  structural. `0005_devices_scope.sql`'s header is where a reader is told so, and its three-way rule
  now covers this set. Changing one without the others fails no build.
- **The shape is permanent.** `migrations.Down` returns `DownUnsupported`, so rolling this back is a
  forward-fixing migration rather than a reversal.
- **`Device.Scope` holds ONE string**, so a `lever:sync`-only device is admitted by the three
  `/v1/sync*` keys of the fourteen in `routeScopes` and refused by the other eleven.
- **`""` is not a scope a device can hold.** `NOT NULL` admits it, `Covers` covers nothing with it,
  and a claim writing it would produce a device that authenticates and is 403'd on every protected
  route while passing the entire test suite. The mint substitutes before the store sees the value,
  and `pairing_codes.scope` is `NOT NULL DEFAULT 'lever:device'`, so no row a migration produces can
  carry it either.
- **A `userID`↔`scope` swap at a mint call site is undetectable exactly when the scope is `""`** —
  and `""` is the value most callers pass. Every parameter after `ctx` is a string, so a reorder does
  not fail to compile; `reflect` cannot see parameter names and will never prove an order. What
  bounds the hazard is `TestPairingStoreMethodShapesArePinned`'s arity and the claim test that
  asserts `scope` lands in the `scope` COLUMN rather than in a neighbour, not the argument order.
- **The census reads raw migration text.** `scopeColumnDDL` runs over file text with comments
  unstripped, so a migration header that QUOTED the statement it explains counts as a declaration.
  Measured while writing `0011_pairing_code_scope.sql`, which is why that file's header neither
  quotes the DDL nor punctuates itself with semicolons — the statement-recovery walk-back would hand
  the census a "statement" that is mostly comment.

## Consequences

- A device minted through the website, or by `mintpair` with no `--scope`, holds `lever:device`
  exactly as before. **No existing device changes behaviour**, which is the property the widening was
  chosen to preserve.
- `routeScopes` gains one value on three keys and loses none. `TestEveryProtectedRouteHasADeclaredScope`
  still sees a declared scope on every protected route, and it cannot see a scope *value* mismatch —
  which is why the sync-scope value assertion is a separate test.
- The five sync handlers are unchanged. This record changes what a credential may HOLD and what a
  route will ACCEPT, not what a handler does.
- The follow-up this enables is a list-valued `devices.scope` plus a splitting `Covers`, and
  `CONTEXT.md:115-123`'s glossary entry has to be amended in the same commit that lands it — the
  way ADR 0007 amended "There are no passwords anywhere" rather than quietly contradicting it.