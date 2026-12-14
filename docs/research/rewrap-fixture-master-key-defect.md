---
status: current
last-verified: 2026-12-15
verified-by: local measurement — four researcher passes plus five experiments run by hand in worktree lever-rewrap-fixture-key-research against live Postgres 16 (podman, container lever-pg), 2026-12-15
task: tsk_77b67cce-5abb-4b4a-87a5-24bbf8689a66
---

# The re-wrap end-to-end test: the fix is one character, the guard cannot live where the card says, and `-count=2` was never at risk

**The question this answers.** Card `tsk_77b67cce` established that
`TestRewrapWalkMovesEveryRowUnderTheNewKeyAgainstALiveDatabase` has never executed and that its two
fixture master keys are 33 characters, so `make test-integration` is red at `main@cdbb051`. It left
four forks deliberately open and asked for evidence. This report closes all four, and reports two
things the card did not know: **the guard it prescribes does not compile as written**, and **a
second fixture in the same tree carries the same wrong-length comment**.

**The settled question, in one sentence.** Which two constants to change, which home the guard
belongs in, whether the collision guard survives `-count=2`, and where `// 32 chars` came from —
answered by measurement against a real Postgres rather than by reading.

---

## Executive summary

1. **The fix is one character per constant, and it makes the whole integration suite green.** With
   `"rows-old-key-"` + 20 zeros (33) replaced by `"rows-old-key-"` + 19 zeros (32) and the same for
   the new key, `make verify-integration` reports **1898 PASS, 0 FAIL, 0 SKIP** and
   `TestRewrapWalkMovesEveryRowUnderTheNewKeyAgainstALiveDatabase` is among the PASS lines. That is
   the card's done-when, achieved. Measured, not inferred.
2. **The four properties card #35's done-when names have now been observed against a real
   Postgres for the first time** — every row opens under the new key, every plaintext is
   byte-identical, every row refuses the old key with `ErrUndecryptable`, and the version bytes /
   version counter behave (version 1 → 2).
3. **`-count=2` survives, and the reason is not the one the comment gives.** It survives because
   `buildMigratedLiveApp` DROPs and re-CREATEs the private schema on every call, so nothing survives
   between repetitions; the `time.Now().UnixNano()` term is belt-and-braces and the `userID` term
   does not do what the comment claims. The card's open question is answered: the guard is sound,
   for a different reason than it states.
4. **The guard the card prescribes cannot be written where it prescribes.** Both constants are
   declared in a `//go:build integration` file, so an untagged test in `cmd/lever` that names them
   does not compile — measured: `vet: undefined: rewrapRowsOldKey`. The guard must either move the
   constants to an untagged file or read them as source text. This is the single most important
   fact for whoever writes the fix.
5. **`internal/settings` is the wrong home for the guard.** Its rule was never broken — both
   implementations correctly reject 33 — so a guard there would have been green straight through
   this defect. Only `package main` can see the constants.
6. **`// 32 chars` is not a copy-paste from a third constant.** There is no third constant. Both
   literals were born 33 characters in the same authoring pass (`ca1d516`, 2026-12-14, and its
   squash-merge `cdbb051`), next to a *correct* 32-character sibling pair, and the comment was never
   true. The prefix grew by five characters (`rows-`) and the zero run was recomputed by eye.
7. **The same defect one step down, unrecorded:** `cmd/lever/sync_e2e_test.go:413` holds a
   **17-byte** salt behind a `// 16 bytes, base64 to 24 characters` comment, in a tagged file. No
   validator rejects it, so it is not this card's class — but it is the same cause, it is uncaught,
   and `internal/sync` is the wire-format specification the browser re-implements.
8. **Raw 32, not base64 44** — five of five working fixtures in the tree are raw, the sibling e2e
   says so in words, and the base64 arm is already pinned untagged and database-free. The
   operator-paste argument for 44 is real and is recorded as a named follow-up rather than smuggled
   in through a constant.

---

## Findings

### Q1 — Raw 32 or base64 44? **Raw 32.**

The rule, once (`internal/settings/settings.go:218-234`, documented at `:184-197`): `len == 32` →
raw bytes verbatim; `len == 44` → StdEncoding decode that must yield exactly 32 bytes; **`default` →
`nil, false`**. 33 hits `default`, so neither arm can rescue it — and 33 characters are not valid
base64 either, so the card's point 3 is right.

Every master-key fixture in the tree, measured by counting characters rather than reading comments:

| Fixture | Length | Arm | Gate | Exercised through the validator by a gate that runs? |
|---|---|---|---|---|
| `cmd/lever/rewrap_test.go:54-55` `testRewrapOldKey` / `NewKey` | **32** ✅ | raw | untagged | **yes** — `rewrap_test.go:156-160` calls `decodeMasterKey` and `t.Fatalf`s on nil |
| `cmd/lever/rewrap_rows_test.go:56-57` `rewrapRowsOldKey` / `NewKey` | **33** ❌ | *neither* | integration | **no** — and unreachable untagged (Q3) |
| `cmd/lever/settings_e2e_test.go:85` `settingsTestMasterKey` | **32** ✅ | raw | integration | no (value is correct anyway) |
| `cmd/lever/pairing_test.go:293-294` raw + base64 pair | **32 / 44** ✅ | **both** | untagged | **yes, with an explicit length guard at `:295-300`** |
| `internal/config/config_settings_test.go:35-36` raw + base64 | **32 / 44** ✅ | **both** | untagged | yes (`:124-130`) |
| `internal/config/config_settings_agreement_test.go:86-90` | 33 / 44-bad | *rejection rows, deliberately* | untagged | yes — this is the rule's own proof |

The tiebreaker is a sentence already in the tree. The sibling end-to-end fixture states the
convention in words at `cmd/lever/settings_e2e_test.go:81-84`:

> *"32 bytes, spelled RAW so the end-to-end run exercises the raw branch of buildSettings's decode.
> The base64 branch is pinned by pairing_test.go's TestBuildSettingsDecodesEitherSpellingOfTheKey,
> which needs no database."*

So the base64 arm is **already** covered where coverage is cheap and reliable, and choosing 44 here
would buy nothing at the re-wrap level while costing three things: it breaks the fixture family's
stated intent (`rewrap_test.go:49-50`: *"deliberately NOT the base64 spelling so the length-based
decode rule is exercised on the raw side"*), it makes a test fixture indistinguishable in a diff
from a real secret in a repo whose every other key fixture is deliberately mnemonic
(`canary-secret-dbuser`, `oidc-client-secret-DO-NOT-LOG`), and it leaves `rewrap_test.go:49`'s claim
false.

**The counter-argument, stated fairly and not buried.** The only operator-facing command in the tree
is the base64 one: `docs/runbooks/settings-key-compromise.md:65` — `openssl rand -base64 32` —
echoed at `README.md:183` and `.env.example:220`. `openssl rand -base64 32` produces exactly 44
characters. So the fixture exercises the arm an operator is *least* likely to paste, and the
base64 arm is untested **at the re-wrap level** under either spelling (`grep AAECAwQF` hits only
`pairing_test.go` and `internal/config`). That gap is pre-existing, deliberate, and documented as
someone else's job — so it belongs in a follow-up card, not in this constant. **Decision: raw 32.**
Construction: `"rows-old-key-"` (13) + 19 zeros = 32; `"rows-new-key-" (13)` + 19 zeros = 32.

### Q2 — Should the guard live in `internal/settings` or `cmd/lever`? **`cmd/lever`, and it must not
name the tagged constants.**

`internal/settings` owns the length rule and was never wrong. Both implementations reject 33
correctly (`internal/settings/settings.go:218-234`, `internal/config/config_validate.go:181-221`),
and `internal/config/config_settings_agreement_test.go:86` already pins `strings.Repeat("a", 33)` as
a **refusal** against both rules, untagged, inside `make ci`. A guard in `internal/settings` would
have been green straight through this defect. It also cannot see the fixture: `cmd/lever` is
`package main`, unimportable, and `AGENTS.md` fixes the dependency direction one way.

`cmd/lever` is the only place that can see the constants — and that is exactly where the card's
prescription breaks. **Measured:** a scratch untagged test in `cmd/lever` naming
`rewrapRowsOldKey` fails to build:

```
vet: cmd/lever/zz_guard_probe_test.go:8:5: undefined: rewrapRowsOldKey
```

The constants live in `cmd/lever/rewrap_rows_test.go`, whose first line is `//go:build integration`
(`:1`). Under `go test ./...` they do not exist in the package at all. Two legal shapes remain:

- **(A) Move the two constants to an untagged file**, then assert they decode. `rewrap_test.go:26-28`
  is the self-declared fixture home for the rewrap keys, and `cmd/lever/settings.go:55-62` already
  documents the two length constants as test-read-only. Smallest change; the guard then covers the
  constants and nothing else.
- **(B) An untagged source scan** — `filepath.Glob` + `go/parser` over `*_test.go`, asserting that
  every string literal bound to a master-key-vocabulary identifier decodes under
  `settings.DecodeMasterKey`. Registry-free, so a *new* fixture is covered the moment it is declared.
  Two working precedents in this tree, both from `41c73b7`, both untagged:
  `internal/store/store_sql_placeholders_test.go:79` (which states the reason at `:29-31` — it walks
  the package's own files *"rather than listing statement names, so a new statement cannot be
  forgotten in a registry"*) and `internal/store/migrations/migrations_test.go:433`.

**Recommendation: (A) now, (B) as a named follow-up.** (A) is ~10 lines and closes this instance;
(B) is ~80 lines, closes the class, and needs its predicate kept narrow — widening it to "every
fixture must match the minted token shape" drowns in six device-token fixtures across
`internal/auth` and `internal/server` that no production validator rejects at all (there is **no**
inbound token-shape validator; `bearerToken`, `internal/auth/pairing.go:361-375`, requires only
non-empty). Style precedent for the guard's own message already exists at
`cmd/lever/pairing_test.go:295-300`: *"the fixtures have drifted out of the shapes the rule accepts,
so this test would be exercising neither branch."*

One caveat to carry into the plan, because it is the same overclaim shape `4bdf666` was filed
against: `cmd/lever/settings.go:55-62` says the tests *"build their fixtures by LENGTH … so a
fixture that drifted out of the shape the rule accepts fails loudly instead of quietly testing
nothing."* That is narrowly true of the two tests it names and reads as a package-wide guard. This
fixture is outside it.

### Q3 — Does the fixture-collision guard survive `-count=2`? **Yes — and the comment's reasoning is
wrong about two of its three claims.** Measured: `-test.count=2` → two `--- PASS` lines, `rc=0`.

The schema is the guard, not the clock:

- `buildMigratedLiveApp` executes `DROP SCHEMA IF EXISTS lever_devices_test CASCADE; CREATE SCHEMA
  lever_devices_test` on **every call** (`cmd/lever/devices_test.go:157-159`) and its `t.Cleanup`
  drops the schema again (`:160-169`). Between repetition 1 and 2 the `users` table does not exist;
  `migrations.Up` (`:174`) re-creates it. **Nothing survives**, so the unique index cannot be
  violated.
- The only uniqueness on `users` is PK `id` and `users_subject_idx (oidc_issuer_label,
  oidc_subject)` (`internal/store/migrations/0004_users_provisioning_and_sessions.sql:114`;
  `0002_users_and_owner.sql:89-93` is the earlier form, dropped at `0004:99`). `UpsertUser` passes
  the constant label `"rewrap-rows-test"` (`internal/store/store_users.go:195`, called at
  `rewrap_rows_test.go:115`).
- **Claim 1 ("userID carries the loop index, so it guards ROWS") is not what happens.** `userID` is
  a local derived from the index (`:104`), and the subject embeds that local (`:110`) — so the three
  subjects *are* distinct, but by construction of `userID`, not because an index is in the subject.
- **Claim 2 ("the clock term breaks collisions BETWEEN runs") is the only true one**, and it is
  redundant given the schema drop.
- **Claim 3 ("`t.Name()` guards nothing here") is correct** — `t.Name()` is identical across
  `-count` repetitions.
- No `t.Parallel()` anywhere in `cmd/lever` (zero hits), so all thirteen integration tests sharing
  `devicesTestSchema` run serially inside one `go test`. **Residual risk, pre-existing and not this
  card's:** two *concurrent* `go test -tags integration` processes against one database would each
  `DROP SCHEMA … CASCADE` the other's tables mid-run.

### Q4 — Is `// 32 chars` a copy-paste from a third constant? **No. There is no third constant.**

`git log -S'32 chars' HEAD` returns exactly one commit: `cdbb051`. The literals were born in
`ca1d516832aa8d11378bf12a15045993fd479638` (2026-12-14 17:58 +0100, *"feat(lever): lever rewrap"*),
which is **not an ancestor of HEAD** — reachable only by SHA, and cited by the runbook at
`docs/runbooks/settings-key-compromise.md:182`. In that commit the rows pair is already 33
(`ca1d516:cmd/lever/rewrap_rows_test.go:55-56`) sitting three files away from a **correct** 32-character
pair (`ca1d516:cmd/lever/rewrap_test.go:40-41`, `"old-key-"` + 24 zeros). So the 33 was never a
later edit of the 32, and the comment was never true.

The mechanism is visible in the arithmetic: the sibling prefix `"old-key-"` is 8 characters and needs
24 zeros; the rows prefix `"rows-old-key-"` is 13, so 33 − 13 = **20** zeros. Five characters were
inserted into a fixture whose zero run was then recomputed by eye rather than counted. Corroborating
evidence of the same authoring pass, in the same file family: `cmd/lever/rewrap_test.go:47` says
*"The **three** master keys the rewrap unit tests use"* above a `const` block holding **two**.

Why it survived two commits: `ca1d516`'s own message says *"Postgres is unavailable in the build
sandbox, so the integration file's proof here is `go vet -tags integration ./cmd/lever/` compiling
it; the live run is for CI."* `make vet` type-checks the tagged file; **a wrong length is a value,
not a type.** And there is no CI to fire — `AGENTS.md:210-212` records that this repo has no git
remote, so `.github/workflows/ci.yml` (which does run the tagged suite against a Postgres service at
`:96-97`) can never be triggered. The only gate that runs is local `make ci`, which is untagged.

### Q5 — What else could fail once the constants are fixed? **Nothing. Measured: the suite is green.**

`make verify-integration` in the worktree with the two constants patched:

```
1898 PASS, 0 FAIL, 0 SKIP  (log: /tmp/lever-integration.9mZCCv)
--- PASS: TestRewrapWalkMovesEveryRowUnderTheNewKeyAgainstALiveDatabase (0.27s)
```

The card's recorded baseline was `PASS=1897 FAIL=1`; the patched run is 1898/0/0, i.e. the one
failure became one pass and nothing else moved. Three expectations that looked fragile on reading
are correct in the code and were confirmed by the run:

- **Version arithmetic.** A version-0 push falls through `writeSQL` (`internal/store/store_settings.go:388-391`)
  to `firstPushSQL`, which writes the literal **1** (`:234-236`). The walk CASes at version 1 and
  `writeSQL`'s `version = version + 1` lands **2**. `view.Version == 2` (`rewrap_rows_test.go:171`)
  is right.
- **Summary substrings.** `printRewrapSummary` prints
  `rewrap complete: cursor=%s rows=%d moved=%d skipped=%d conflicted=%d failed=%d\n`
  (`cmd/lever/rewrap.go:323`), so `moved=3 failed=0 skipped=0 conflicted=0` all appear.
- **Assertion (c) passes for the right reason.** `Open` checks the version bytes *before* any crypto
  (`internal/settings/settings.go:344-347`) and both Services carry the constant `keyVersion`, so it
  falls through to `aead.Open`. The AAD is `keyVersion ‖ formatVersion ‖ uint32be(len(userID)) ‖
  userID` (`:373-384`) — **`record_id` is not in it** (that belongs to `internal/sync`, a different
  subsystem) — so the AAD is identical for both keys and the old key fails **only** on the GCM tag
  over a different HKDF-derived DEK (`:391-399`).

Two soft spots worth a line in the plan, neither a blocker:

- `strings.Contains(stdout, "moved=3")` also matches `moved=30`. Assert the exact line or `"moved=3 "`.
- `failed=0` is unreachable as a failure signal: `rewrapWalk` returns an error when `failed > 0`
  (`rewrap.go:296-300`) and the test already `t.Fatalf`s on a non-nil return (`:145`).

### Q6 — A second instance of the same cause, one step down

`cmd/lever/sync_e2e_test.go:413`:

```go
salt := []byte("sync-e2e-kdf-salt") // 16 bytes, base64 to 24 characters
```

The value is **17 bytes**; the comment's base64 half (24 characters) is right. No validator rejects
it — `DeriveVaultKey` refuses only an empty salt (`internal/sync/vault.go:313-318`), and two files go
out of their way to say the length rule is `internal/sync`'s and must not be enforced at the server
(`internal/server/handlers_sync_vault.go:238-239`; `internal/store/store_sync_vault.go:60-64`). But
`saltSize = 16` (`internal/sync/vault.go:218`) is what `NewSalt` produces and `AGENTS.md:26-39`
declares `internal/sync` the **specification of the wire format** that `internal/web/static/sync.js`
re-implements in WebCrypto. A 17-byte salt is a silent divergence from that spec, in a tagged file,
behind a wrong length comment — the exact fingerprint of this card's defect, minus the rejection.
It is not caught by anything. **Recommend a separate card**; it is not this one's scope.

### Q7 — The defect class's population

Two constants, one file, one package. A sweep of every `_test.go` for key-shaped literals
(`[0-9a-f]{32}`, `[A-Za-z0-9+/]{43}=`, and every `const`/`var` string of length 24–64 whose name or
value matches `key|token|secret|code|pass|salt|nonce|master`) found **no third instance**. One blind
spot, not an instance: `internal/server/settings_fake_store_test.go:87,124` hands raw bytes to
`settings.New` and never touches `DecodeMasterKey`, so no length rule is applied to that fixture —
correct today, silently wrong-length tomorrow.

The class has a recorded history in this repo, and it is **not** in `docs/research/` — grep for
`never executed|never run|went unrun` across every research doc returns zero hits. The record is
three commit messages and the Makefile:

- **`4fe8eb0`** — *"the integration suite finally ran"*: all 20 tagged files compiled and never run;
  three defects found, one a production bug, **two test-fixture defects** (`syncTestUser` passing a
  made-up label as a `user_id`, SQLSTATE 23503; a wrong version arithmetic). Its own words name this
  card's class exactly: *"It survived four waves of green gates for exactly the reason the rest of
  the suite did: its only assertion was in an integration test, and no database existed to run it."*
- **`f7fcf98`** — a test-ordering fixture bug, invisible until first execution.
- **`41c73b7`** — two production bugs plus the structural fix: `db-up`/`db-down` discover the runtime
  instead of hard-coding `docker`, and `make verify-integration` was added *"so a skip cannot pass
  for a pass."*
- **`Makefile:157-171`** carries the standing warning; `README.md:141-148` states why it is
  dangerous: *"`t.Skip` is invisible in the summary line … On 2026-12-14 that blind spot hid a real
  defect for four waves."*

**Card #43 is not in the repo.** Its only trace is a branch, `feature/43-ci-gate-never-runs`, at
`cdbb051` with an empty diff against `main` and a clean worktree at
`../lever-43-ci-gate-never-runs` — i.e. an open card's tree, not shipped work. The card's premise
that "#43 recorded that fact" cannot be verified from the repo; the verifiable record of the same
class is `4fe8eb0` and `f7fcf98`.

---

## Evidence

Everything below was run in `/home/daniel/Coding/Archimedes/lever-rewrap-fixture-key-research`
(branch `research/rewrap-fixture-master-key`, off `main@cdbb051`) against Postgres 16-alpine in
podman container `lever-pg`, started by `make db-up`. Credibility: **direct measurement on live
infrastructure** outranks every reading below it; readings are cited `path:line`.

| # | Experiment | Result |
|---|---|---|
| 1 | Untagged `cmd/lever` test naming `rewrapRowsOldKey`, compiled with `go vet` | **`vet: undefined: rewrapRowsOldKey`** — the card's prescribed guard does not compile |
| 2 | Baseline, live Postgres: `TestRewrapWalkMovesEveryRow…` | **FAIL** — `rewrap_rows_test.go:90: the old fixture key must decode: fixture key of 33 characters is not a master key` |
| 3 | Patch A: both constants → raw 32 (`"rows-old-key-"` + 19 zeros), same comment corrected | compiles; **`--- PASS (0.20s)`** |
| 4 | Patch A under `-test.count=2` | **two `--- PASS` lines, `rc=0`** — the card's open question, answered |
| 5 | Patch A, full `make verify-integration` | **1898 PASS, 0 FAIL, 0 SKIP**; the re-wrap test is among the PASS lines |
| 6 | Patch B: old key raw 32 + new key **base64 44** | **`--- PASS (0.28s)`** — both arms work through the walk |
| 7 | Patch C: old key back to 33 (original defect) with the new key still 44 | **FAIL** at the same line — the failure is per-constant, so fixing only one is not enough |

Experiments 3–7 were run by hand and the source was reverted; `git status --porcelain` is empty, so
the worktree matches `main` except for this report. The experiment binaries are `/tmp/lever-fixed.test`,
`/tmp/lever-mutb.test`, `/tmp/lever-mutc.test`; logs are `/tmp/rewrap-baseline.log`,
`/tmp/rewrap-fixed.log`, `/tmp/rewrap-count2.log`, `/tmp/rewrap-mutb.log`, `/tmp/rewrap-mutc.log`,
and the full-suite log `/tmp/lever-integration.9mZCCv`.

Four researcher passes supplied the reading evidence (fixture inventory and provenance; guard
placement and package boundaries; the `-count=2` and assertion-audit angle; the defect-class sweep).
One of them returned nothing on its first dispatch and was re-run; its successor's output is folded
into Q3 and Q5 above and every load-bearing claim in it was re-verified against the source or by
measurement before being written here.

---

## Unresolved contradictions

None that the measurements did not settle. Two claims made *inside the code* are contradicted by the
evidence and should be corrected in the same commit that fixes the constants:

1. `cmd/lever/rewrap_rows_test.go:105-113` — the comment's three collision guards are two-thirds
   wrong (Q3). The schema drop is the guard; the `userID` claim describes something else.
2. `cmd/lever/settings.go:55-62` — *"a fixture that drifted out of the shape the rule accepts fails
   loudly instead of quietly testing nothing"* reads as a package-wide guarantee and is not one (Q2).

---

## Gaps

- **The base64 arm is untested at the re-wrap level.** Experiment 6 proves it *works* there, but no
  committed test exercises it. If the operator-paste argument is ever to be honoured, that is a new
  test, not a constant change.
- **The guard's exact shape is a plan decision, not a research one.** This report establishes that
  the card's version cannot compile and that option (A) is ~10 lines while option (B) is ~80 and
  covers the class. Choosing between them, and whether `pairing_test.go:295`'s inline length check
  should be folded into the same mechanism, belongs to `specify`.
- **`cmd/lever/sync_e2e_test.go:413`'s 17-byte salt** needs its own card (Q6). It is out of scope
  here and uncaught by anything.
- **No CI can fire.** `.github/workflows/ci.yml` runs the tagged suite against a real Postgres, but
  `AGENTS.md:210-212` records that there is no git remote, so nothing triggers it. Any fix that
  relies on "someone will run the integration suite" relies on the behaviour that failed four times.
- **`ca1d516` is unreachable from any branch** and survives only by SHA in the object store. The
  provenance evidence in Q4 disappears if it is garbage-collected — worth a tag before any `git gc`,
  per `AGENTS.md`'s prune protocol.

**Next step, in one line:** plan the fix from this report — one character per constant plus the
corrected comment, the guard moved to an untagged home (option A) with the source scan (option B)
filed as a follow-up, and `sync_e2e_test.go:413` filed as its own card.