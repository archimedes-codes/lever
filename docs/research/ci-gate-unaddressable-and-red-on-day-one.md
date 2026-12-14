---
status: current
last-verified: 2026-12-15
verified-by: local measurement + web research — 4 angles, 2026-12-15
task: tsk_4a0d2803-5f88-406d-9169-61a9232f216b
---

# Not "no CI" but "an unaddressable CI definition" — and it is red on day one

> **CORRECTION — 2026-12-15, after this document was written.** This is a research record and its
> body is deliberately NOT rewritten; read it as of `cdbb051` on `feature/43-ci-gate-never-runs`.
> Four of its claims were superseded by the work that landed the document, and card #43's
> `corrections-2026-12-15` artifact is the measurement behind each:
>
> 1. **"It has never executed once" — was true when written, is false now.** Run `49371555933`
>    (`push`, head `054e7cb`) concluded `success` in 2m25s, and four runs on `main` have since been
>    green. The remote is `github.com/archimedes-codes/lever`, public; `CI` is a required check
>    enforced by ruleset `require-ci`. See
>    [`docs/decisions/0011`](../decisions/0011-ci-runs-on-a-public-github-remote-and-blocks-merges.md).
> 2. **"It would go red on its first run, at step 9 of 10, on card #44's fixture" — the fixture half
>    never happened.** Card #44 (`a2176c1`) had already fixed the 33-character keys and moved them
>    into an *untagged* test, so the integration suite ran to **1899 PASS / 0 FAIL / 0 SKIP** and
>    `TestRewrapWalkMovesEveryRowUnderTheNewKeyAgainstALiveDatabase` passed on its first ever
>    execution. The prediction was reasonable against `cdbb051` and wrong against `main`.
> 3. **The `ci.yml` line numbers throughout are against a 109-line file.** It is now **198** — the
>    lint step moved to `:188-198`, the self-test was added at `:103-125`, and `timeout-minutes: 20`
>    at `:58`. Re-locate before citing.
> 4. **Gap 2's "unverified in all three files" is now four**, because ADR 0011 repeats the
>    "v2.15 is the first release whose analysis core can decode this toolchain's export data" claim.
>    Still unverified; filed as CONSOLIDATION item 23. Likewise `Makefile:165`'s drifted figure has
>    been corrected (95 / 101, dated), so Gap 6 no longer stands.
>
> What survives untouched is the document's actual thesis — that the gap was never "there is no CI"
> but a workflow nothing could address — and that reading is why this card exists.

**Research question, settled in one sentence:** card #43's two premises are dead, so this asked what
actually survives — and specifically whether the one gap the corrections artifact named ("no git
remote, so `make ci` never runs on push") is the right statement of what is wrong.

**It is not.** The remote gap is real but it is the *second-order* finding. Two things the
corrections artifact did not have:

1. **The repo already contains a complete CI workflow** (`.github/workflows/ci.yml`, 109 lines,
   tracked, with a Postgres service container), and three documents describe it as doing work. It
   has never executed once.
2. **If a remote appeared tomorrow, the workflow would go red on its first run** — deterministically,
   at step 9 of 10, on a defect that is already on `main`.

So the gap is not "there is no CI". It is: *a CI definition exists that nothing can address, it has
never run, the docs say it is live, and the moment it does run it fails on card #44's fixture.*

Measured at `cdbb051` on branch `feature/43-ci-gate-never-runs`. Everything tagged **[M]** was run
on this box in this session; everything tagged **[R]** was read from source at that commit;
everything tagged **[I]** is inference and says so.

---

## Executive summary

| Question | Answer |
|---|---|
| Are the card's two premises still false? | **Yes.** Re-measured today, independently. `make ci` exit 0 in 14.8s; `cmd/lever` links and passes 149 tests in 0.41s. |
| Is the surviving gap "no git remote"? | **Real but incomplete.** A workflow exists and is unaddressable; the docs treat it as live. |
| Would `ci.yml` pass if a remote existed? | **No.** Step 9 (`ci.yml:96-97`) fails 100% of runs. |
| Is the blocker fixable from a PR? | **No.** `main` carries the defect, so every PR inherits the red. Card #44 is a hard precondition. |
| Where should the remote live? | `github.com/archimedes-codes/lever` — **the org is real and already hosts this project's siblings.** The module path is not aspirational. |
| Is CI then enforced? | **Only with a decision the human owns** — protected branches on a private repo need Pro/Team. |
| Card disposition | Retitle + rewrite. Do **not** archive as-is; do **not** simply retitle to the remote gap. |

**The one-line answer:** *`make ci` passes locally; the workflow does not. A 33-character string
labelled `// 32 chars` at `cmd/lever/rewrap_rows_test.go:56-57` fails `internal/settings.DecodeMasterKey`,
which accepts only 32 or 44. Lint is skipped entirely behind it, merges are blocked, and no PR can
clear it. Card #44 is the gate.*

---

## Findings

### Q1 — The falsifications hold. Re-measured, not inherited.

The corrections artifact's numbers are reproducible on the current tree:

| Claim | Artifact | **Measured today [M]** | Verdict |
|---|---|---|---|
| `cmd/lever` test files | 28 | `ls cmd/lever/*_test.go \| wc -l` → **28** | ✅ |
| `cmd/lever` test lines | 9,406 | `cat cmd/lever/*_test.go \| wc -l` → **9,406** | ✅ |
| `cmd/lever` PASS | 149 | `go test -count=1 -v ./cmd/lever/` → exit 0, 105 top-level + 44 subtests = **149**, 0 FAIL | ✅ |
| tree-wide | 13/13 ok, 969 PASS, 0 FAIL, 0 SKIP | exit 0, 11s, 13/13 ok, **969 PASS, 0 FAIL, 0 SKIP** | ✅ exactly |
| `make ci` | exit 0 | **exit 0**, 14.79s, `==> ci passed`, lint `0 issues` | ✅ |
| no git remote | — | `git remote -v` empty; `gh repo view` → `no git remotes found` | ✅ |

**Premise (1) is dead for a stronger reason than the artifact gave [M].** There is no memory budget
on this box to be near: `/sys/fs/cgroup/memory.max`, `memory.high` and `memory.swap.max` are all
**ABSENT**, `ulimit -m` is `unlimited`, and 44 GB is available of 62 GB. `go test -count=1
./cmd/lever/` links and passes in **0.41s**. The original "SIGKILL at link time" has no mechanism
left to it.

**But one nuance belongs in the new card body, because the symptom is real and will recur [M]:** a
*cold* build of this module takes minutes, and a harness timeout during it looks **identical** to a
link-time SIGKILL. Two of the four researchers hit this and one reported it as a toolchain failure.
Worth one sentence so premise (1) cannot be re-litigated from a cold cache.

### Q2 — `ci.yml` would go red, and the cause is card #44

`make ci` = `fmt-check → vet → lint → test-race` (`Makefile:129-136`). The workflow is a superset
of it — but with **two gaps that matter**, and the superset is what fails.

Step-by-step prediction **[M]** for steps 1–8 (run locally), **[R]** for the runner-only ones:

| ci.yml step | line | Verdict |
|---|---|---|
| `checkout@v4` / `setup-go@v5` (`go-version-file: go.mod`) | 48, 51 | ✅ tags exist; `go.mod:3` = `go 1.27.4`, no `toolchain` directive |
| gofmt check | 56-65 | ✅ **exit 0, empty [M]** |
| `go vet ./...` + `go vet -tags integration ./...` | 67-73 | ✅ **both exit 0 [M]** (5.05s / 5.09s uncached) |
| `go build ./...` / `make build` | 75, 78 | ✅ exit 0; `bin/lever` 15.8 MB, version stamped [M] |
| `go test -v ./...` (DSN deliberately empty) | 83-86 | ✅ **1784 PASS, 0 FAIL [M]** |
| `go test -race ./...` | 89-92 | ✅ exit 0 [M] |
| **`go test -tags integration -v ./...`** | **96-97** | ❌ **FAIL — exit 1. `PASS=1897 FAIL=1 SKIP=0` [M]** |
| `golangci-lint` | 105-109 | ⚪ **never runs** — `if: success()` skips it |

**The defect, precisely [M]:**

```
--- FAIL: TestRewrapWalkMovesEveryRowUnderTheNewKeyAgainstALiveDatabase (0.23s)
    rewrap_rows_test.go:90: the old fixture key must decode:
      fixture key of 33 characters is not a master key
```

- `rewrap_rows_test.go:56-57` — `rewrapRowsOldKey` / `rewrapRowsNewKey`, each annotated
  `// 32 chars`, each measured at **33** (counted programmatically, not by eye).
- `internal/settings/settings.go:218-234` — `DecodeMasterKey` accepts exactly `dekLength` (**32**, `:86`)
  or `masterKeyBase64Len` (**44**, `:96`); 33 falls to `default` → `(nil, false)`.
- The failure is at `:90` because the *old* key decodes first; fixing only it moves the failure to
  `:94`. Everything past `:94` — the seeding loop, the `rewrapWalk` call, the `moved=3` check — is
  **never executed**, so the re-wrap end-to-end path still has never run.

**It is deterministic and cannot pass under any condition [R]:** both constants are literal strings,
`DecodeMasterKey` is pure in `len(value)`, and the length test precedes any environment dependence.
The only branch is "is a database present" — no DB ⇒ skip (`devices_test.go:144`), DB present ⇒ FAIL.
CI always has a DB (`ci.yml:27-45`), so **this fails 100% of runs**.

**The sharpest evidence that it is a typo and not a different rule [M]:** the sibling fixture in
`cmd/lever/rewrap_test.go:54-55` is spelled **correctly at 32** (`old-key-…` / `new-key-…`). Same
author, same commit, same naming. `settings_e2e_test.go:85` is also 32. It is a one-file regression.

**The DSN mismatch is NOT the cause [M].** A researcher stood up a container with ci.yml's exact
service env (`POSTGRES_PASSWORD=postgres`, `POSTGRES_DB=lever`, no `POSTGRES_USER`) and ran the full
suite against it: `PASS=1897 FAIL=1` — the *same* single failure. Role and database names are not
load-bearing: there is no `CREATE ROLE`/`GRANT`/`SUPERUSER` in non-test code, no `public.`-qualified
migration, and `runner_integration_test.go:44`'s `DROP SCHEMA public CASCADE` works because the
image's role is a superuser.

### Q3 — What breaks on day one, in order

1. Steps 1–8 green (with one caveat below).
2. 🔴 **Step 9 red**, deterministically, on card #44's fixture.
3. ⚪ **Lint never runs.** `ci.yml:99-104` says the ordering is deliberate "so a formatting or test
   failure reports first" — but a *formatting* failure already reports at step 1, three steps earlier.
   The ordering only ever serves the test-failure case, and for it, suppression means the one gate
   with a documented history of catching **shipped** defects (card #11's notes: two `staticcheck
   ST1012` findings that shipped on an already-`done` card) goes dark exactly when the run is red and
   someone is looking at it.
4. 🔴 **Merges blocked**, and **no PR can clear it** — `main` at `cdbb051` carries the defect, so
   every PR inherits the same red step 9 regardless of its own diff. An author will see CI red on a
   change that never touched `rewrap_rows_test.go`, and interpreting that correctly requires knowing
   card #44 exists.

**`make ci` can never catch this, by construction [R].** The fixture is behind
`//go:build integration` (`rewrap_rows_test.go:1`) and `make ci` never passes that tag. That is the
structural reason the remote gap is expensive: the entire integration suite — ~1,900 assertions —
has never run in *any* automated gate. It also makes card #44's proposed **untagged guard test** the
right shape rather than a nicety: it is the only way this defect class becomes visible to a gate that
already runs. `internal/config/config_settings_agreement_test.go:82` proves someone already knew 33
must be rejected — the knowledge exists and is simply not wired to `cmd/lever`'s fixture.

**Two caveats that could make day one worse [I, unmeasured]:**
- **16 sleep-based timing tests** (2–20 ms, poll-then-assert; e.g. `cmd/lever/sweeper_background_test.go:64`,
  `internal/ratelimit/sweep_test.go:304`) are the classic "passed 40× locally, failed once on CI"
  shape. They sit in steps 5–6, *before* the integration step, so a flake there rewrites the day-one
  story into "red for an unrelated reason". One such flake has already been found and fixed here (`b2fb178`).
- **A `DROP SCHEMA public CASCADE` race [R]:** `runner_integration_test.go:44` drops `public` while
  `cmd/lever`'s fixtures use a private schema (`devices_test.go:38-47`). `go test ./...` runs packages
  in parallel against one job-level DSN, and the mitigation is a naming convention, not a lock. If it
  fires it will look like a *new* bug.

**The checkout is complete [M]** — `git ls-files --others --exclude-standard` → **0 files**; the only
ignored artifact is `bin/lever`. All three `//go:embed` targets (9 migrations, 6 templates, `sync.js`)
are tracked, so a fresh checkout compiles and runs `internal/sync`'s cross-language framing test
rather than skipping it. **What is missing is not a file. It is a remote.**

### Q4 — Where the remote should live: the destination is not really open

**`archimedes-codes` is a real, active GitHub organisation [web, verified two ways]:** display name
"Archimedes", blog `archimedes.codes`, 4 public repos — `archimedes` (38★), `pi-archimedes` (140★),
`fulcrum` (Rust), `skills`. `api.github.com/repos/archimedes-codes/lever` → **404**, so `lever` is
not there (an unauthenticated GET cannot distinguish absent from private — **worth 10 seconds of the
human's time with `gh repo view archimedes-codes/lever` before creating anything**).

Two consequences:

- **`go.mod:1` is not aspirational.** It asserts `github.com/archimedes-codes/lever`, and that host
  and org exist and already host this project's siblings. Any other host leaves `go.mod` wrong forever.
  That collapses "where?" to "private or public on GitHub".
- **The harness was built for a world with remotes.** `archimedes-codes/skills`'s own README
  describes a pipeline ending in "finish — checks CI and reviews, merges, and syncs main". Locally,
  `implement` hard-codes `open-pr` and `review` offers only "Open a PR"/"Merge to main";
  `AGENTS.md:210-212` is a hand-carved exception to stop that machinery. **A remote is what deletes
  that exception.**

| | **GitHub, private** | **GitHub, public** | **Self-hosted Forgejo/Gitea** | **No remote (status quo)** |
|---|---|---|---|---|
| `ci.yml` runs as-is | ✅ unchanged | ✅ unchanged | ⚠️ 1 `uses:` line needs a full URL | ❌ nothing reads it |
| Setup | ~30 min | same | High — server + separately-registered runner | none |
| Ongoing $ | ~$0.06–0.12/run **[I]**, inside the free $12 | **$0** | $0 licence, always-on machine | $0 |
| **Enforceable?** | ⚠️ **no branch protection on Free/private** | ✅ protected branches free | ✅ server-side rulesets | ❌ **impossible** |
| Off-machine history | ✅ | ✅ | ❌ | ❌ 31 commits on one disk |

**Recommendation: create `archimedes-codes/lever` private and push. Accept that CI is advisory until
the human decides about publishing or paying.** Private-first is the *reversible* choice: there is
**no LICENSE file** in the tree (verified), so publishing today would put source under default
all-rights-reserved copyright, and GitHub's ToS lets others view and fork regardless. Public can
become private; the reverse leaks permanently.

**The teeth cost $4/mo or a visibility change, and that is a human decision, not a technical one.**
Protected branches on private repos require Pro/Team; on Free you get a red X nobody is forced to
read. That is still a large improvement over today — say it plainly rather than as "CI is now
enforced".

**"Just use local hooks" is honestly the status quo dressed up**, and Git's own FAQ is the citation
that settles it: client hooks are *"not effective as a policy control because a user can bypass these
hooks with `--no-verify` without being noticed"* — and git *"doesn't try to … tattle on the user"*
(<https://git-scm.com/docs/gitfaq>). No hook exists here today (`.git/hooks/` holds only `.sample`s),
and `.git/hooks` is not versioned. `act` would be the interesting middle ground and is **blocked on
this box**: `act` does not support podman, and this box has podman and no docker.

### Q5 — The docs overclaim, mildly — and one citation has drifted

Cleaner than the `.golangci.yml` precedent, but the pattern is present:

| Site | Claim | Accurate? |
|---|---|---|
| `AGENTS.md:210-212` | "no git remote, so there is no PR and no CI to open" | ✅ **accurate and explicit — the model statement** |
| `README.md:60` | "developed and tested against `postgres:16-alpine` (`make db-up`, **CI**)" | ⚠️ states an activity that never happened |
| `README.md:121-123` | "prove the tests ran by counting `--- PASS` … **and what CI does**" | ⚠️ **false.** `ci.yml` has no PASS counting at all (verified: `grep -c` → 0) |
| `docs/research/tls-deployment-topology.md:781` | reasons from ci.yml as a real artifact | ✅ accurate — the one doc that does |

**The stale citation [M]:** `docs/research/production-hardening.md:495` says *"The pin is `version:
v2.13` (`.github/workflows/ci.yml:105`), action `@v9` (`:103`)"*. Actual: `ci.yml:106` is the action,
`ci.yml:108` is `version: v2.15`. Stale on **all three** counts (value + both line anchors). Same for
`:63` and `:689`. The substance self-corrected — the bump to v2.15 already happened — so nobody would
notice, which is what makes it worth fixing.

**Three defects in `ci.yml` itself [M]:**

- **The header overclaims** (`ci.yml:3-4`: "the same gate `make ci` runs locally"). Wrong in both
  directions: CI's lint covers a *smaller* file set than `make vet` type-checks, and CI adds steps
  `make ci` lacks.
- **Linting ignores the integration tag — 6 findings.** `golangci-lint run ./...` → `0 issues`;
  `golangci-lint run --build-tags integration ./...` → **exit 1, 6 issues** (contextcheck ×2, revive ×3,
  unparam ×1) in files including `cmd/lever/settings_e2e_test.go` and `internal/store/store_sync_integration_test.go`.
  `.golangci.yml` sets no `run.build-tags` (verified). So ~31 integration-tagged files are type-checked
  by `go vet` but **linted by nothing**. Note the tension: fixing this turns CI red.
- **No PASS/FAIL/SKIP counting**, while `Makefile:231-246` names `verify-integration` as *the*
  countermeasure for exactly this. CI leans entirely on `go test`'s exit code — the signal the repo
  itself decided was untrustworthy. `README.md:121-123` then claims CI does the counting anyway.

Two smaller comment problems: `ci.yml:14-15` justifies `cancel-in-progress` with "its Postgres
container is not free" — **service containers are per-job-run and never shared**, so the stated
contention cannot occur (the cancellation is still useful); and `ci.yml:24-26`'s "those tests also
skip" is wrong for `cmd/lever`, whose integration tests deliberately `t.Fatalf` instead
(`rewrap_rows_test.go:12-18`). Also unverified but repeated in three files: the claim that v2.15 is
"the **first** release" that can decode this toolchain's export data.

---

## Unresolved contradictions — all four resolved

1. **`PASS=1897` vs `1076`.** Both right, different axes. `grep -c '--- PASS'` → **1897** (all levels);
   `grep -c '^--- PASS'` → **1076** (top-level only); indented subtests account for the rest. Reported
   as "1897 all / 1076 top-level, 1 FAIL, 0 SKIP" **[M]**.
2. **"13/13 ok" vs "12 ok".** Also both right: the integration run has 12 `ok` + 1 `FAIL`
   (`cmd/lever`) = 13 packages. The corrections' 13/13 was the **unit** run, where all 13 do pass.
3. **SIGKILL vs "no memory budget".** No contradiction — no budget exists (Q1). The kills were
   cold-cache build time exceeding a harness deadline, which *looks* like the original symptom.
4. **Which commit added `ci.yml`.** My own earlier reading was wrong: `git log --diff-filter=A` →
   **`8639d52`** added it; `dfcbc63` **modified** it (`M`, verified). Corrected here.

---

## Gaps

1. **No real GitHub runner.** Every step verdict is a local reproduction on `linux/amd64` with podman,
   not `runs-on: ubuntu-latest`. Residual unknowns: `checkout@v4`/`setup-go@v5` behaviour under today's
   runner (tags verified to exist, behaviour inferred), and golangci-lint-action's install path (the
   pinned v2.15.0 binary was run directly, not through the action).
2. **The v2.15 "first release" claim is unverified** in all three files that make it. Needs a bisect
   across v2.13/v2.14 against go1.27 export data.
3. **Lint on the runner is genuinely unknown.** CI installs 1.27.4 (`go.mod` floor); this box runs
   `go1.27.5-X:nodwarf5`. If export data differs, the runner's lint step could produce `typecheck`
   noise never seen locally. Treat first-run lint output as unmeasured.
4. **The flake surface is unmeasured.** The sleep-based tests and the `DROP SCHEMA public CASCADE`
   race are predicted, not observed. One warm CI run settles both.
5. **Whether `archimedes-codes/lever` exists privately** cannot be resolved unauthenticated. Check
   with `gh repo view archimedes-codes/lever` while authenticated before creating anything.
6. **The Makefile's 95-vs-101 figure was not re-measured** (inherited from the corrections artifact).
   `Makefile:165` still says 97 and is drifted either way.

---

## What this card should become

**Retitle and rewrite. Do not archive as-is** — that preserves a document wrong on five independent
counts. **Do not simply retitle to the remote gap** — that buries the finding that makes it
interesting.

> **Proposed:** *"Not 'no CI' but 'an unaddressable CI': ci.yml exists, has never run, and two docs
> describe it as live — and it is red on day one on card #44's fixture"*

Suggested disposition:

1. **Rewrite the body** so both premises are recorded as *falsified, with measurements*, plus the
   cold-cache note from Q1.
2. **Card #44 is the blocking precondition.** Nothing about CI goes green until its 33-char fixture is
   fixed — this is the strongest argument yet for it, and it should be stated on #44.
3. **Split out the doc-drift family** (`README.md:60`, `README.md:121-123`,
   `production-hardening.md:63/495/689`, `Makefile:165`, and the three `ci.yml` comments in Q5) as one
   cheap card. Same "comments that overclaim" family as the gosec case.
4. **Keep the remote gap as the single substantive open item**, stated as: *no remote ⇒ the workflow
   at `.github/workflows/ci.yml` is unaddressable; `make ci` is the only gate that has ever run, and
   it cannot see the integration suite at all.*

**Next step for a planning session:** the order is forced — fix #44 first (with an *untagged* guard
test, since `make ci` structurally cannot see the tagged fixture), then wire `verify-integration`'s
PASS-counting into `ci.yml` and pass `--build-tags integration` to lint (accepting that it turns up 6
findings), then correct the doc drift, then — a human decision — create the remote and watch the
first real run to convert the estimates in gaps 3 and 4 into numbers.