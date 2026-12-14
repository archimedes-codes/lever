---
status: accepted
date: 2026-12-15
amended:
superseded-by:
---

# CI runs on a public GitHub remote, and `CI` is a required check on `main`

lever's CI is real, and this record is what makes that a checkable statement rather than an
aspiration. `origin` is `git@github.com:archimedes-codes/lever.git`, **public**, and `.github/workflows/ci.yml`
has run: run **49371555933**, event `push`, head **`054e7cb`**, conclusion **`success`**, job `test`
in **2m25s**, every step green. **`CI` is a required status check on `main`, enforced by a repository
RULESET named `require-ci` (id 29513365) rather than by classic branch protection**, and the two facts
that come with it are the ones a future card would otherwise re-derive: a **public** repo was chosen
because the org is on the **free** plan and branch protection on a private Free repo is not
available, and there is **no LICENSE file**, so the source is all-rights-reserved by default and
**this record does not make the licensing decision**.

**The card's two dead premises are not restated here.** Both were false — "this repo has no git
remote, so there is no PR and no CI to open" and "this repo has no remote — so a merged feature
branch is dead weight" — and the correction of each, with the measurements behind it, is card #43's
`corrections-2026-12-15` artifact and not this file. What this record carries instead is the part no
artifact carries: the delivery shape that now exists, the enforcement that came with it, the absences
that came with it, and the cost the visibility choice bought.

## The remote, and the one decision the plan did not have to make

| What | What was measured, 2026-12-15 |
|---|---|
| Remote | `origin` = `git@github.com:archimedes-codes/lever.git`; created 2026-12-14/15; `main` pushed and tracking |
| Visibility | `gh api repos/archimedes-codes/lever --jq .visibility` → **`public`** |
| Org plan | `gh api orgs/archimedes-codes` → **`plan: free`** |
| First run | **49371555933** — workflow `CI`, event `push`, head `054e7cb`, conclusion **`success`**, job `test` **2m25s** |
| Enforcement | ruleset **`require-ci`**, id **29513365** — not classic branch protection |

**Public was the only option the free plan has, and that is a consequence, not a preference.** The org
is on `plan: free`, and branch protection on a **private** Free repo is not available — so a private
repo would have given a gate nobody could be blocked by: the check would run and report, and `main`
would stay unprotected. The four sibling repos under `archimedes-codes` are all public, so the repo
matches its neighbours rather than breaking from them.

**The cost of that, recorded rather than smoothed over.** There is **no LICENSE file** in this tree
(`ls` and `git ls-files` both return nothing matching, measured 2026-12-15). Under the default rule
that makes the source **all-rights-reserved**: publishing it does not license it, and nobody may
lawfully build on it without asking. A public repo therefore converts an unspoken ambiguity into a
visible one. **Adding a licence is a separate decision and this record explicitly does not make it** —
a licence is a choice about how the work may be used, it belongs to the owner, and the cheapest wrong
answer is for a doc-correction card to pick one. What this record does is name the exposure so that
the decision is at least *visible* from inside the tree.

## `CI` is a required check, and the ruleset is not the same thing as branch protection

`CI` is required on `main`. It is enforced by a **ruleset**, and the distinction is worth a sentence
because the obvious probe returns the wrong answer:

```
gh api repos/archimedes-codes/branches/main/protection   →  404 "Not Found"
gh api repos/archimedes-codes/rulesets                   →  200, ruleset require-ci (29513365)
```

The 404 was measured with repository-admin scope, on a **public** repo, in a **free-plan** org, and it
does **not** mean the branch is unprotected — it means classic branch protection is not the mechanism
here. Rulesets are documented as available for public repos on the Free plan, and they are what the
org is using. A future card that runs the protection endpoint, sees `404`, and concludes there is no
gate has made exactly the mistake the `404` invites.

The ruleset requires the check context **`CI`**, targets **`refs/heads/main`**, enforces **deletion**,
and carries **`strict_required_status_checks_policy: false`**. That last one is deliberate and it is
the kind of setting that looks like an oversight: with strict mode **on**, a direct push to `main`
cannot pass until a pull request has already run the check against the merge result, so `main` becomes
**unpushable before the first PR exists**. Strict was left off so the branch can be pushed at all.
Re-enabling it is an owner decision that belongs to the day a PR flow is actually in use.

## The required context did not exist on the first run, and that was observed

**A required check is resolved by the check-run's NAME, and for a GitHub Actions job that name is the
job's `name:` when present and the **job id** when absent.** The workflow's own `name: CI` at
`.github/workflows/ci.yml:1` is *not* what a check is called — that was the assumption, and it is the
one this corrects.

The first run published its check-run as **`test`**, because the job had no `name:` and GitHub fell
back to the job id. A required context that never appears does not pass and does not fail; **it
blocks**. This was not predicted, it was observed: the very next `git push origin main` was rejected
with

> `GH013: Repository rule violations found for refs/heads/main — Required status check "CI" is expected.`

The fix is one key — `name: CI` on the job — and it is carried on branch
`feature/ci-required-check-name` / **PR #1** (`https://github.com/archimedes-codes/lever/pull/1`),
where the check-run *is* named `CI`. Both siblings name their jobs explicitly for this reason
(`archimedes/.github/workflows/ci.yml:73`, `fulcrum/.github/workflows/ci.yml:12`); `archimedes` goes
further and carries an in-workflow guard step at `:538-566` that fails the run if the name template
moves. lever deliberately does **not** commit that shape guard: one job, one name, no matrix to
interpolate, so the rename it guards against is a single literal in one file, and the evidence here is
the observed check-run name rather than a grep.

**Everything this record and `README.md` say about the gate is written to stay true whether or not
PR #1 has merged.** The required context is `CI`; it is enforced by ruleset `require-ci`; the job
carries `name: CI`. If you are reading this and the tree's `ci.yml` has no `name:` line, the gate is
not merely unverified — it is blocking, and PR #1 is the fix.

## What the gate actually lints, and why 268 of 290 is not a gate

Neither `golangci-lint` run passes a build tag by default, so a single invocation inspects only
untagged files. **22 of the module's 290 Go files** carry a real leading `//go:build integration`
directive — re-measured 2026-12-15 by testing the directive's position in the first five lines, which
separates the 22 that carry it from the 9 that merely mention the string in prose. So an untagged run
is a **268-of-290 gate that goes green while every integration test sits unlinted.**

Both invocations therefore run, on both sides of the divide: `make lint` runs
`golangci-lint run ./...` and then `golangci-lint run --build-tags integration ./...`, and `ci.yml`
carries the mirrored step pair (`.github/workflows/ci.yml:188-198`). **Both print `0 issues.`** The
two cannot share one `args:` — the action takes one flag set per invocation, so a combined invocation
would be one run with a stray positional argument, not two runs. They live in the Makefile as well as
the workflow because a local gate and CI that disagree is the drift this pair exists to close.

The pin is `version: v2.15` at **both** invocations (`:191` and `:197`), with
`golangci/golangci-lint-action@v9` at `:189` and `:195`. **Every line number in this ADR is
measured against the 198-line `ci.yml` at `05ab4bb`** — the file was 109 lines when this card
started and grew by 89, so a citation taken mid-run is wrong at the commit that lands it, which is
the same defect this record exists to remove. The pin is a floor rather
than a taste: v2.15 is the first release whose embedded analysis core can decode the export data
`go.mod`'s toolchain writes, and anything older type-checks nothing and so reports nothing — a green
gate that linted nothing.

The job also carries **`timeout-minutes: 20`** (`:58`), with a comment naming the warm-cache
measurement and naming **fulcrum alone** as the precedent: `archimedes` and `pi-archimedes` set it
nowhere, so the siblings must not be cited as agreeing.

## What CI still does not do — the list that stops the next card re-deriving it

Naming the absences is the point of this section. Every one of these was checked against the workflow
rather than assumed, and each is a thing a green `CI` run does **not** prove:

1. **It does not build the container image.** No docker or podman step exists in `ci.yml`;
   `Dockerfile`'s own note ("CI does not build this image", `Dockerfile:7`) and `README.md`'s
   ("CI does not build the image") are both still true and were deliberately left standing.
   `make docker-build` on a machine with a daemon remains the only proof the image works.
2. **It does not enforce TLS.** ADR 0004's termination is by a reverse proxy that CI neither starts
   nor talks to.
3. **It runs no proxy**, so `RemoteAddr`, `X-Forwarded-For` and the `/64` rate-limit key are never
   exercised under a real proxy topology. `docs/research/tls-deployment-topology.md:781-783` says
   exactly this and stays.
4. **It does not count `--- PASS`.** CI runs `go test -v ./...`, so the `--- PASS` lines are present
   in the log — but **nothing in the workflow counts them, asserts a non-zero count, or fails on
   zero.** A workflow in which every package reported `[no test files]` would go green. The counting
   habit lives only in `make test-unit` and `make verify-integration`, and **CI invokes neither**.
   This is the claim `README.md` used to get wrong, and the correction is recorded under
   "Corrections" below rather than quietly made.
5. **It does not build or verify a release.** There is no `release.yml`, no artifact upload, no
   signing, no version stamping beyond `make build`'s ldflags.

Point 4 is the one with a shape worth carrying forward: the workflow's **self-test** step (the first step,
`:103-125`) proves the *gofmt* gate can fail, by planting a misformatted file and
asserting `gofmt -l .` names it. That is real evidence that a gate is wired to something — and it is
evidence about **formatting only**. It does not prove a test ran, and a reader who takes it that
far has made the same inference the `README.md` sentence made.

## The one green run, and the annotation that did not fail it

Every step of run 49371555933 passed: the gofmt **self-test**, the gofmt check, `go vet` under both
tag sets, `go build`, `make build`, `go test -v ./...`, `go test -race ./...`,
`go test -tags integration -v ./...`, and **both** golangci-lint invocations. That run also settled
two of the open unknowns `docs/research/ci-gate-unaddressable-and-red-on-day-one.md` filed:

- **The lint question is answered.** That report's gap 3 predicted `typecheck` noise on the runner
  because CI installs Go 1.27.4 (`go.mod`'s floor) while this box runs `go1.27.5-X:nodwarf5`. Both
  lint steps were green on the runner, so the prediction did not hold. It also closes the
  `nodwarf5` question locally: **`make lint` exits 0 on this box** against the `nodwarf5` toolchain,
  both invocations, `0 issues.` (measured 2026-12-15).
- **The flake question is only half-answered.** That report's gap 4 predicted a shutdown-timeout
  flake and a `DROP SCHEMA public CASCADE` race. One warm run is not a flake measurement — a green
  run does not show the absence of a race, only that it did not fire. Treat both as unmeasured.

**Node 20 is deprecated but was not fatal, and no action version was bumped for it.** The run carried
the annotation *"Node.js 20 is deprecated. The following actions target Node.js 20 but are being
forced to run on Node.js 24: `actions/checkout@v4`, `actions/setup-go@v5`."* The run was **green
anyway** — GitHub is forcing those actions onto Node 24, not rejecting them — so this is recorded as
an **observed deprecation, not a failure**. Bumping either action's major version was explicitly out
of scope: an unrequested bump is a change with its own blast radius, and it does not belong in a
record whose subject is what CI is. The version pins stand as they are until someone asks for the
change.

## Two keys this prose has been hand-writing, and why this record does not add them

`AGENTS.md`'s standing-answers block carries `approval: auto-approve` and `after-tasks: review-loop`.
Until now the paragraph below it hand-wrote the consequences in prose — delivery is `merge`, there is
no PR to open. That prose is now false, and correcting it is in scope for the card that produced this
record.

Adding the keys the kit already has a row for is **not** in scope, and the reason is worth stating
because it looks like the smaller move:

- **`delivery`** (`open-pr` | `merge`) — asked by `review` Phase 8.
- **`merge-mode`** (`pr-then-merge` | `direct`) — asked by `finish` Step 0.

Both would now be *answerable* rather than unavailable, and a future agent session reading
`AGENTS.md` would act on them without asking. **That changes what every future session does**, which
is a bigger move than correcting a sentence about them. A doc correction that silently re-points the
repo's delivery behaviour at a public remote, with CI as a required check, is the kind of change that
should arrive as a decision somebody made — not as a side-effect of fixing a stale paragraph. The
owner's call is recorded here so it is visible; the keys are **deliberately absent** from `AGENTS.md`.

`AGENTS.md`'s `after-tasks: review-loop` **key and its meaning are unchanged**. Only the justification
beneath it moved.

## Corrections this record lands

Three claims in the tree were wrong, and each is corrected in place with a date and a provenance
rather than silently repaired — the rule `docs/decisions/0007-total-sync-e2ee.md:753-755` states, and
this record follows.

1. **`README.md` — "prove the tests ran by counting `--- PASS` … that is what `make test-unit` is
   for, and what CI does."** The warning is correct; the attribution was false. CI runs the suite
   verbosely and counts nothing, so **a green CI run does not by itself prove a test ran**. The
   corrected sentence keeps the warning and drops the clause. `Makefile`'s header claim that every
   target prints its command "so a reader of a CI log … can copy the failing command out" is now
   **true** rather than hypothetical — there has been a CI log since run 49371555933 — and so it was
   **left alone**, which is the other half of the discipline this record is about.
2. **The integration-failure figure, quoted as "97" in `README.md` and in the `Makefile`.** Re-measured
   **2026-12-15 at `054e7cb`**: **95** via `make test-integration` and **101** forced with
   `-count=1`. Neither spelling is simply "the" number, because `go test` caches results per package
   set — the same reason the two differ. Both now carry the date, the commit and both figures. The
   comment's *argument* is sound and stays untouched: a skipped test prints `ok` and is
   indistinguishable from a pass, and that is the quiet case. Worth noting for anyone who tries to
   reproduce either figure: `internal/store/migrations`' test binary carries a
   `DROP SCHEMA public CASCADE` helper, so the two integration binaries **share one database**.
3. **`AGENTS.md` — three clauses that the remote's existence falsified**, plus an undated branch
   count. The "no git remote / no PR / no CI" justification, the prune rule's stated *cause* ("this
   repo has no remote — so a merged feature branch is dead weight"), and "`git branch --no-merged
   main` lists eight of them here". **The prune rule survives; only its cause moved**, and it now
   holds *more* strongly: with a remote there are branches on `github.com` that no local prune will
   reach. The count was re-measured 2026-12-15 at `054e7cb` and is **three**, dated in place — an
   undated figure is what produced this record's own stale premises. The squash-merge rule and the
   "`make ci` is the gate" line were left alone: `make ci` is the *local* Makefile gate and is
   unaffected by whether a remote exists.

Two `docs/research/` files cite a `nodwarf5` lint note at `README.md:43-49` that **README does not
contain** — `grep -niE 'nodwarf|cannot type-check' README.md` returns zero matches. `docs/research/`
is a record of what was measured, so those two get a dated correction note beside the stale pointer
rather than a rewrite of the finding.

## Consequences

- **A push to `main` is gated by `CI`.** `make ci` remains the local gate and remains the thing to
  run before declaring anything done; it is not a substitute for the remote check, and the remote
  check is not a substitute for `make ci`. They run the same commands and neither implies the other.
- **A required context that never appears blocks every merge.** If the workflow's job is ever renamed
  or loses its `name:`, `main` stops accepting pushes and the failure reads as
  `GH013 … Required status check "CI" is expected`, which points at the branch rather than at the
  workflow. This record exists partly so that error message has somewhere to send a reader.
- **`strict_required_status_checks_policy: false` is load-bearing** until a PR flow is in use. Turning
  it on without one makes `main` unpushable.
- **The source is public and unlicensed.** Anyone reading the repo can read it; nobody has decided
  what they may do with it. That is the open item this record names and does not close.
- **Five absences stand** (image build, TLS, proxy, `--- PASS` counting, releases). Adding any one of
  them is a card with its own subject, and the next card that "discovers" one of them should find it
  written down here first.
- **Out of scope, named so it is not read as covered here:** bumping any action or linter version
  (the Node 20 annotation is recorded, not acted on); a `release.yml`; adding a LICENSE; committing
  `archimedes`' in-workflow name-guard step; and the `delivery` / `merge-mode` standing-answer keys,
  whose absence above is a decision rather than an omission.