# AGENTS.md

Rules for AI agents working in `lever` — the Go backend for the Archimedes family of
tools (device pairing, settings sync, notifications).

## What lives where

```
cmd/lever/              main: config → store → router → serve → graceful shutdown.
                        The composition root: web.go (the website's adapters and
                        builders), login_budget.go (the second attempt budget),
                        sweepers.go (the background sweeper SET and the joins),
                        sweeper_claim.go (ONE limiter's eviction — the `sweeper`
                        capability interface and runSweeper, the claim budget's),
                        sweeper_pairing.go and sweeper_storage.go (ONE member of
                        the SET each: the pairing-code sweep and the storage
                        tripwire's catalog probe).
internal/config/        env parsing only; a leaf package everything may import
internal/server/        chi router, middleware, HTTP handlers
internal/web/           the website: HTML views, human sessions, the front door,
                        and the mint form. Imports config and oidc only; every
                        seam is declared here and adapted in cmd/lever.
internal/oidc/          the OIDC client: discovery, PKCE, state, nonce, ID-token
                        verification, and the provider registry. A leaf: imports
                        nothing of ours.
internal/settings/      the at-rest cipher for synced settings documents:
                        AES-256-GCM over a per-user key derived from
                        LEVER_SETTINGS_MASTER_KEY. A leaf too, and stdlib-only.
internal/sync/          the vault key's derivation and the record seal:
                        PBKDF2-HMAC-SHA-256 over a user-supplied password,
                        AES-256-GCM with user_id and record_id in the AAD. A
                        leaf too, and stdlib-only — and nothing imports it,
                        which is the point rather than a gap: this package is
                        the SPECIFICATION of the wire format (the blob layout
                        nonce(12) ‖ ciphertext ‖ tag(16), the AAD layout, the
                        PBKDF2 parameters), and internal/web/static/sync.js
                        re-implements it in WebCrypto because a browser cannot
                        import Go. It must STAY unimported — no Go code may
                        become the framing's only source of truth while the
                        browser keeps its own copy, and a framing change made
                        here ships as a browser that reports "wrong password"
                        on every record.
internal/auth/          pairing codes, device tokens, RequireDeviceToken middleware
internal/notify/        Notifier interface + one file per channel (email.go, log.go, …)
internal/store/         Store interface, the pgx implementation, migrations/
```

Dependency direction is one way: `cmd/lever` reaches everything; `server` →
features (`auth`, `notify`, `ratelimit`, `settings`) and `store`; `web` → `oidc` and
`config`. The website is NOT an import of `server` — it rides in as a plain
`http.Handler` field on `server.Deps`. Handlers never import `pgx`. `store`
never imports `server`. No cycles.

## File size — the rule that matters most

**600–800 lines of code is the breakpoint. A file that crosses it gets split, not
appended to.**

This is not a style preference. `lever` is worked on almost entirely by agents, and a
file's length is paid for by whoever reads it next:

- A 1,500-line file is read into a context window whole, or it is `grep`'d repeatedly
  to find one function. Both are pure tax on every task that touches it. The second one
  means the reader never sees the surrounding invariants.
- Long files accumulate unrelated subjects, and an agent that cannot see the seams will
  add a method to the middle of the pile instead of creating the file that should hold it.

**Measure with:**

```bash
find . -name '*.go' -not -path './.git/*' | xargs wc -l | sort -n | tail -20
```

### How to stay under it

- **Interface the seam, then split along it.** When a type grows past one screen of
  methods, extract the behaviour behind an `interface` in the owner package and move the
  implementation into sibling files: `store.go` (the interface + the type) plus
  `store_devices.go`, `store_pairing.go`, `store_settings.go`. Callers see no change;
  each file reads in one pass.
- **One subject per file, named for its subject.** `email.go`, `log.go`, `slack.go` — not
  `notifier.go` holding every channel. Adding a channel should mean adding a file.
- **Tests mirror their production file.** `pairing.go` → `pairing_test.go`, and a split
  file gets a split test file. A 900-line `_test.go` covering three subjects is two files.
- **A file you are about to grow past ~600 lines is split in the same commit that grows
  it.** Not "later", not in a follow-up card — the split is part of the change, while the
  reason for it is still obvious.
- **`internal/<pkg>/` a directory when a package needs more files**, not a bigger file.

### What the rule does NOT say

- **Under 600 is not "correct"** — a 400-line file holding four subjects is already four
  files. Length is a tripwire for a missing boundary, it is not the boundary itself.
- **Do not split for the number alone.** Splitting three cohesive 300-line files into nine
  100-line files makes navigation worse and buys nothing. The goal is *a file you can hold
  in your head and read once*, not a line count.
- **Generated code and golden files are exempt** (`*.pb.go`, checked-in fixtures). Say so
  in a comment at the top of the file if you add any.

## Conventions

- **TDD**: failing test first, watch it fail, then make it pass.
- **No `panic` and no `os.Exit` outside `main`.** Errors return up with context:
  `fmt.Errorf("...: %w", err)`.
- **Every exported identifier gets a doc comment.** `golangci-lint` must pass; never
  disable a linter wholesale to get there.
- **Secrets are never logged** — database URL, SMTP password, pairing codes, device
  tokens. Hash tokens before storing; log only the device id/name.
- **Errors the caller must branch on are sentinel or typed errors** (`ErrNotImplemented`,
  `ErrNotConfigured`), never string comparisons.
- **Tests use stdlib `testing` only** — no testify, no gomock, no testcontainers.
  Database-dependent tests carry `//go:build integration` and skip when
  `LEVER_DATABASE_URL` is unset, so plain `go test ./...` is green with no Postgres.
- **The server must run with no Postgres and no SMTP configured.** `/healthz` answers,
  the log notifier is used. Every card keeps that property true — it is what keeps the
  next card testable.
- **Squash-merge** feature branches into `main`; one commit per feature.
- **Docs**: durable design decisions go in `docs/decisions/NNNN-slug.md` (ADR format);
  in-flight plans live on the Task board, never in the repo.

## Working in this repo

- `make ci` is the gate: `fmt-check` → `vet` → `lint` → `test-race`. Run it before
  declaring anything done, and prove tests actually ran — `go test ./...` exits 0 while
  printing `?   pkg  [no test files]`, so run it verbosely and count `--- PASS`.
- This repository has CodeRabbit installed on GitHub; its GitHub reviews and comments come
  from the `coderabbitai` account. Reviews are manual / on demand (see the `check-pr`
  workflow) — pushes do not trigger them automatically.
- Go 1.27, module `github.com/archimedes-codes/lever`. Router is chi v5, database is
  Postgres via `pgx/v5`, logging is `log/slog`, config is `LEVER_`-prefixed env vars only.
  These are settled decisions — revisit them on the board, not in a PR.
  The OIDC front door adds `github.com/coreos/go-oidc/v3` to that settled set, which takes
  the direct-dependency count from three to **four**: `chi/v5`, `pgx/v5`, `x/time` and
  `go-oidc/v3`. The research counted FIVE because it counted go-oidc's own requirements —
  `go-jose/go-jose/v4` and `golang.org/x/oauth2` — as part of the library's cost; after
  `go mod tidy` both are `// indirect`, because no lever package imports them directly.
  They are the library's dependencies, not lever's, and `go.mod`'s comment block records
  the same count. `docs/decisions/0003-human-session-and-
  federated-subject-scoping.md` is the record of why the library was added and what it costs.
  Settings sync landed a crypto feature and the count **stays at four**, which is a fact a future
  reader would otherwise have to re-derive from `go.mod`: every import in `internal/settings` is the
  standard library — `crypto/aes`, `crypto/cipher`, `crypto/hkdf`, `crypto/sha256`,
  `encoding/base64`, `encoding/json` — so AES-256-GCM over a per-user HKDF-derived key costs no
  dependency, and the option that WOULD have cost one (a real KMS or Vault) is deferred in
  `docs/decisions/0006-settings-sync.md` as a board decision rather than a code one.
  Total sync landed a SECOND crypto feature — a PBKDF2-derived vault key and an
  AES-256-GCM record seal in `internal/sync` — and the count **still stays at four**.
  The reason is the same and worth restating because it is the fact a future reader
  would otherwise re-derive: every import in `internal/sync` is the standard library —
  NINE of them, and the list is the whole of the package's imports, `vault.go`'s:
  `crypto/aes`, `crypto/cipher`, `crypto/pbkdf2`, `crypto/rand`, `crypto/sha256`,
  `encoding/binary`, `errors`, `fmt`, `unicode/utf8` — so end-to-end encryption costs
  lever nothing against the settled four. The option that WOULD have cost one is named
  and refused: a memory-hard KDF (Argon2 or scrypt) is not in the standard library, and
  `golang.org/x/crypto/pbkdf2` — which takes a sixth funckdf argument the stdlib's does
  not — is not imported anywhere in the tree. A FIFTH direct dependency is a board
  decision, not an implementation one.

## Branches and worktrees

A worktree is a tool for running work concurrently, and a merged feature branch is
**dead weight that reads like live work** whether or not a remote exists — with one now
(`origin` = `github.com/archimedes-codes/lever`, recorded in
[`docs/decisions/0011`](docs/decisions/0011-ci-runs-on-a-public-github-remote-and-blocks-merges.md))
it also accumulates on `github.com`, where no local prune will ever reach it.
`git branch --no-merged main` lists **nothing** here as at `d51a2e7` on 2026-12-15 — every
feature branch this repo has ever carried has been pruned in the commit that landed it, and the
`archive/*` tags are what makes a prune reversible. The list was **three** earlier the same day,
mid-run: `feature/43-ci-gate-never-runs` (one commit, the research doc that landed as `54caa81`)
plus two branches carrying one commit between them. None of the three was unfinished work waiting to
be shipped. Squash-merging produces a new commit that is not an ancestor of the branch tip, so git
reports a merged branch as unmerged, and a card that greps that list starts from a false premise.
(The count is dated on purpose, and dated *to a commit* rather than to a morning: this paragraph used
to say "eight" with no date at all, and an undated figure is what let it sit next to a remote claim
that had quietly stopped being true.)

The rule: **prune a feature branch and its worktree in the commit that lands it**, not in a
later hygiene card. The order is `git worktree remove <dir>` (then `git worktree prune`)
*before* `git branch -d` — git refuses to delete a branch a worktree holds.

Before pruning, prove the content landed rather than trusting the branch name:

```bash
mb=$(git merge-base main <branch>)
git diff --name-status "$mb" <branch> | while read st f; do
  # an 'A' file with no main counterpart is content that exists ONLY on the branch
  git cat-file -e "main:$f" 2>/dev/null || echo "ONLY-ON-BRANCH: $f"
done
```

That check is what earns the prune. On 2026-12-14 it found exactly one such file across
eight branches — `docs/research/production-hardening.md`, 683 lines, whose commit
`f559c91` was never merged while its findings shipped to `main` as `dfcbc63`. The card's
`research` artifact pointed at that path, so the board's pointer resolved to nothing. It is
restored as `c1122fd`; a prune that had run before the audit would have destroyed it.

Two things to leave alone, because they are not stale:

- **A worktree with no commits and no dirt is a live card, not debris.** `feature/total-sync`
  was created from `main` at the start of card #31's session; deleting it deletes the tree
  that session is meant to work in. Check `git log --oneline main..HEAD` *and* the reflog's
  creation time before calling a clean tree abandoned.
- **An untracked scratch directory is not a reason to skip the audit**, but it is a reason to
  read it before reaching for `--force`. `git worktree remove` refuses on untracked files, and
  forcing past that is fine only once you have looked at what is in there.

Archive a pruned tip with an annotated tag (`archive/<branch-with-dashes>`) if anything in it
is not already on `main`. Tags survive a branch deletion and make the prune reversible; the
`archive/*` tags are the pruned tips, and a **prune now has to cover the remote too** — a local
`git branch -d` leaves the branch on `github.com` in place, so the pair is `git push origin
--delete <branch>` alongside it, and the tag is what makes a remote deletion reversible.

## Standing answers

Pre-answered decisions for agent sessions in this repo. One fork per line:
`<key>: <value>`. An agent holding a key here acts on it and says so in one
line instead of asking. Legal keys and values:
`~/.agents/skills/research/guides/guide-standing-answers.md` — a value that is
not legal there is ignored, not guessed.

```
approval: auto-approve
after-tasks: review-loop
tracker-mirror: skip
delivery: open-pr
merge-mode: pr-then-merge
```

`tracker-mirror: skip` was recorded 2026-12-16, during the remote-control research run, and it
means: **a research report or design doc is not mirrored to a GitHub issue.** The Task board is the
tracker and the repo holds the document; the card's `research` artifact and `spec_path` point at the
same tracked path, and that pointer is the handoff. This does **not** skip the ask's substance —
`gh repo view` still resolves the tracker to `archimedes-codes/lever`, so the fork is answered rather
than absent, and a session that needs an issue for some other reason is not blocked by this line.
What it removes is the recurring question, not the destination.

`after-tasks: review-loop` was recorded 2026-12-12, after the OIDC front door run, and its
**meaning is unchanged**: once every task is complete, run the review loop rather than stopping.
What changed underneath it is the delivery sentence this paragraph used to hand-write, which read
that a git remote did not exist and so there was no PR and no CI to open, with `open-pr`
unavailable until one did. That was true when it was written and is false now: `origin` exists
(`github.com/archimedes-codes/lever`), `CI` is a required check on `main`, and a pull request can
be opened and merged. **This paragraph deliberately does not say which of the two the repo does**,
because the registry already has keys for exactly that fork — `delivery` (`open-pr` | `merge`) and
`merge-mode` (`pr-then-merge` | `direct`) — and hand-writing the answer here is how the last one
went stale. Neither key was present until 2026-12-17, and adding one is an owner decision rather than a doc
correction, because it changes what every future session does without asking. ADR 0011 records why
the omission was deliberate in the first place.

**Both keys were then written by the owner on 2026-12-17**, at the close of the settings-sync run
(card `tsk_935a89c0`), which is the run that surfaced the staleness: it resolved `after-tasks`
against the pre-remote sentence, planned a local merge, and only discovered at the end of an
eight-task implementation that `origin/main` had already shipped the card. The two lines it wrote:

- **`delivery: open-pr`** — after the review loop exits, open a pull request rather than merging
  locally. `CI` is a required status check on `main` enforced by the `require-ci` ruleset
  (ADR 0011), so a branch with no PR has no gate and cannot land.
- **`merge-mode: pr-then-merge`** — the no-open-PR branch still ends in a PR that is then merged,
  rather than a direct push to `main`. `direct` is not chosen: it would bypass the required check
  that ADR 0011 exists to make meaningful.

Neither is an umbrella and neither implies the other. In particular **`pending-reviewers` is
deliberately still absent** — `finish` Step 2's "wait for review" gate stays live, because merging
over a pending human review bypasses a person's process and `approval: auto-approve` does not reach
it. A session that wants that fork answered must be told to write it.
