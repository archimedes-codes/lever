# AGENTS.md

Rules for AI agents working in `lever` — the Go backend for the Archimedes family of
tools (device pairing, settings sync, notifications).

## What lives where

```
cmd/lever/              main: config → store → router → serve → graceful shutdown
internal/config/        env parsing only; a leaf package everything may import
internal/server/        chi router, middleware, HTTP handlers
internal/auth/          pairing codes, device tokens, RequireDeviceToken middleware
internal/notify/        Notifier interface + one file per channel (email.go, log.go, …)
internal/store/         Store interface, the pgx implementation, migrations/
```

Dependency direction is one way: `cmd` → `server` → features (`auth`, `notify`) →
`store`. Handlers never import `pgx`. `store` never imports `server`. No cycles.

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
- Go 1.27, module `github.com/archimedes-codes/lever`. Router is chi v5, database is
  Postgres via `pgx/v5`, logging is `log/slog`, config is `LEVER_`-prefixed env vars only.
  These are settled decisions — revisit them on the board, not in a PR.
