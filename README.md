# lever

The Go backend for the **Archimedes** family of tools. Archimedes is a desktop
coding harness; lever is the small control plane that lets it pair a device, keep
its settings across machines, and tell a human when a session needs one.

**Status: skeleton.** The HTTP edge, the configuration, the persistence seam and
the notification seam exist and are tested. Pairing, settings sync and real email
delivery are declared seams that answer `501 Not Implemented` (or `503` behind
authentication) rather than pretending to work. See [ARCHITECTURE.md](ARCHITECTURE.md)
for where each one plugs in.

## What it does

Three features, in build order:

1. **Pairing / login.** An Archimedes client pastes a one-time pairing code that
   lever mints; the claim yields a long-lived device token. There are no
   passwords anywhere in lever.
2. **Settings sync.** Push and pull Archimedes settings so they survive a machine
   change.
3. **Notifications.** Tell a human when a task or session has a question or
   finishes. Email first; Discord, Slack and Pushover follow as further
   `notify.Notifier` implementations.

## Requirements

- Go 1.27 (`go.mod` pins the exact patch). Nothing else to run the server.
- PostgreSQL **14 or newer**. That is pgx/v5's own floor (it supports "the major
  releases in the last 5 years"); the schema needs only 13, for
  `gen_random_uuid()`, and this repo is developed and tested against
  `postgres:16-alpine` (`make db-up`, CI).
- PostgreSQL is needed only for the integration
  tests and the migration targets; SMTP only to send real mail. **With neither
  configured, lever boots, `/healthz` answers 200, and notifications are
  logged** — a property every card is expected to keep true.
- `golangci-lint` v2 for `make lint` (config: `.golangci.yml`). If it is absent,
  `make lint` fails with install instructions rather than passing silently.

> Lint note for this machine: `golangci-lint` cannot type-check against the local
> `go1.27.4-X:nodwarf5` toolchain — go/types here reads export data ≤ v4 and the
> toolchain writes v5, so it reports `could not import` on every file including a
> two-line `package main`. `make lint` therefore exits non-zero locally. The tree
> is `0 issues` under a stock go1.27.0 build of the same linter version, which is
> what CI uses.

## Run it

```bash
make build          # bin/lever, with version + commit stamped in by -ldflags
make run            # build and run on :8080, debug logs, no database needed
./bin/lever -h      # the only flag: -migrate up|down
```

Then:

```bash
curl -s localhost:8080/healthz     # {"status":"ok"}
curl -s localhost:8080/v1/version  # {"version":"…","commit":"…"}
```

`/v1/version` reports the `git describe` value and short SHA the binary was built
with, injected through `-ldflags -X`. A plain `go build ./cmd/lever` stamps
nothing and reports `{"version":"dev","commit":"unknown"}` — which is the honest
answer for an unstamped build, not a bug.

## Test, lint, CI

```bash
make test             # go test ./...
make test-unit        # the same, verbosely — count '--- PASS' to prove they ran
make test-race        # go test -race ./...
make cover            # coverage.out + a one-line total
make fmt / fmt-check  # gofmt
make vet              # go vet, including -tags integration
make lint             # golangci-lint run ./...
make ci               # fmt-check -> vet -> lint -> test-race  ← the gate
make test-integration DATABASE_URL=postgres://user:pass@localhost:5432/lever
make migrate-up       # apply pending migrations
make migrate-down     # refuses, with the reason (there are no down migrations)
make db-up / db-down  # a throwaway postgres:16-alpine for the integration tests
make docker-build     # needs a docker daemon
```

`go test ./...` exits 0 even when a package has no test files, so prove the tests
ran by counting `--- PASS` in the verbose output — that is what `make test-unit`
is for, and what CI does.

Tests that need a database carry `//go:build integration` **and** skip when
`LEVER_DATABASE_URL` is unset, so the default test command needs no Postgres.

## Configuration

Everything comes from the environment, prefixed `LEVER_`. There is no config
file. The only flag is `-migrate up|down`, which applies the embedded schema (or
refuses to unwind it) and exits; `make migrate-up` and `make migrate-down` wrap
it. Without a database it explains that `LEVER_DATABASE_URL` is unset rather than
reporting success against a schema it never touched.

Every value has a default that lets lever boot from an empty environment; a value
that is set but invalid fails at startup with a message naming the variable. A
variable set to whitespace-only is a typo and is reported, not defaulted.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LEVER_ADDRESS` | `:8080` | `host:port` to listen on. |
| `LEVER_DATABASE_URL` | *(unset)* | PostgreSQL connection string (`postgres://` or `postgresql://`). Unset ⇒ the store is `disabled`, lever still serves. |
| `LEVER_ENV` | `dev` | `dev` or `prod`. |
| `LEVER_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `LEVER_SHUTDOWN_TIMEOUT` | `10s` | Ceiling on graceful HTTP shutdown. Any Go duration. |
| `LEVER_BASE_URL` | `http://localhost:8080` | Externally reachable URL, for links in notifications. |
| `LEVER_SMTP_HOST` | *(unset)* | SMTP host. Unset ⇒ notifications go to the log. |
| `LEVER_SMTP_PORT` | `587` | SMTP port. |
| `LEVER_SMTP_USERNAME` | *(unset)* | SMTP auth user. |
| `LEVER_SMTP_PASSWORD` | *(unset)* | SMTP auth secret. Never logged, never echoed in an error. |
| `LEVER_SMTP_FROM` | *(unset)* | From address. Required when `LEVER_SMTP_HOST` is set. |

The startup log line prints the whole table with `LEVER_DATABASE_URL` and
`LEVER_SMTP_PASSWORD` masked as `[set]`/`[unset]`, so that line is safe to paste
into an incident thread.

Every request is logged as one JSON record — `method`, `path` (never the query
string, so a token in a URL cannot reach the log), `status`, `duration`,
`duration_ms`, `request_id`, `bytes`, `remote`, `route` — and the id is echoed
back in `X-Request-ID`, honouring a caller-supplied one.

`RealIP` trusts `X-Forwarded-For`, `X-Real-IP` and `True-Client-IP`, which is
only correct behind a reverse proxy that overwrites them. Direct-exposed
deployments should strip those headers at the edge.

## Project layout

```
cmd/lever/              main: config → store → notifier → router → serve → graceful stop.
                        The only package that calls os.Exit. Owns -migrate.
internal/config/        LEVER_* environment parsing and validation. A leaf: it
                        imports nothing of ours, everything may import it.
internal/server/        The HTTP edge. server.go (Server, Deps, New, Start,
                        Serve, Shutdown), routes.go (the route table),
                        middleware.go (request id, slog request log, panic
                        recovery), respond.go (the JSON response helper),
                        handlers_health.go, handlers_seams.go.
internal/auth/          Pairing codes, device tokens, hashing, and the
                        RequireDeviceToken middleware. The pairing service is a
                        declared seam returning ErrNotImplemented.
internal/notify/        The Notifier interface (notifier.go) plus one file per
                        channel: email.go, log.go. A new channel is a new file.
internal/store/         The Store interface, the pgx PG implementation, and
                        Disabled for the no-database case.
internal/store/migrations/  Embedded .sql files and the small runner that
                        applies them in filename order.
```

Dependency direction is one way — `cmd` → `server` → `auth`/`notify` → `store` —
with `config` a leaf everything may import. Handlers never import `pgx`. The
rules, how to add an endpoint / a channel / a migration, and the rollback story
are in **[ARCHITECTURE.md](ARCHITECTURE.md)**.

## Working in this repo

Read **[AGENTS.md](AGENTS.md)** first. It is binding, and its headline rule is
the one that shapes every file here: **600–800 lines is the breakpoint, and a
file that crosses it gets split, not appended to** — interface the seam, then
split along it, one subject per file, tests mirroring their production file.
That file also fixes the settled stack decisions (chi v5, pgx/v5, `log/slog`,
env-only config, stdlib `testing` only) and the conventions: no `panic` or
`os.Exit` outside `main`, a doc comment on every exported identifier, secrets
never logged, constant-time token compares.

Durable design decisions go in `docs/decisions/NNNN-slug.md` as ADRs; in-flight
plans live on the task board, never in the repo.

## Deploy

- Container: `Dockerfile` + `.dockerignore` (multi-stage, `CGO_ENABLED=0`,
  `-trimpath`, `-ldflags` build args, distroless `nonroot`, `EXPOSE 8080`).
  Built and run by hand with `make docker-build` and `docker run` on a machine
  with a Docker daemon: it serves `/healthz`, runs as uid 65532, and exits on
  SIGTERM without escalation. CI does not build the image; `make docker-build`
  is the local proof.
- systemd: `lever.service`, with hardening and install instructions at the top.
