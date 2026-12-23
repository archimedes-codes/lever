# lever

The Go backend for the **Archimedes** family of tools. Archimedes is a desktop
coding harness; lever is the small control plane that lets it pair a device, keep
its settings across machines, and tell a human when a session needs one.

**Status: most of it works.** The HTTP edge, the configuration, the persistence
seam and the notification seam exist and are tested. Pairing's claim, device
self-management (`GET`/`DELETE /v1/devices/current`), the human front door (OIDC
login, the server-side session, and `POST /mint` for a signed-in human) and
**notifications** (`POST /v1/notifications`, plus the `POST /v1/notifications/test`
probe) are implemented and wired.

**Nothing under `/v1` is a seam any more, and the tree's last `501 Not Implemented`
retired with them.** The one thing still open is the device-token expiry sweep, which
is not a route: no sweeper in `cmd/lever` touches `devices`. See
[ARCHITECTURE.md](ARCHITECTURE.md)'s "Seams left open on purpose" for the record of
both retirements and for where each one plugs in.

## What it does

Three features, in build order:

1. **Pairing / login.** An Archimedes client pastes a one-time pairing code that
   lever mints; the claim yields a long-lived device token. There are no
   passwords anywhere in lever.
2. **Settings sync.** Push and pull Archimedes settings so they survive a machine
   change. `GET`/`PUT /v1/settings` carry one opaque document per user, versioned
   so a `PUT` under `If-Match` is a compare-and-swap, and the document is
   encrypted with AES-256-GCM before it reaches Postgres under
   `LEVER_SETTINGS_MASTER_KEY` — one data-encryption key per user, derived from
   that master key, with the user id bound into the authenticated additional data.
   Unset key ⇒ the routes answer `503` rather than storing plaintext.
3. **Notifications.** Tell a human when a task or session has a question or
   finishes. A paired device posts `{"kind":"question"}` or `{"kind":"finished"}` to
   `POST /v1/notifications` and **lever resolves the recipient itself**: the address
   is the owning human's OIDC email of record, gated on `email_verified`
   (ADR 0008), so nothing a device sends can choose a recipient or write the mail's
   prose — the subject and body are lever's own fixed pairs. A human with no verified
   address gets a **`204` and nothing queued**, which is the silent no-op that provider
   default (authentik ≥ 2025.10 sends `email_verified=False`) lands in rather than an
   outage. **A human WITH a verified address gets a `202`**: the notification is written
   to `notification_queue` and a background worker delivers it, so the `202` means
   "lever holds it and a worker will try up to the attempt cap, then park it" and not
   "it was sent" (ADR 0009). The queue makes bounded attempts, not an unconditional delivery
   guarantee: retryable failures use full-jitter backoff up to the attempt cap, permanent failures
   park immediately, and a retry after an uncertain send can produce a duplicate within ADR 0009's
   channel/duplicate-window semantics. **The attempt cap means provider sends, not claims** (ADR
   0018): the queue tracks `attempts` (claim/fence), `send_attempts` (provider budget), and
   `infra_attempts` (pre-send infrastructure) as three separate counters, and only `send_attempts`
   is compared against the cap. A credential resolver or store outage reschedules the row with
   infrastructure backoff and never parks it — repeated claims cannot exhaust the provider budget
   without a provider having been tried.
   `POST /v1/notifications/test` is the operator probe: it takes an address in
   its body and always sends synchronously, because a probe has no owner to queue.
   It is NOT an SMTP check — the address is handed to the whole notifier, which is a
   fan-out over every configured channel, so the `to` reaches email only and a 204
   can come back from Discord. Email is the channel that can address a human;
   Discord, Slack and Pushover are further `notify.Notifier` implementations,
   deployment-scoped rather than per-user, and every configured channel receives
   every notification (a fan-out, no per-kind routing).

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
- `golangci-lint` **v2.15 or newer** for `make lint` (config: `.golangci.yml`). If
  it is absent, `make lint` fails with install instructions rather than passing
  silently. The floor is not a preference: a release older than v2.15 cannot
  decode the export data go.mod's toolchain writes, so it type-checks nothing and
  reports only `typecheck` errors on stdlib imports — a green-looking gate that
  linted nothing. `.github/workflows/ci.yml` pins v2.15, so the gate is
  reproducible from a stock release; no hand-built linter binary is needed.

## Run it

```bash
make build          # bin/lever, with version + commit stamped in by -ldflags
make run            # build and run on :8080, debug logs, no database needed
./bin/lever -h      # the only flag: -migrate up|down
```

Then:

```bash
curl -s localhost:8080/healthz     # {"status":"ok"}
curl -s localhost:8080/readyz      # {"ready":true,"store":"postgres"}
curl -s localhost:8080/v1/version  # {"version":"…","commit":"…"}
```

`/healthz` is LIVENESS and `/readyz` is READINESS, and the two answer different
questions: the first is a static `{"status":"ok"}` that touches nothing and never
fails, and the second pings the store and answers **200**
`{"ready":true,"store":"postgres"}` when it does or **503**
`{"ready":false,"store":"disabled"}` when it does not — including when no
`LEVER_DATABASE_URL` is set at all, which is a supported configuration and still
a legitimate "no". Neither route carries a limit, a budget or auth.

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
make lint             # golangci-lint, twice: untagged, then --build-tags integration
make ci               # fmt-check -> vet -> lint -> test-race  ← the gate
make test-integration DATABASE_URL=postgres://user:pass@localhost:5432/lever
make verify-integration  # the same, counting PASS/FAIL/SKIP instead of printing 'ok'
make migrate-up       # apply pending migrations
make migrate-down     # refuses, with the reason (there are no down migrations)
make db-up / db-down  # a throwaway postgres:16-alpine for the integration tests
make docker-build     # needs a docker daemon
```

**`.github/workflows/ci.yml` exists and has run.** One workflow, one job (`test`), on every push and
pull request targeting `main`, against a real `postgres:16-alpine` service — so the integration suite
runs there rather than skipping. Its steps are, in order: a **gofmt self-test** that plants a
misformatted file and asserts `gofmt -l .` names it, `gofmt check`, `go vet` under both tag sets,
`go build`, `make build`, `go test -v ./...` with no database on purpose, `go test -race ./...`,
`go test -tags integration -v ./...`, and **two** `golangci-lint` invocations pinned at `v2.15` —
untagged and `--build-tags integration`, because 22 of the module's 290 Go files carry
`//go:build integration` and an untagged-only run is a 268-of-290 gate. **`CI` is now a required
status check on `main`**, enforced by the repository ruleset `require-ci`; `make ci` above is still
the *local* gate and neither one substitutes for the other. The evidence is the first run,
**49371555933** on 2026-12-15 at `054e7cb`: conclusion `success`, job `test` in 2m25s, every step
green. It is recorded in full, including what the gate does **not** verify, in
[`docs/decisions/0011-ci-runs-on-a-public-github-remote-and-blocks-merges.md`](docs/decisions/0011-ci-runs-on-a-public-github-remote-and-blocks-merges.md).

`go test ./...` exits 0 even when a package has no test files, so prove the tests
ran by counting `--- PASS` in the verbose output — that is what `make test-unit`
is for. **CI does not do this.** `.github/workflows/ci.yml` runs the suite
verbosely, so the `--- PASS` lines are in its log, but nothing in the workflow
counts them, asserts a non-zero count or fails on zero — a run in which every
package reported `[no test files]` would go green. The warning is unchanged and
now aimed at the right place: **a green CI run does not by itself prove a test
ran.** Measured 2026-12-15 at `054e7cb`, `go test -count=1 -v ./...` is 970
top-level `--- PASS` (anchored `^--- PASS`) across 13 packages, 0 FAIL and
0 SKIP; `make verify-integration` against a live Postgres is 1899 PASS, 0 FAIL,
0 SKIP. The workflow's gofmt self-test is not an answer to this either — it
proves the *formatting* gate can fail, not that any test ran.

Tests that need a database carry `//go:build integration` **and** skip when
`LEVER_DATABASE_URL` is unset, so the default test command needs no Postgres.

**`make db-up` uses docker or podman, whichever it finds.** `CONTAINER_RUNTIME` is
discovered from `PATH` and the targets go through it, so a podman-only machine needs
no override and no hand-written `podman run`:

```bash
make db-up && make verify-integration     # podman is picked up automatically
make db-up CONTAINER_RUNTIME=docker       # to choose explicitly
```

`DATABASE_URL` defaults to `postgres://lever:lever@localhost:5432/lever?sslmode=disable`,
which is what the container publishes, so once the port is bound no target needs an
override.

**That value is a LOCAL-CONTAINER value, and it is dev/CI-only.** `sslmode=disable` is
the only mode that works against `make db-up`'s container (the `db-up` target
starts `postgres:16-alpine` with no TLS option at all), so it is correct here and it must stay
correct — changing it would break `test-integration`, `migrate-up` and `verify-integration`.
It is **not** what a production deployment should carry: under `LEVER_ENV=prod`, lever
refuses a `LEVER_DATABASE_URL` whose TLS it cannot verify, and `disable` is one of the
postures it refuses. Every `make` target above runs with `LEVER_ENV` unset, so a
prod-only rule cannot redden any of them. The policy, the CA story and the prod refusals
are `docs/deployment.md` and ADR
0013 (`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`).

Without a database the integration suite stays unrun, and the reason that is
*dangerous* rather than merely inconvenient is that `t.Skip` is invisible in the
summary line: `go test` prints `ok` for a package whose tests all skipped, exactly as
it does for one that passed. (It is not silent in every direction — an unreachable
URL with the integration tag on fails **95 or 101** tests loudly depending on how
it is invoked — measured 2026-12-15 at `054e7cb`: **95** via `make test-integration`,
**101** forced with `-count=1`, the difference being that `go test` caches results
per package set (the figure read "97" until it was re-measured, and an undated
number is what let it drift). The quiet case is specifically
the unset variable, which is what a machine with no runtime produces.) Use
`make verify-integration` to count PASS/FAIL/SKIP rather than reading `ok`.
On 2026-12-14 that blind spot hid a real defect for four waves.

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
| `LEVER_ADDRESS` | `:8080` | `host:port` to listen on. This is the variable the `prod` guard actually reads for its loopback check: under `LEVER_ENV=prod` a **loopback bind** — `127.0.0.1:8080`, `[::1]:8080` or `localhost:8080` — is what makes a plaintext `LEVER_BASE_URL` acceptable, because a same-host proxy can still reach the listener and nothing off-host can. The default `:8080` is an empty host, i.e. every interface. See `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md`. |
| `LEVER_CLAIM_BURST` | `5` | Attempts allowed at once on `POST /v1/pairing/claim` before `LEVER_CLAIM_INTERVAL` governs. Zero ⇒ the attempt budget is disabled. |
| `LEVER_CLAIM_INTERVAL` | `2m` | Minimum gap between claim attempts once the burst is spent. Zero ⇒ the attempt budget is disabled. |
| `LEVER_CLAIM_TIMEOUT` | `5s` | Per-request deadline on the claim route's database work. Any Go duration. Zero ⇒ unbounded. |
| `LEVER_DATABASE_URL` | *(unset)* | PostgreSQL connection string (`postgres://` or `postgresql://`). Unset ⇒ the store is `disabled`, lever still serves. Under `LEVER_ENV=prod` a URL that names **no TLS posture lever can verify** — no `sslmode`, or `disable`/`allow`/`prefer`/`require` without an `sslrootcert` — **fails startup**; the accepted postures are `verify-ca` and `verify-full`, plus `require` with a root certificate. An *absent* `sslmode` is not plaintext: it is pgx's `prefer`, unverified TLS with a plaintext fallback. The rule reads the URL only, so a `PGSSLMODE` in the environment still overrides it — a named limit, not a bug. Operator setup (the CA file's path, rotation, what the mode does not buy) is `docs/deployment.md`; the decision is ADR 0013 (`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`). |
| `LEVER_DATABASE_TIMEOUT` | `5s` | Ceiling on one database statement, set on every pooled connection as PostgreSQL's `statement_timeout`, so the SERVER enforces it — it also bounds work a Go context deadline cannot reach (a pool acquire, a ping stalled on a half-open connection). Any Go duration. Zero ⇒ unbounded, PostgreSQL's own default. A positive value must be at least `1ms` — a sub-millisecond value is REFUSED AT STARTUP, because PostgreSQL's `statement_timeout` is a whole number of milliseconds and `500us` would be stored as `0`, which PostgreSQL reads as unbounded: the bound an operator asked for is the one they would not get. |
| `LEVER_ENV` | `dev` | `dev` or `prod`. Under `prod` lever refuses to start on **FOUR** conditions, and the first three are about the public leg while the fourth is not about the topology at all: **(1)** no reverse proxy is declared (`LEVER_TRUSTED_PROXIES` empty), **(2)** `LEVER_BASE_URL` is not an `https://` URL, **(3)** the listener is not loopback-bound (`LEVER_ADDRESS`) — those three are ONE refusal, because each is the last acceptance a plaintext public leg has and losing any of them is the same failure (`checkProdExposure`); and **(4)** a `LEVER_DATABASE_URL` whose TLS lever cannot verify — the database leg, `checkDatabaseTLS`. Under `dev`, which is the default, none of the four fires. `docs/deployment.md`, ADR 0013 (`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`). |
| `LEVER_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `LEVER_LOGIN_BURST` | `20` | Login initiations one client address may make before `LEVER_LOGIN_INTERVAL` governs. Zero ⇒ the login budget is disabled. The budget is on initiation, not on the callback. |
| `LEVER_LOGIN_INTERVAL` | `1m` | Minimum gap between refilled login attempts once the burst is spent. Any Go duration. Zero ⇒ the login budget is disabled. |
| `LEVER_OIDC_PROVIDERS` | *(unset)* | Semicolon-separated `label\|name\|issuer\|clientID\|clientSecret` groups. Unset ⇒ OIDC is unconfigured and lever serves with no front door. `label` scopes subjects and must be unique; one label per trust root. Every `issuer` must be `https` except under `LEVER_ENV=dev`. |
| `LEVER_PAIRING_SWEEP_INTERVAL` | `24h` | How often lapsed, unclaimed pairing codes are deleted. Any Go duration; must be greater than zero, because a sweep that never runs leaves expired rows behind forever. |
| `LEVER_PRESENCE_TTL` | `45s` | How long a control session's presence lease lives once a Target stops beating — how long `GET /v1/control/targets` keeps listing a device that has gone quiet. Any Go duration; must be **greater than zero**, because the expiry is computed from it and a zero is a lease that has *already expired*: a Controller sees an empty presence list with a Target connected. **The default is 45 s and not the 30 s beat, and that pair is the whole point.** The Target beats every 30 s; a lease that lives exactly one beat is evicted by the first one the network loses, which reads as a Target that keeps dropping off and coming back rather than as one missed beat. The figure is MQTT's, which expires a session after 1.5× its keepalive — 30 s × 1.5 = 45 s — so one missed beat survives and the second still evicts inside 45 s. Change one number in that pair and you must change the other. **This key is live**: `cmd/lever` fills `ControlDeps.PresenceTTL` from it and the beat hands the resolved value to `presence.Registry.Beat`, so a value you set is the value your leases carry — `TestControlBeatUsesTheConfiguredPresenceTTL` pins that a non-default one reaches the registry. The 30 s **beat interval has no variable and must not gain one**: lever only ever sees the TTL, and the beat is a client-side contract (card #48). See `docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md`. |
| `LEVER_PRESENCE_SWEEP_INTERVAL` | `15s` | How often expired presence leases are deleted from the in-memory registry. Any Go duration; must be **greater than zero**, because a registry that never sweeps fails *stale* rather than closed — it keeps reporting as online Targets that stopped beating months ago. **This value IS the period the registry ticks at**: `cmd/lever`'s presence sweeper drives the exported `presence.Registry.Sweep` at it. `internal/presence` used to derive its own period from the lease TTL (half of it, capped) in a `Memory.Run` that nothing in production called, and that derivation is what left this key parsed and printed while nothing read it — with the 45 s TTL default the registry ticked at 22.5 s while the configuration said 15 s. That method and its helper are deleted, so there is no second derivation left to disagree with this one, and the two presence knobs are **independent** rather than one derived from the other. |
| `LEVER_CONTROL_RECHECK_INTERVAL` | `30s` | How often lever re-reads `devices` for a device whose control stream is already open — the bound on how long a **revoked** device token keeps a held stream open. Any Go duration; must be **greater than zero**, because a re-check that never runs is a revoked credential holding a stream open forever. A zero means 30 s to the code that reads it, but the loader refuses one: an operator who typed zero meant *never re-check*, and lever will not quietly substitute the opposite. Worst case after a revocation is one re-check interval plus the cost of one point query. It is the same 30 s as the presence beat, which ADR 0012 calls "a coincidence of shape rather than a rule". |
| `LEVER_CONTROL_COMMAND_BURST` | `10` | How many commands one Controller may queue against one Target at once. Any whole number; **zero or a negative value ⇒ the command budget is disabled** for a hand-built `Config`, the same reading `LEVER_CLAIM_BURST` and `LEVER_LOGIN_BURST` have. `config.Load` refuses a negative value as a startup error. The default is hardware-shaped rather than measured: a Controller drives one Target, not a fleet. Zero is safe only because the disabled case is decided where the budget is built rather than by handing a limiter an infinite rate — do not "fix" a zero into a floor, that turns the off switch into a surprise limit. |
| `LEVER_CONTROL_COMMAND_WINDOW` | `1m` | Refill period for the control command budget, paired with `LEVER_CONTROL_COMMAND_BURST`: after the burst is spent, refills occur at this interval. Any Go duration; must be **greater than zero**, because a zero interval would disable the budget and silently remove the control-plane bound. The default is one minute: ten commands at once, then one per minute. `cmd/lever` builds one limiter from this pair and shares it between `ControlDeps.Rate` and the background sweeper. |
| `LEVER_NOTIFY_QUEUE_INTERVAL` | `5s` | How often the notification worker asks `notification_queue` for a batch. Any Go duration; must be **greater than zero** — zero means the queue never drains, every row sits pending forever, and `POST /v1/notifications` still answers `202` for a notification nothing will send. It is a latency floor rather than a throughput setting: every other number in the delivery path is a constant beside its use in `internal/notify`. See `docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md`. |
| `LEVER_DISCORD_WEBHOOK` | *(unset)* | The Discord incoming-webhook URL, **whole** — the webhook id and the token are both path segments of one credential. Unset ⇒ the channel is off and a fan-out skips it. Never logged: the URL is a bearer credential in URL form. |
| `LEVER_SLACK_WEBHOOK` | *(unset)* | The Slack incoming-webhook URL. Unset ⇒ the channel is off. Never logged, for the same reason. |
| `LEVER_PUSHOVER_TOKEN` | *(unset)* | Pushover's application token. Unset ⇒ the channel is off. |
| `LEVER_PUSHOVER_USER` | *(unset)* | Pushover's user key. **Both** Pushover variables are required; one without the other is a channel that cannot deliver. Never logged — it names a human. |
| `LEVER_SESSION_SWEEP_INTERVAL` | `1h` | How often expired session rows are deleted. Any Go duration; must be greater than zero. |
| `LEVER_STORAGE_STAT_INTERVAL` | `1h` | How often lever probes `sync_records`' storage and autovacuum state and writes **one INFO line**: the three sizes split so TOAST is visible (`heap_bytes`, `toast_bytes`, `total_bytes`), the dead-tuple count, the HOT rate, when autovacuum last ran, and `tripwire` — whether the table is above autovacuum's **own** trigger (threshold `50` + `0.2 × reltuples`). Any Go duration; must be **greater than zero**, because zero means the table is never measured. The default is an hour because of the *subject*: the two TABLE sweeps are 1 h and 24 h, while the two in-memory knobs are 15 s and 5 s — a lease or an outbox goes stale in seconds, a table's byte count moves over hours. **Its read site is a log line and nothing scrapes it** — there is no `/metrics` endpoint and no registry in this tree, so the value configures how often one line is written and the line *is* the metric. One probe is capped at **2 s** whatever this is, because `pg_relation_size` takes `ACCESS SHARE` and so blocks behind any `ACCESS EXCLUSIVE` holder, and the sweeper joins third in a serial join chain the process cannot exit past. The tripwire is **local policy and not a community standard**: PostgreSQL publishes no bloat threshold, the published figures span 10% to "above 100%" and disagree because their denominators differ, so what `tripwire: true` says is that autovacuum has not kept up rather than that some vendor drew a line at 20%. |
| `LEVER_SESSION_TTL` | `24h` | How long a signed-in browser's session lives. Any Go duration; must be greater than zero. |
| `LEVER_SETTINGS_MASTER_KEY` | *(unset)* | The master key the per-user data-encryption keys are derived from, so `user_settings.settings` reaches Postgres as AES-256-GCM ciphertext and never as plaintext. Either a raw 32-byte value or its 44-character base64 encoding (`openssl rand -base64 32`); anything else is a startup error. There is **no default** — a default key would be a hardcoded secret. Unset ⇒ settings sync is un-configured and `GET`/`PUT /v1/settings` answer `503`. Never logged and never echoed in an error. **Losing it loses every user's settings document permanently**: there is no recovery path, so back it up somewhere that is not this host — but rotating it IS possible, via `lever rewrap`, which must run BEFORE the key changes; changing the key without it is a data-loss event, not a rotation (`docs/decisions/0010-settings-key-rotation-and-re-wrap.md`). Note what it does and does not buy — a storage-layer leak (a dump, a snapshot, a replica, a stolen disk) yields ciphertext, but anything that reads the lever *process* (its memory, its environment — whoever can become the `lever` user or root reads it through `/proc/<pid>/environ` or `ps eww`, whatever the file's mode — or its logs after a bug) yields the plaintext. |
| `LEVER_SHUTDOWN_TIMEOUT` | `10s` | Ceiling on graceful HTTP shutdown. Any Go duration. |
| `LEVER_TRUSTED_PROXIES` | *(unset)* | Comma-separated CIDR prefixes whose `X-Forwarded-For` lever believes. Unset ⇒ trust nothing, so the client address is the TCP peer. A malformed prefix is a startup error. **This one variable does two jobs at once:** it is what `prod`'s plaintext refusal accepts as "a reverse proxy is in front", *and* it is what makes lever believe `X-Forwarded-For`. So do not set it merely to silence the guard — that re-opens the spoofing class `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md` closes. Set it to the proxy's real address, or fix the topology instead. |
| `LEVER_BASE_URL` | `http://localhost:8080` | Externally reachable URL. Recorded in the startup log line; the session cookie's base URL and the website's cross-origin protection use it. Under `LEVER_ENV=prod` it is checked against the listener: plaintext with a non-loopback `LEVER_ADDRESS` and no `LEVER_TRUSTED_PROXIES` fails startup — or set this to an `https://` URL, which is accepted whatever the listener does. Nothing builds a notification or pairing link from it yet. |
| `LEVER_SMTP_HOST` | *(unset)* | SMTP host. Unset ⇒ notifications go to the log. |
| `LEVER_SMTP_PORT` | `587` | SMTP port. |
| `LEVER_SMTP_USERNAME` | *(unset)* | SMTP auth user. |
| `LEVER_SMTP_PASSWORD` | *(unset)* | SMTP auth secret. Never logged, never echoed in an error. |
| `LEVER_SMTP_FROM` | *(unset)* | From address. Required when `LEVER_SMTP_HOST` is set. |
| `LEVER_SMTP_CA_FILE` | *(unset)* | Path to a PEM bundle of trust anchors for STARTTLS. Unset ⇒ uses the host root set. Set ⇒ trusts ONLY that PEM bundle (replaces, not merges, with host roots). Read once at boot; must contain at least one PEM certificate. An unreadable path or a file with no PEM certificate refuses startup. Not a secret — renders at its real value in the startup log. |

The startup log line prints the whole table with `LEVER_DATABASE_URL`,
`LEVER_SMTP_PASSWORD`, `LEVER_SETTINGS_MASTER_KEY`, every OIDC client secret and
all four channel credentials (`LEVER_DISCORD_WEBHOOK`, `LEVER_SLACK_WEBHOOK`,
`LEVER_PUSHOVER_TOKEN`, `LEVER_PUSHOVER_USER`) masked as `[set]`/`[unset]`, so
that line is safe to paste into an incident thread. It carries a
`dead_letters: N` count beside it as well, read once at boot: the parked-row
count is the operator's only signal that a notification gave up, and lever has
no metrics to ask instead.

Every request is logged as one JSON record — `method`, `path` (never the query
string, so a token in a URL cannot reach the log), `status`, `duration`,
`duration_ms`, `request_id`, `bytes`, `remote`, `route` — and the id is echoed
back in `X-Request-ID`, honouring a caller-supplied one.

The logs are not the only operational surface: `/healthz` and `/readyz` split the
question in two, and neither route carries a limit, a budget or auth, because a
probe that can be refused cannot see an outage. `/healthz` is LIVENESS — static,
touches nothing, never fails — so an uptime monitor deciding whether the process
is alive polls it. `/readyz` is READINESS and MAY answer 503 when the store does
not answer, so a probe deciding whether to route traffic here polls that one.

A rejected claim writes a second record: one `WARN` with `msg "claim rejected"`
and five fields — `reason` (`over_budget`, `bad_request`, `code_consumed`,
`code_unusable`, `internal`), `status`, `route`, `remote`, `request_id`. It
carries no pairing code and no hash of one, and no request body. A refused claim
therefore produces two records: the request record at `INFO` and this one at
`WARN`, so the rejection is findable by `level=warn` without changing the request
record's field set.

The client address is not trusted from headers by default: lever reads
`X-Forwarded-For` only from a peer listed in `LEVER_TRUSTED_PROXIES`, and the
TCP peer is the address everywhere else. `chi`'s `RealIP` middleware is not in
the chain — a lever-owned resolver (`internal/server`'s `clientip.go`) makes the
call, and a direct-exposed deployment needs no edge configuration to be correct.

`POST /v1/pairing/claim` is one of two routes with an attempt budget: `LEVER_CLAIM_BURST`
5 plus `LEVER_CLAIM_INTERVAL` 2m over a 600 s window is ten attempts per code
lifetime per client address, after which lever answers 429 with a JSON body and a
whole-second `Retry-After` rounded up — and with **no** `Retry-After` at all when
the wait would be longer than 600 s, or when it is zero, because a header
promising 9223372036 seconds is a worse lie than none and `Retry-After: 0` is an
instruction to retry immediately on the one route whose job is not to. Set either
`LEVER_CLAIM_BURST` or `LEVER_CLAIM_INTERVAL` to zero and the budget is disabled
entirely.

The budget does **not** protect against guessing a code: codes are 256 bits, so
guessing is dead at every constructible rate. What it bounds is the resource cost
of a wrong guess — a transaction and two round trips against a 10-connection pool
that `ThrottleBacklog`'s 256-way ceiling would otherwise let 256 concurrent
claims occupy — and the audit trail.

Its key is the client address, and that address is the one the resolver in
`internal/server`'s `clientip.go` resolved: the TCP peer by default, and
`X-Forwarded-For` believed only when the peer is a configured trusted proxy.
The address is still an unverified claim about a network path — a rate bound, not
an identity — but it is no longer renameable by anyone who is not a proxy lever
trusts. An IPv6 client's key is then masked to its `/64` before it reaches the
bucket — `internal/server`'s `clientkey.go` does the masking — because one IPv6
host mints unbounded addresses inside its `/64` (SLAAC privacy addresses, renewed
every day or so) and would otherwise win a fresh bucket per request; the same
`/64` key applies to the login budget. IPv4, v4-mapped and zoned addresses are
deliberately left untouched. The login budget (`LEVER_LOGIN_BURST`/`LEVER_LOGIN_INTERVAL`)
is the second instance, mounted on the website's `/auth/login` leaf alone; the callback
carries none.

So tuning `LEVER_CLAIM_BURST` against an IPv6 client means tuning it against that
client's whole `/64`, not one address: every address the host presents inside the
`/64` spends from the same bucket. That is the intended bound — it is the tightest
one SLAAC cannot rotate out of — but it is the granularity the variable actually
controls.

That same resolved address is the `remote` field of both log records above: the
TCP peer's `host:port` by default, or one `X-Forwarded-For` hop when a declared
proxy sent the request. It keeps the port — the granularity an address-keyed
budget partitions on — rather than being stripped to a bare address. Both
rejection records follow that rule and carry the RESOLVED address, port
included, even when the budget keyed on the `/64` mask — the mask is a key,
never a fact an operator searches a log by.

## Project layout

```
cmd/lever/              main: config → store → notifier → router → serve → graceful stop.
                        The only package that calls os.Exit. Owns -migrate. Also
                        the composition root for the website: web.go (its four
                        adapter types — minter, device lister, provisioner and
                        the user-store mapping — plus
                        buildOIDC/buildUsers/buildSessions/buildWeb), login_budget.go (the
                        second attempt budget and the middleware that renders it)
                        and sweepers.go (the session sweeper, the
                        pairing-code sweeper, and the one function
                        that owns and starts every background goroutine)
                        with sweepers_join.go (the group it hands back, the
                        eight joins, and the argument for their order).
cmd/lever/sweeper_storage.go  ONE member of that set: the storage tripwire,
                        and the one that reads the catalog rather than a
                        table. One INFO line per LEVER_STORAGE_STAT_INTERVAL
                        over sync_records' three sizes split so TOAST is
                        visible, its dead-tuple count and a tri-state
                        `tripwire` (1 above autovacuum's trigger, 0 below,
                        -1 unknown because reltuples is still the sentinel).
                        It MEASURES and reclaims nothing, and when the
                        tripwire reads 1 the operator's next step is
                        docs/runbooks/sync-records-storage.md.
internal/config/        LEVER_* environment parsing and validation. A leaf: it
                        imports nothing of ours, everything may import it.
internal/server/        The HTTP edge. server.go (Server, Deps, New, Start,
                        Serve, Shutdown), routes.go (the route table, and the
                        website's mount at "/"), middleware.go (request id, slog
                        request log, panic recovery), respond.go (the JSON
                        response helper and the Retry-After cap),
                        handlers_health.go, handlers_readiness.go (the /readyz
                        ping and the readiness body), handlers_seams.go,
                        handlers_pairing.go (the claim route, its status taxonomy
                        and its per-request deadline), handlers_devices.go (the
                        two self-management routes), clientip.go (the client
                        address rule) and claim_budget.go (the attempt-budget
                        middleware, mounted on that one leaf).
internal/web/           The website: the HTML views, the human session that
                        authenticates them, the front door (login, the
                        per-provider start, the callback, logout) and the mint
                        form — POST /mint is the mint route's home, behind
                        RequireHumanSession. routes.go owns
                        WebsiteConfig and NewRouter; device_lister.go declares the
                        Minter, DeviceLister and Provisioner seams; session.go
                        owns SessionService and SessionStore. It imports
                        internal/config and internal/oidc only, so every adapter
                        between its seams and the implementations behind them
                        lives in cmd/lever.
internal/oidc/          The OIDC client: discovery, PKCE, state and nonce, the
                        constant-time state comparison and the ID-token
                        verification, behind go-oidc. registry.go owns the
                        per-provider Registry the website reads.
internal/auth/          Pairing codes, device tokens, hashing, the
                        RequireDeviceToken middleware, the device self-read, and
                        UserService.Provision — the writer that populates `users`.
                        (This block used to call the pairing service "a declared
                        seam returning ErrNotImplemented"; that was already stale
                        on main before the front door — PairingService mints and
                        claims — and ARCHITECTURE.md contradicted it. Retired
                        here, in passing.)
internal/ratelimit/     The attempt budgets — the claim one and the login one,
                        both built from config.AttemptBudget: one token bucket per
                        client address over golang.org/x/time/rate, plus the
                        sweeper that evicts idle ones. It returns a Decision; it
                        never writes a response.
internal/settings/      The at-rest cipher for synced settings documents:
                        AES-256-GCM over a per-user key derived from
                        LEVER_SETTINGS_MASTER_KEY, with the user id bound into the
                        AAD. A leaf, and stdlib-only, so it costs nothing against
                        the settled direct-dependency count. It renders no status
                        and never canonicalises.
internal/sync/          The end-to-end encryption seam for total sync: the vault
                        key's PBKDF2-HMAC-SHA-256 derivation and the record seal
                        (AES-256-GCM with `user_id` and `record_id` in the AAD),
                        plus the two byte layouts that make browser and server
                        agree on the wire format. A leaf, stdlib-only — and
                        NOTHING IMPORTS IT, which is the point rather than a gap:
                        it is the SPECIFICATION the browser's WebCrypto copy is
                        checked against (ADR 0007), so it must stay unimported.
internal/cmd/mintpair/  A developer tool, not a shipped command: mints one
                        OWNERLESS pairing code and prints it to stdout alone, so
                        the no-owner path can be reproduced without a browser, a
                        provider or a session. It adds no flag to lever.
cmd/lever/rewrap.go     The settings-key rotation tool, a subcommand of lever
                        itself: `lever rewrap` opens every user_settings row
                        under the OLD master key, seals the plaintext under the
                        NEW one, and writes it back at a version bump. Offline,
                        unlocked, idempotent (a row already under the new key is
                        skipped), and re-runnable; exit is non-zero when any row
                        failed. See ADR 0010 and
                        docs/runbooks/settings-key-compromise.md.
internal/notify/        The Notifier interface (notifier.go) plus one file per
                        channel: email.go (the SMTP transport, its own unconditional
                        socket deadline) and log.go. retry.go is a DECORATOR over
                        the interface rather than a channel, and cmd/lever wraps
                        the email branch in it. A new channel is a new file.
internal/store/         The Store interface, the pgx PG implementation (the
                        device self-read, the users and sessions rows included),
                        and Disabled for the no-database case.
internal/store/migrations/  Embedded .sql files and the small runner that
                        applies them in filename order.
docs/key-inventory.md  The settings master key's entry in the tree's key-state
                        ledger: where it lives, what rotates it, and the
                        permanent loss mode attached to it. Kept beside the code
                        it documents, not inside ADR prose.
```

Dependency direction is one way — `cmd/lever` reaches everything; `server` →
`auth`/`config`/`notify`/`ratelimit`/`settings`/`store` (store for its `Store`
seam and its configuration, settings for the at-rest cipher the settings routes
seal through); `web` → `oidc`/`config` — with `config` a leaf everything may
import, and the website reaching the router as a plain `http.Handler` on
`server.Deps` rather than an import. Handlers never
import `pgx`. The rules, the full graph, how to add an endpoint / a route-scoped
middleware / a channel /
a migration, and the additive-only migration policy — what "no down migrations"
means, and why nothing unwinds the schema — are in
**[ARCHITECTURE.md](ARCHITECTURE.md)**.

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
  Built and run by hand with `make docker-build` and a container run on a machine
  with a container runtime — `make docker-build` uses docker or podman, whichever is
  present, like `make db-up`. It serves `/healthz`, runs as uid 65532, and exits on
  SIGTERM without escalation. CI does not build the image; `make docker-build`
  is the local proof.
- systemd: `lever.service`, with hardening and install instructions at the top.

### Sending mail: two settings that must agree

A paired device's notification reaches a human only if **both** of these are true, and neither one
fails loudly when it is not:

1. **`LEVER_SMTP_HOST` and `LEVER_SMTP_FROM` are set.** Unset ⇒ notifications go to the **log**
   instead of the air, which is why lever boots and works end to end before mail is configured.
2. **Your OIDC provider sends `email_verified: true` for the human.** lever does not accept a
   notification recipient from a device — it resolves the owning human's address from `users.email`
   and delivers only when that address is **verified**. ADR 0008
   (`docs/decisions/0008-users-email-and-the-oidc-email-scope.md`) is the record of that gate and of
   its cost. This is the one that bites: **authentik from 2025.10 ships `email_verified` as
   `false` by default**, so a deployment built from lever's own documented example provider sends
   **no mail at all**, silently, with every request answering `204 No Content`.

`204` is deliberately indistinguishable whether the mail went or the recipient could not be
resolved — the alternative would tell a caller which humans have unverified addresses — so **a
`204` is not evidence that mail was sent.** When lever appears to send nothing, check the provider's
address-verification setting **before** checking lever's code or its SMTP settings; the lookup logs
nothing about the recipient either, by the same rule.

**AND A `202` IS NOT EITHER, which is the sentence this section did not have before the queue
landed.** A `202` means the row was written to `notification_queue` and a worker has not necessarily
claimed it, let alone delivered it — so the two statuses that look like "success and nothing
happened" are both about a send lever has not observed. What a `202` DOES buy is durability: the
notification survives a restart, and a retryable channel failure is retried rather than dropped
immediately. The retry is bounded: `QueueNext` in `internal/notify/queue_policy.go` parks a row when
its attempt budget is exhausted, and permanent verdicts park on the first attempt rather than
spending that budget.

**THE RETRY, stated precisely rather than aspirationally, because this sentence used to claim more
than the code delivered.** A retryable failure — a 5xx, a timeout, a DNS failure, a refused
connection, a TLS failure, or a 429 — reschedules the row to `pending` with a `not_before` and the
worker pauses. The backoff is `fullJitter` in `internal/notify/queue_policy.go`: a random duration in
`[0, min(QueueBackoffCap, QueueBackoffBase*2^(attempt-1))]`. **Only a 429 uses `Retry-After` as a
floor**, so its wait is `max(jitter, RetryAfter)`; a 5xx's `RetryAfter` is recorded on the outcome but
is not used as that floor. The row is retried up to the attempt cap (8), which `notify.QueueMaxAttempts`
— the number the WORKER compares the durable `send_attempts` counter against — and the migration's
`max_attempts` default both spell, and then PARKED, which is the `dead_letters: N` boot count and the
parked-row ERROR line — so "retried rather than dropped" means "retried up to a cap and then
dead-lettered where an operator can see it", never "dropped silently" or guaranteed delivered. A
PERMANENT verdict — a 4xx other than 429, a redirect, a revoked webhook — parks on the FIRST attempt
rather than burning the budget on an answer that cannot change. A row whose worker died mid-send is
reclaimed once its lease expires: the claim increments `attempts` as the claim fence while
`send_attempts` carries forward the provider budget the row already spent, so reclamation does not
grant a fresh provider budget.

**THE ATTEMPT CAP MEANS PROVIDER SENDS, NOT CLAIMS (ADR 0018).** The queue carries three counters:
`attempts` (the claim/fence counter, incremented on every claim including reclamation), `send_attempts`
(the provider-send budget, incremented only by the fenced `MarkSendAttempted` authorization immediately
before a provider send), and `infra_attempts` (the pre-send infrastructure count). Only `send_attempts`
is compared against the cap. A confirmed pre-send infrastructure failure — an address lookup, per-user
resolver, lease refresh, or send-authorization error — reschedules the row with full-jitter
infrastructure backoff and increments `infra_attempts`, never `send_attempts`, and never parks the row:
there is no infrastructure cap and no infrastructure dead-letter class. Repeated claims during a
credential resolver outage therefore cannot park an accepted notification as `attempts_exhausted`
without a provider having been tried. A process crash between a successful send authorization and the
provider send conservatively consumes one send attempt — the unavoidable at-least-once window.

**WHAT A RETRY CANNOT DO, and the limit is structural rather than a gap.** ADR 0009's narrower
claim is at-least-once **to the channel, with a duplicate window on a worker crash**, not an
unconditional end-to-end delivery guarantee: a crash between the claim and the terminal statement
means the row is claimed again by the next process and MAY be delivered twice. None of the three
channels offers an idempotency key (Discord's nonce is a Create-Message field rather than a webhook
field, Pushover's timestamp is display-only, and Slack has neither). The attempt cap also bounds the
retry: a channel that is down for longer than eight provider sends' worth of backoff still ends
parked. Infrastructure-only retries are different: they have no cap and never park a row, and
infrastructure-only rows are not covered by the 14-day terminal purge — a row stuck in `pending` or
`sending` during a prolonged outage is never purged and is invisible to the `dead_letters: N` boot
count. No new operator route or manual replay is introduced.

To check the transport independently of all that, `POST /v1/notifications/test` takes an address in
its request body and sends SYNCHRONOUSLY, so it needs no provisioned human and no verified `users`
row.

**AND IT DOES NOT PROVE SMTP, which is the correction this section needed.** The probe submits to
the deployment's whole notifier, and since the fan-out landed that notifier is a `*notify.Fanout`
over EVERY configured channel: the `to` in the body is DISCARDED on every channel except email, and
a Discord 204 on the way back means Discord answered, not that lever's SMTP relay does. What the
probe proves is that the deployment's channel set answers at all, and on a deployment with no
channel configured it proves the log notifier works — which is the boots-with-nothing-configured
property rather than a transport check. To check SMTP specifically, configure nothing but
`LEVER_SMTP_HOST`/`LEVER_SMTP_FROM` so email is the only channel in the fan-out.

The supported topology is **TLS terminated by a reverse proxy you operate**, which forwards to
`LEVER_ADDRESS` (`:8080` by default). lever never terminates TLS: it has no certificate setting,
no ACME client and no TLS listener, so put the proxy in front of it rather than looking for one
of those settings here. Set `LEVER_TRUSTED_PROXIES` to the proxy's address (a CIDR prefix) so
the client address lever sees and keys its attempt budgets on is the real one and not the proxy's.
`LEVER_ENV=prod` then refuses a plaintext `LEVER_BASE_URL` when the listener is not
loopback-bound and no proxy is declared — and what decides is the **listener's bind address**,
not the base URL's host: `http://lever.example.com` on `:8080` fails, while the same URL on
`127.0.0.1:8080` starts, because on loopback only a same-host proxy can reach it. The proxy owns
HSTS and the HTTP→HTTPS redirect, because the component that terminates TLS is the component that
knows the scheme. Note also that lever reads `X-Forwarded-For` and **only** `X-Forwarded-For`: a
proxy configured to emit RFC 7239's `Forwarded:` instead leaves every request attributed to the
proxy's own address, and every client sharing one attempt-budget bucket.

One thing about that refusal is worth knowing before you meet it: the guard's proxy rule is a
**declaration** check, not a match check. Any non-empty `LEVER_TRUSTED_PROXIES` list satisfies it,
because lever cannot see the network at boot — it has no way to ask whether the peer that just
connected really is in front of a proxy, so the operator's declaration is what settles what the
process cannot. The rule is not "does a proxy actually exist"; it is "did the operator say one is
in front". Which is exactly why the `LEVER_TRUSTED_PROXIES` row warns against setting the variable
to silence the guard: the declaration silences the guard and simultaneously teaches lever to believe
`X-Forwarded-For` from whatever you listed.
