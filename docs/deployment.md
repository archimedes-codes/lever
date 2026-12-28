# Deploying lever: the database leg's TLS

**Subject of this document: `LEVER_DATABASE_URL`'s TLS posture in a production deployment** —
what lever refuses, where a CA file goes, what the refusal does not cover, and what the setting
does not buy. The decision behind every sentence here is
**ADR 0013** (`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`); the code is
`internal/config/config_dbtls.go`. This page is the operator's half of that record: ADR 0013 says
*why*, this file says *what you do about it*.

This page is scoped to that one env var and carries no capacity or disk section, so
it links two documents that are a separate class from it rather than summarising
either.

For the settings master key's own story — where it lives, what rotating it costs — see
`docs/runbooks/settings-key-compromise.md`. This page does not repeat it.
For the storage tripwire's log line and what to do when it fires, see
`docs/runbooks/sync-records-storage.md`, which is the one document in `docs/` about
disk.

---

## 1. What the DB leg's TLS policy is

**lever implements no TLS on the database leg — no `TLSConfig` of its own, no certificate handling,
no new setting — and adds exactly one thing: a boot refusal.** Under `LEVER_ENV=prod`,
`checkDatabaseTLS` (`internal/config/config_dbtls.go`, wired into `config_load.go`'s tail beside
`checkProdExposure`) refuses to start when `LEVER_DATABASE_URL` names a TLS posture lever cannot
verify. Under `LEVER_ENV=dev` — the default — nothing changes at all: the documented quickstart,
`make db-up`, the CI service and the whole test suite keep booting exactly as before. That is
ADR 0004's split taken to its enforced half for the second leg: the topology stays the operator's,
and an explicit contradiction at boot is refused rather than warned about. The floor a `prod` URL
must meet is `verify-ca`-equivalent, and **`require` is not it** — `require` encrypts without
authenticating (`pgconn/config.go:989-997`), which is the one claim ADR 0013 exists to stop any
document making. The one thing that raises `require` above the floor is a root certificate, and
§3 way 2 is the other way up: `sslrootcert=system` satisfies the floor by itself.

## 2. The refusal, and its exact wording

If you hit this, the startup fails and the message is verbatim this (the `*config.Error` rendered by
`config.Error()`, which prefixes `config: LEVER_DATABASE_URL is invalid: ` and appends
` (got %q)` only for non-sensitive variables — the URL is sensitive, so `Value` stays empty and
nothing of yours is echoed):

```
config: LEVER_DATABASE_URL is invalid: must not carry a database leg whose TLS lever cannot verify when LEVER_ENV=prod, because the leg would cross the network unverified: names no verifying sslmode, or names require/prefer/allow/disable without a root certificate, or spells one of those keys more than once (LEVER_DATABASE_URL names sslmode, sslrootcert and ssl once each so the posture is unambiguous). Add sslmode=verify-full (or verify-ca) plus sslrootcert=/path/to/ca.pem to LEVER_DATABASE_URL; or use sslrootcert=system if the CA is in the system trust store — on its own it is enough, because pgx promotes it to verify-full — or leave LEVER_DATABASE_URL empty if this deployment should run without a database
```

Search that text in journald (`journalctl -u lever -o cat`) or in a boot log and it lands here,
because the message names no host, no password and no mode you happened to choose — those are the
parts that would be secrets.

## 3. The three ways out

The refusal's own `Detail` names them, in this order, and each is a distinct action rather than a
degree of the same one:

1. **`sslmode=verify-full` plus `sslrootcert=/path/to/ca.pem`** — verifies the server's chain
   *and* its hostname. This is the recommended setting and the only mode that resists a network
   attacker holding a certificate issued for a different name.
   `?sslmode=verify-full&sslrootcert=/etc/lever/db-ca.pem`
2. **`sslrootcert=system`** — the system trust store instead of a file. Note what pgx does with it:
   `sslrootcert=system` calls `x509.SystemCertPool()` and **promotes `sslmode` to `verify-full`**
   (`pgconn/config.go:954-982`; the promotion is the one statement at `:965`), so it satisfies the rule
   on its own — no `sslmode` needed, and **lever's rule accepts it on its own too**. That last clause is
   a measured fix, not an assumption: the guard used to refuse this exact URL while the refusal's own
   message recommended it, so an operator who followed the error text was refused again. It is pinned
   now by `TestCheckDatabaseTLSAcceptsTheRemedyItsOwnDetailRecommends`
   (`internal/config/config_dbtls_test.go`), which drives the URL through the guard under `prod`.
   The promotion has one boundary worth knowing: `sslmode=disable&sslrootcert=system` is **not**
   rescued, because `disable` returns from pgx's switch (`:985-986`) with the value `:965` just wrote —
   so a `disable` beside a root cert is still plaintext, and still refused. And the promotion applies
   to `prefer` and `allow` as well as to an absent `sslmode`, because `:965` runs before the switch
   that would have made them unverified. Either way it also means the hostname must match a
   certificate a *public* CA issued. See §5 before reaching for it.
3. **Leave `LEVER_DATABASE_URL` empty** — no leg configured, nothing to vouch for, and the refusal
   does not fire. This is not an escape hatch, it is the documented store-less deployment: lever
   answers `/healthz` and runs the store-less paths (`AGENTS.md`'s invariant).

The two accepted modes are `verify-full` and `verify-ca`. `verify-ca` verifies the chain and
**not** the hostname, so it stops a rogue server on the path and not a mis-issued or stolen
certificate. `disable`, `allow`, `prefer` and `require` are all refused on their own; so is **an
absent `sslmode`**, because absent is not plaintext — it is `prefer`, unverified TLS *with a
plaintext fallback* (`pgconn/config.go:937-940`, `:1092-1094`). Two things sit above that list and
are not modes: a root certificate promotes `require` to `verify-ca` (way 1), and the literal
`sslrootcert=system` promotes anything but `disable` to `verify-full` (way 2).

### 3.1 A repeated key is refused, whatever its values

**`sslmode`, `sslrootcert` and `ssl` may each be spelled ONCE.** A URL that repeats one of them is
refused even when every occurrence is a verifying mode — `?sslmode=verify-full&sslmode=verify-full`
does not boot, and neither does `?sslmode=verify-full&sslrootcert=/a.pem&sslrootcert=/b.pem`.

The reason is that Go and pgx disagree about which occurrence wins, and lever will not become
pgx's parser to find out. `url.Values.Get` returns the **first** value for a repeated key; pgx
assigns once per pair and keeps the **last** (`pgconn/parse_url.go:281`, under the "last occurrence
wins" comment at `:222`). Measured against the pinned `pgx/v5@v5.13.0`:

| `LEVER_DATABASE_URL` query | what lever's guard read | what pgx actually did |
|---|---|---|
| `?sslmode=verify-full&sslmode=disable` | `verify-full` — **accepted** | `TLSConfig = nil` — **no TLS at all** |
| `?sslmode=disable&sslmode=verify-full` | `disable` — refused | `verify-full` — over-refusal, safe |

The first row is the reason the rule refuses in both directions. Reading only the first
occurrence would have let prod boot and connect **in plaintext**, and the only way to know which
row you were on is to reimplement pgx's query parser inside a config validator. Refusing costs an
operator one edit — spell the key once — and needs no fork. The same ambiguity applies to a
repeated `sslrootcert`: two candidate CA files, and the guard cannot say which one pgx reads,
which for a trust anchor is the whole question.

`ssl` is in the list because pgx rewrites it (§3 way 2's neighbour): a trailing `ssl=true` becomes
`sslmode=require` (`pgconn/parse_url.go:284-289`), so `?sslmode=verify-full&ssl=true` is a URL
whose `sslmode` reads `verify-full` and whose connection is unverified — measured. A repeated
`ssl` is refused by the rule above. **A single `sslmode=verify-full&ssl=true` is NOT refused**, and
that is a named residual rather than an oversight: closing it means parsing `ssl` in a query read,
which is the fork this rule exists to avoid. Drop the `ssl=` key and name the mode instead.

## 4. Where the CA file goes

**`/etc/lever/db-ca.pem`, beside `/etc/lever/lever.env`, and read-only is enough.**

```
sudo install -m 0644 -o root -g root /path/to/your-db-ca.pem /etc/lever/db-ca.pem
```

- **Mode `0644 root:root` is correct for a CA bundle.** It is not a secret: a certificate bundle
  contains public keys and no private material. Do not confuse it with the `0640 root:lever` env
  file beside it, which carries the database password, the SMTP password and the settings master
  key — that file's mode is load-bearing and `lever.service:13-30` argues it at length.
- **`ProtectSystem=strict` (`lever.service:69`) already mounts the whole filesystem hierarchy
  read-only**, so the file needs no special treatment to be *read*. pgx's only access to it is
  `os.ReadFile(caPath)` (`pgconn/config.go:969`) — one read at parse time, no write, no lock, no
  re-read.
- **`ReadWritePaths` MUST NOT be widened to make room for this file.** `lever.service:72-75` names
  `ReadWritePaths=/var/lib/lever` as the unit's *only* writable path, and widening it to `/etc/lever`
  to "let lever update the CA" would hand the `0640 root:lever` env file — SMTP password, settings
  master key, database URL — to the lever process, undoing the 30-line argument at `lever.service:13-30`
  with one line. There is no code path that writes to `sslrootcert`; if a future card genuinely needs
  one, it is a new card that re-argues `lever.service`'s hardening block, not a flag turned here.
- Rotate the file by replacing it and restarting, per §6.

## 5. The system trust store, and what it does and does not cover

`gcr.io/distroless/static-debian12:nonroot` (`Dockerfile:43`) ships a CA bundle and the Go runtime
reads it through `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`, so **`sslrootcert=system` works
against a public CA with no image change** — no `COPY` of a CA, no init container, no mount.

**UNVERIFIED: the image's actual contents were read from upstream build files, not pulled —
`skopeo inspect` timed out and no Docker daemon was present.** So the claim above is what the base
image's build files say and what the Go runtime does with them, not a measurement on this host.
Re-measure before you rely on it in an incident.

What breaks against a **private** CA is not silence, and that is worth saying plainly: a
`verify-ca` or `verify-full` connection to a server whose certificate your trust store does not
carry **fails at first connect, loudly** — `openPool` connects and pings, so a bad CA is a startup
error naming an x509 verification failure, not a service that appears healthy.

What breaks **silently** is `prefer`, which is what an absent `sslmode` gives you. `prefer` sets
`InsecureSkipVerify` **and returns a plaintext second config to fall back to**
(`pgconn/config.go:987-988`, `:1092-1094` — the `prefer` case at `:1093-1094`), so a private-CA server
connects fine — with no verification at all — and nothing in lever's own output says so, because
`Config.Safe()` masks the whole URL as `[set]` in the startup line — `Safe()`'s
`"LEVER_DATABASE_URL"` entry is `secret(...)`, and the literal lives in `Safe()`'s own `redacted`
constant, which is `"[set]"` (`internal/config/config.go`, cited by name with no line number: the
map entry and the literal are two declarations apart, and a name covers both). A
`[set]` tells you a URL is configured. It tells you nothing about its posture. That is why the refusal
reads the URL rather than trusting the log line.

## 6. Rotation: a rotated CA needs a RESTART

The asymmetry is in the driver, and it is the operational surprise of this page:

- **Root CA certificates are read ONCE, at parse.** `os.ReadFile(caPath)` at
  `pgconn/config.go:969` runs inside `ParseConfig`, which `internal/store` calls once when it builds
  the pool. The bytes are in the process for its lifetime.
- **Client certificates reload per handshake.** pgx installs a
  `clientCertificateLoaders` closure for `sslcert`/`sslkey` (`pgconn/config.go:1064-1080`), so a
  *client* certificate rotation is picked up without a restart. Do not generalise that to the CA.

So: **replace the CA file, then restart the unit** (`systemctl restart lever`). A deploy that
swaps the file and does not restart keeps verifying against the old trust anchor.

**And a restart that picks up a wrong CA takes lever DOWN, at boot, loudly.** The mechanism is
`openPool` (`internal/store/store.go`): it calls `pool.Ping(ctx)`, and on error closes the pool it
just built and returns the failure. `store.Open` passes that error to `cmd/lever`'s `run`, which
logs it and exits non-zero — so the unit does not come up. A CA that cannot verify the server's
current certificate cannot pass that ping, because the ping is a real connection and a real
handshake.

`MinConns: 0` does not skip the check, and this is the sentence that used to get it wrong: an
earlier revision of this paragraph claimed the empty pool meant a bad CA "does not show itself at
deploy time" and that "the first user request pays it". **That was backwards** — the advice it
carried ("do the restart later, separately") would have taken a working deployment down on a
schedule. `MinConns: 0` means the pool holds no *warm* connections at rest, which is what lets
lever boot with the URL unset at all (`store.go`'s own comment on `MinConns`); `Ping` opens a
connection anyway. The check is the first thing that happens, not the last.

The actionable advice survives, for the opposite reason: **verify the file's contents against a
known-good copy and restart the unit in the same change** — not because a bad CA would surface
later, but because it surfaces *immediately and takes the service with it*. Keep the previous file
to hand so the rollback is one command, and treat the restart as part of the change that swaps the
file rather than as an errand for later.

## 7. The three limits, named

These are ADR 0013's limits, reproduced because an operator reading this page will meet them
before they meet the ADR. Each is a property of *where the rule sits*, not an oversight to file.

**Limit 1 — `PGSSLMODE`, `PGSERVICE`, `~/.postgresql/root.crt` defeat the rule.** pgx merges
settings in the order `defaults < env < service < connection string` (`pgconn/config.go:455`, with
the environment mapping at `:739-779`) and then discards `sslmode` from the merged settings after
parsing (`:543`). The rule reads `LEVER_DATABASE_URL` and nothing else, so **an operator can set
`PGSSLMODE=disable` in `/etc/lever/lever.env` — the very file `EnvironmentFile=` points at — and
the prod refusal never sees it.** Same for a `~/.postgresql/root.crt` or a `PGSERVICE` entry.
*ADR 0013, "What this decision does NOT close" §1.* Closing it needs
`pgxpool.ParseConfigWithOptions` with `ConnStringAllowedKeys`, which is a second place the rule
would live; ADR 0013 declined it and filed it as a card of its own.

**Limit 2 — lever cannot tell a Unix socket from a TCP connection.** `sslmode` is ignored entirely
when the *resolved* host is an absolute path (`pgconn/config.go:621-623`), so no uniform floor is
honest across topologies — and pgx resolves the host from `defaultHost()`'s `os.Stat` walk over
`/var/run/postgresql`, `/private/tmp`, `/tmp` (`pgconn/defaults.go:92-106`) *after* parsing, not
from the URL. Mirroring that from a config validator would mean `os.Stat`ing the filesystem at
config time, so **lever refuses a socket-shaped or authority-less URL in prod rather than exempting
it**. See §8, which is where the operator consequence actually lands.
*ADR 0013 §2.*

**Limit 3 — `lever rewrap`'s `-new-key`-supplied branch and `lever queue` are not covered.** Both
deliberately never call `config.Load()` (so a re-wrap or an emergency queue pause cannot fail for an
unrelated broken environment), read `LEVER_DATABASE_URL` with `os.LookupEnv`
(`cmd/lever/rewrap.go`, `cmd/lever/queue_control.go`), validate it with the same
`config.ValidateDatabaseURL` the boot path uses, and build
`&config.Config{DatabaseTimeout: 5 * time.Second}` — so `cfg.Env` is `""` and a prod-gated rule
cannot reach them. `lever rewrap`'s `-new-key`-absent branch *does* inherit the rule, because that
branch calls `config.Load()` (`rewrap_keys.go:225`); `lever -migrate`
(`cmd/lever/migrate.go:49`) and `mintpair` (`internal/cmd/mintpair/main.go:87`) inherit it too.
This is pinned by a regression test rather than by prose:
`TestRewrapNewKeySuppliedBranchDoesNotApplyTheDatabaseTLSRule`
(`cmd/lever/rewrap_keys_test.go`), which asserts the branch's error message contains none of the
rule's signatures. *ADR 0013, "What this decision does NOT close" limit 3.*

## 8. The socket rule — D4's residual, and why lever does not implement it

**pgx ignores every TLS setting when the resolved host is an absolute path**
(`pgconn/config.go:621-623`, "Ignore TLS settings if Unix domain socket like libpq"), and it
resolves the host from `defaultHost()`'s `os.Stat` walk (`pgconn/defaults.go:92-106`) —
`/var/run/postgresql`, then `/private/tmp`, then `/tmp`, then `localhost`.

**Measured** (this machine, Go 1.27.5, `pgx/v5@v5.13.0` — the pinned version in `go.mod`):
`postgres://lever@/lever` and `postgres:///var/run/postgresql/lever` both resolve to
`Host = "/tmp"`, and pgx discards every TLS setting for both. `url.Parse` gives `Hostname() == ""`
for the first (the path lands in `u.Path`), so a URL-shaped predicate cannot even see the socket.
**The same URL therefore means different things on different boxes**, which is the whole reason
there is no socket exemption.

lever's prod rule **cannot** tell a socket from a TCP connection: doing so would mean `os.Stat`ing
the filesystem while validating config, which the plan refused (D4, recorded at length in
`databaseTLSIsVerifying`'s comment). So it **refuses a socket-shaped or authority-less URL rather
than exempting it** — fail-closed.

**And that decision lands on the operator as a rule, which is the residual this section exists to
carry rather than leave in a code comment: DO NOT DEPLOY AN AUTHORITY-LESS
`LEVER_DATABASE_URL` IN PROD.** Write a host. Under `lever.service`'s `PrivateTmp=true`
(`lever.service:71`) the two `/tmp` candidates are namespaced away, so the case that remains is
`/var/run/postgresql` existing on the host — and an explicit `sslmode=verify-full&sslrootcert=…`
satisfies the rule either way, socket or TCP. That is the whole operator action: **name the host and
name the mode.** `UNVERIFIED: whether /var/run/postgresql exists on the deploy host.`

## 9. What TLS on this leg does NOT protect against

`sslmode` is a wire guarantee and nothing more. A verifying mode does not protect you against:

- **a compromised lever host** — an attacker who reads lever's memory, its environment
  (`/proc/<pid>/environ`, `ps eww`, for whoever can become the `lever` user or root) or its logs
  gets the plaintext, whatever the wire says;
- **a compromised database superuser**;
- **a malicious DBA** — the same class as the one above, and the one no client-side setting reaches;
- **a leaked backup** — a dump, a snapshot, a WAL archive, a replica, a stolen cold disk. This is
  what `LEVER_SETTINGS_MASTER_KEY` is for (ADR 0006, ADR 0010); TLS on the leg is not.

The in-transit inventory, carried from ADR 0013 with the two rows the at-rest guarantee hides:

| What crosses the DB leg | At rest | In transit |
|---|---|---|
| `devices.token_hash`, `pairing_codes.code_hash`, `sessions.id_hash` | SHA-256, one-way (`docs/key-inventory.md`) | hash only |
| `user_settings.settings` | AES-256-GCM ciphertext | ciphertext |
| `sync_records.payload`, `sync_vault_keys.*` | reversible, key never on the server (ADR 0007) | ciphertext + metadata |
| **`users.email`, `users.email_verified`** | **plaintext** | **plaintext** |
| `notification_queue` | no address, no subject, no body | metadata |
| **the DB credential itself** | — | **plaintext in EVERY mode, including `require`** — it is in the startup packet |
| record metadata (id, version, size, timestamp) | plaintext | **plaintext** |

Two sentences from that table are worth repeating out of context, because both are things an
operator assumes TLS covers:

- **`users.email` is plaintext at rest AND in transit.** No mode changes it.
- **The database credential crosses in the startup packet in every mode, `require` included.** TLS
  encrypts the packet; it does not empty it.

## 10. `$HOME` under `User=lever`

`~/.postgresql/root.crt` is picked up relative to `$HOME`, and lever runs as `User=lever`
(`lever.service:52`), a system account created with `--home-dir /var/lib/lever --no-create-home`
(`lever.service:5`).

`UNVERIFIED: not measured.` systemd's documented default is that `$HOME` **is** set when `User=` is
(`systemd.exec(5)`, `SetLoginEnvironment=`), and `lever.service` does not override that — so the
expectation is that `~/.postgresql/root.crt` means `/var/lib/lever/.postgresql/root.crt`. It has
not been measured on the deploy host. **Re-measure on the real host before repeating the claim** —
the discipline `lever.service:17-24` and ADR 0010 apply to their own measurements, and this page
does not get to skip it.

Note also that this is a *fallback path*, not a configuration lever knows about: a root cert found
there does not satisfy §3's rule, because the rule reads the URL only (limit 1).

---

## Notification credential instance-id and queue-recovery cutover

ADR 0017 gives every `notification_credentials` row a random incarnation id alongside its CAS
`version`. The store now requires the pair `(instance_id, version)` for an update or delete, so a
deployment cannot be cut over by starting the new binary over the old schema or by leaving old
writers running beside it. ADR 0018 also changes queue accounting: old workers use `attempts` as
the provider cap, while new workers use `send_attempts`. The following order covers both cutovers.

1. **Announce the maintenance window.** Stop every old writer process, including any operator
   `lever rewrap` run. Confirm that no old serving, queue, re-wrap, or other writer process remains.
2. **Install or deploy the new binary without starting it.** Do not start a serving, queue, website,
   or writer process yet.
3. **Apply the schema while nothing is writing.** Run `./bin/lever -migrate up`, or `make migrate-up`
   when that target's `DATABASE_URL` is the intended database. Confirm that both
   `0013_notification_credential_instance_ids.sql` and
   `0014_notification_queue_recovery_attempts.sql` are recorded in `schema_migrations` and that the
   migrations completed successfully. Migration 0013 adds and backfills the
   `notification_credentials.instance_id` column, adds its unique constraint, and makes the column
   `NOT NULL`; it does not rewrite the sealed credential, `enabled`, `version`, or timestamps of
   existing rows. Migration 0014 adds `notification_queue.send_attempts` and
   `infra_attempts` as `integer NOT NULL DEFAULT 0`; every existing queue row receives those
   defaulted counters, including terminal rows, without changing terminal status or `finalized_at`.
4. **Only now start the new binary.** Smoke-test the website and run a dry-run re-wrap. Reload the
   old website forms so they carry the current `(instance_id, version)` snapshot, and restart the old
   re-wrap from a fresh list with empty cursors. A pre-cutover form or re-wrap list has stale
   identity state and must not be reused.
5. **Resume service only with the new binary and migrated schema active.** Do not return to old
   writers.

**Do not start the new server before migrations 0013 and 0014.** Migration 0013's SQL references the
`instance_id` column, so starting first fails closed with an undefined-column error and no row
mutation. Separately, old writers must be stopped before applying 0013: once the column exists,
their version-only CAS remains unsafe because it cannot distinguish deleted and recreated
incarnations. There is **no safe rolling or zero-downtime sequence with old writers**, and there is
no version-only fallback: version alone cannot distinguish a deleted-and-recreated incarnation from
the row an old form last read. The cutover order above is an operator procedure, not something the
repository enforces automatically. Old and new processes must not overlap during the window.

**Old and new queue workers must not overlap during the 0014 cutover either.** Old workers use
`attempts` as the provider cap, while new workers use `send_attempts`; running both generations
against the migrated queue gives them different accounting for the same rows. There is no safe
rolling or zero-downtime sequence for this queue accounting change. Stop all old serving, queue,
and writer processes before applying the migrations, and start only the new binary afterward.

Two recovery limits matter:

- **Deleted historical rows cannot be backfilled.** Migration 0013 assigns ids only to rows that
  exist when it runs. A row deleted before the cutover has no incarnation to recover, and recreating
  it creates a new identity rather than reviving the deleted one.
- **Pre-cutover snapshots fail closed without mutating a replacement.** Saves and disables carrying
  an old, missing, or malformed `(instance_id, version)` pair are rejected or conflict rather than
  falling back to a version-only match. A delete with an old or missing valid pair returns the fixed
  missing/no-op response when no row exists, or conflicts when a replacement row exists; a malformed
  or otherwise invalid pair is rejected before a delete. In neither case can a replacement be
  mutated. After 0013 backfills live rows, any writer or re-wrap must perform fresh reads and use
  the ids returned by those reads; a cached pre-cutover snapshot is not a fallback source.

The key-rotation procedure in `docs/runbooks/settings-key-compromise.md` remains the procedure for
rotating the shared master key. When a re-wrap is part of this cutover, stop old writers first and
use the fresh-read and cursor rules above as well as that runbook's rotation gates.

---

## Notification worker & multi-process provider pacing topology

**Supported notification worker topology (ADR 0019, ADR 0020):** multiple `lever` processes may
concurrently drain the same PostgreSQL `notification_queue`. Coordination lives in PostgreSQL
rather than in process memory:

- **Row claiming and stale-worker fencing:** `ClaimNotifications` uses a CTE with
  `FOR UPDATE SKIP LOCKED` and leases each claimed row (`locked_until`). Every outcome write
  (`CompleteNotification`, `RescheduleNotification`, `ParkNotification`,
  `RefreshNotificationLease`, `MarkSendAttempted`, `RescheduleInfrastructure`) is fenced by
  `status = 'sending' AND attempts = $n`.
- **Cross-process provider pacing (`notification_provider_pacing`, migration 0015):** workers
  acquire a deadlock-free, sorted `FOR UPDATE` reservation across all non-secret pacing keys
  (`deployment:<channel>` and `user:<channel>:<instance_id>`) before `MarkSendAttempted`, write
  row outcomes first, and release reservations fenced by `reserve_token` while monotonically
  advancing `cooldown_until` using PostgreSQL `now()`. Cooldowns survive process restarts and
  prevent another worker from hammering a rate-limited provider during `Retry-After`.
- **Cross-process operator pause (`notification_queue_control`, migration 0016):** running
  `lever queue pause [-reason <note>] [-wait]` atomically halts new claims across every worker
  sharing the database without altering any row's `not_before` retry schedule; `lever queue resume`
  restores claiming immediately.
- **Atomic corpus snapshots (`sync_snapshot_meta`, `sync_snapshot_records`, migration 0017):** the
  sync snapshot routes copy one consistent, sealed-corpus view per user into snapshot storage inside
  one REPEATABLE READ transaction; old binaries never read these tables, so they are additive and
  safe to apply alongside a stopped-writer cutover like 0015/0016.
- **No-database deployment unchanged:** when `LEVER_DATABASE_URL` is unset, `lever` boots with
  `*store.Disabled`, starts no queue worker, logs synchronous notifications, and answers `/healthz`.

**Honest boundaries for multi-process deployments:** while notification delivery, provider pacing,
and queue pause/resume are multi-process safe in PostgreSQL, three other subsystems remain
in-process memory today — HTTP/claim/login rate limiters (`internal/ratelimit`), control presence
leases (`internal/presence`), and live control SSE streams (`server.ControlStreams`). Deployments
running more than one `lever` instance behind a reverse proxy must account for those per-process
subsystems (for example, sticky routing or per-instance budget sizing for control/rate-limit paths).

### Migrations 0015, 0016 and 0017 stopped-writer cutover

Rolling upgrades with mixed old and new workers are **not safe** across migrations `0015`, `0016`
and `0017`: old workers sleep locally, ignore `notification_provider_pacing`, ignore
`notification_queue_control`, and write application-clock `not_before` timestamps instead of
PostgreSQL `now() + interval`; the snapshot tables (`sync_snapshot_meta`, `sync_snapshot_records`)
added by 0017 are unknown to old binaries, which simply never read them. Follow the same
stopped-writer sequence as 0013/0014:

1. **Stop all old `lever` processes** (every serving/worker instance).
2. **Deploy the new binary without starting it.**
3. **Run `./bin/lever -migrate up`** and verify that `0015_notification_provider_pacing.sql`,
   `0016_notification_queue_control.sql` and `0017_sync_snapshots.sql` are recorded in
   `schema_migrations`.
4. **Start only the new binary** and verify queue status with `lever queue status`.

---

## Where to go next

- **ADR 0013** — the decision, the four options considered, the `require`-is-not-the-floor section,
  the three limits and the plaintext inventory this page carries:
  `docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`.
- **The rule itself** — `internal/config/config_dbtls.go`. Its comments name the two measured
  candidate implementations that were tried and rejected, so a future reader does not "fix" the
  missing socket exemption back in.
- **The env file** — `/etc/lever/lever.env`, mode `0640 root:lever`; `lever.service:13-30` argues
  the mode and `.env.example` documents every variable.
- **The settings master key** — `docs/runbooks/settings-key-compromise.md`.
- **The storage tripwire** — `docs/runbooks/sync-records-storage.md`.
