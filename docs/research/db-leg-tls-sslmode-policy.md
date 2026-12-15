---
status: current
last-verified: 2026-12-15
verified-by: web research + local code read — 5 research angles, 2026-12-15; every pgx claim read against the pinned v5.13.0 in the module cache and re-confirmed by the main session; every repo claim read at cdc2e46
task: tsk_35b68ec8-25f3-4a96-8149-3840e2bed5cd
---

# The DB leg's TLS: what `sslmode` actually decides, and where lever can honestly enforce a policy

## The settled question

Card #36 asks for **a decision on what lever enforces per environment about `sslmode`, whether the
refusal is a boot failure or a loud warning, the validator's home, the CA/pinning story beside
`lever.service`, and the ADR 0006 gap-note update** — and its done-when is that `grep -rn sslmode`
finds *a policy rather than only examples*, that the policy is stated in `ARCHITECTURE.md` beside
ADR 0004's proxy decision, and that a misconfigured `LEVER_DATABASE_URL` "either fails at boot or
logs a warning that names the risk — decided, not accidental".

So this is an evidence question about a fork the record has already framed
(`docs/decisions/0006-settings-sync.md:368-370`): *does lever enforce a minimum `sslmode` on its
pool, or is that the operator's topology decision beside `LEVER_DATABASE_URL`*? This report supplies
the evidence and lays out the option set. **It does not decide.** The decision is the ADR's, and
writing it here would pre-empt it.

What the research did settle is the *shape of the answer space*, and it is narrower and stranger
than the card's binary assumes. Four findings below rewrite the question before it is answered.

---

## Executive summary

**1. The card's premise is half wrong in the direction that matters.** Every example URL in the
tree that *states* `sslmode` states `disable` — but eight URLs state nothing, including
`.env.example:31`, the file an operator copies. Absent `sslmode` is **not** plaintext: pgx defaults
to libpq's `prefer` (`pgconn/config.go:937-940`), which attempts TLS **without verifying the
certificate** and then falls back to plaintext (`:1092-1094`). So the tree's most-copied example is
*unverified TLS plus a plaintext fallback*, not "no TLS" — strictly weaker than the `disable` it
looks like it is avoiding, and invisible in the config. `ARCHITECTURE.md:565` and
`docs/api-v1.md:1670` ("every example URL in the tree uses `sslmode=disable`") are already
imprecise; `docs/research/settings-sync-schema-contract-and-secrets.md:382` is the only place that
gets it right ("or omits it").

**2. `sslmode=require` is not a security floor.** Under pgx v5.13.0, `require` sets
`InsecureSkipVerify = true` unless `sslrootcert` is set (`pgconn/config.go:989-997`) — it will
connect to *any* TLS endpoint, including an impostor's self-signed certificate. The researcher
probed this against a fake server. Only `verify-ca` (with a root CA) and `verify-full` verify
anything. **Any ADR that names `require` as the floor without that caveat ships a false security
claim** — which matters because `require` is the value most documentation and most operators mean by
"we have TLS". pgx's own doc says it: "Weaker modes (`disable`, `allow`, `prefer`, `require`)
either permit plaintext fallback or skip certificate verification, allowing a network attacker to
impersonate the server" (`pgconn/doc.go:23-26`).

**3. A config-side validator can never see the whole truth, because the effective `sslmode` can
arrive from four places.** pgx merges `defaults < PG* env < service file < URL`
(`pgconn/config.go:455` via `mergeSettings`, `:739-779`). So a `PGSSLMODE` in `lever.env` — a file
`lever.service` already points at — decides the pool's TLS with `LEVER_DATABASE_URL` unset, and no
validator in `internal/config` can see it. Worse, the value is **discarded after parsing**: it is
excluded from `RuntimeParams` by the deny-list (`:543`), there is no field for it on `Config`, and
there is no `BuildTLSConfig` hook. A caller can infer only three facts reliably — *might be
plaintext* (a nil-`TLSConfig` fallback exists), *chain verified*, *host verified* — and
`allow`≡`prefer` and `require`+rootcert≡`verify-ca`+rootcert are indistinguishable.

**4. ADR 0004 is a better precedent than the record says it is — and the record misquotes it.**
Four places (`ARCHITECTURE.md:568-569`, `total-sync-design.md:412`, ADR 0006's own Consequences at
`:423-427`, and this card's body) summarise ADR 0004 as "the answer was that the topology is the
operator's". ADR 0004's actual decision was a **split** (`0004…md:17-28`): lever implemented no TLS
*and added no knob for it* ("no `TLSConfig`, no certificate files, no ACME client, and **no setting
for any of the three**"), **and** it enforced a boot refusal on the one composition its own
variables could see. The one knob it added was a **declaration** (`LEVER_TRUSTED_PROXIES`), with
`README.md:216` warning against setting it "merely to silence the guard". Inheriting the split is
not the same as inheriting "do nothing", and the difference is the whole design.

**5. Three findings that change the option set, not just its wording:**

- **`sslmode` is ignored over a Unix socket** (`pgconn/config.go:621-623`, "Ignore TLS settings if
  Unix domain socket like libpq"; libpq's docs agree). `lever.service:44` already assumes
  same-host Postgres. So **no uniform `sslmode` floor can be honest across topologies** — a rule
  that cannot tell a socket from a TCP connection would refuse the local dev machine or wave
  through a remote host. This is the strongest single argument for the operator-topology branch,
  and it is a fact about the driver rather than an opinion.
- **`pgx` ships exactly one enforcement hook**: `ParseConfigOptions.ConnStringAllowedKeys`
  (`pgconn/config.go:148-175`), which rejects any conn-string key not listed, *before any filesystem
  access or network resolution*, and fails closed. It does **not** see the environment, and it
  cannot force a key to be *present* — it can only force it to be *absent*. Using it means leaving
  `pgxpool.ParseConfig` (`internal/store/store.go:162`) for `pgx.ParseConfigWithOptions` and
  wrapping the result, because `pgxpool` has no equivalent.
- **A "floor" written by mutating `TLSConfig` is not a floor.** pgx's own warning at
  `pgconn/config.go:329-334`: fallbacks are built from the parsed modes, so "if `TLSConfig` is
  manually changed it will not affect the fallbacks … This can lead to an unexpected unencrypted
  connection … Ensure there are no stale fallbacks when manually setting `TLSConfig`." Setting a
  TLS config to *upgrade* `sslmode=disable` leaves the plaintext fallback standing, so the upgrade
  is defeated the moment the primary handshake fails. The honest enforcement point is **rejection at
  parse time**, not repair after it.

**6. The card's own two stale facts**, both of which a plan would inherit:

- The card names `validateDatabaseURL` in `internal/config/config_validate.go`. It moved: the
  exported `ValidateDatabaseURL` is in `internal/config/config_database.go:40`, and
  `config_validate.go:110-111` is now a pointer comment saying so.
- The card says the OIDC client secret crosses the DB leg. **It does not.** It lives in the
  environment (`LEVER_OIDC_PROVIDERS`), is never persisted, and `parseOIDCProviders` never echoes it
  (`internal/config/config_oidc.go:71-74`). Presence leases do not cross it either — `internal/presence`
  is an in-memory stdlib registry. **The plaintext-in-the-wire set is the DB password,
  `users.email`, and record metadata** (id, version, size, timestamp) — which is exactly what
  `docs/api-v1.md:1666-1673` already says.

**7. One shipped sentence is already false, and this card is what falsifies it.**
`ARCHITECTURE.md:546-547`: *"**TWO of the four bullets still stand** — the device-token expiry sweep
and key rotation; notifications and the DB leg's TLS have both closed since."* The DB leg's TLS has
not closed; the same file states the gap in the present tense 15 lines later (`:562-570`). That
section already carries **three different tallies** (`:546` "TWO of the four", `:407` "ONE seam is
left open", the bullet list with per-entry open/closed markers), and `ARCHITECTURE.md` is **599
lines — one under the 600-line split tripwire** AGENTS.md sets. Any policy prose added there
crosses it in the same commit.

**8. What the standards actually require — and where they stop.** ASVS v5.0.0-**12.3.1 (L2)** is the
right citation and the tree's is not drifting (byte-identical on `master`): *"Verify that an encrypted
protocol such as TLS is used for all inbound and outbound connections to and from the application,
including … middleware, **databases**, mainframes, partner systems, or external APIs. **The server
must not fall back to insecure or unencrypted protocols.**"* That no-downgrade clause is the part
the tree's prose has never cited, and it is the clause `prefer`'s fallback violates. **12.3.2 (L2)**
("TLS clients validate certificates") is the requirement `sslmode=require` does *not* satisfy. ASVS v4
said the same thing at **9.2.2**. The gap is **L2-and-up only** — there is no L1 sibling, and
12.2.1/12.2.2 (L1) cover only the external HTTP leg. CIS PostgreSQL's control is **6.8 "Ensure TLS is
enabled and configured correctly"** (PG17 v1.1.0 L1); **there is no CIS PostgreSQL v4 or v5**, and
CIS **5.8** inspects only `pg_hba.conf` — CIS is a *server* baseline, so it cannot be the client-side
policy lever would be writing. **PCI DSS 4.2.1 does not cover this leg** (scoped to "open, public
networks"); do not cite it. NIST SP 800-52r2 does impose client-side duties (§4.5.1's path validation
and name match, which map onto `verify-full`) but does **not** say whether a DB leg needs encryption.

**9. No comparable project refuses on `sslmode=disable`.** The ones that refuse, refuse on
*omission* for a non-local host. Vault recommends `verify-full` and labels `disable` "not
recommended". Grafana, Mattermost and GitLab all ship `disable`. PgBouncer ships `prefer` and
documents it as a gap. lib/pq's maintainer argues in writing against inventing a stronger default
("`require` … seems useless-adjacent"; a copy-pasted URL silently drops TLS). The counter-argument is
not folklore, it is the reason the tree's examples look the way they do — and §6 gives it its
measurements.

**10. Cost is not the reason to avoid TLS here.** Five independent measurements agree: the cost
lands on **connection establishment**, not throughput. Pooled/long-lived: ~0.3% (4M-row transfer,
771K→769K rows/s) to ~9-17%. Connect-per-transaction: 1.9→4.5 ms, about 2×. The "TLS is 15× slower"
figure traces to a 2003 SSL-renegotiation bug that no longer exists. lever's pool is
`MaxConns: 10`, long-lived (`internal/store/store.go:142-158`), so it sits at the cheap end.

---

## Findings

### §1 The mechanism: what `sslmode` decides, read from the pinned driver

All citations are `github.com/jackc/pgx/v5@v5.13.0` in `$(go env GOMODCACHE)`, the version
`go.mod:58` pins.

| Mode | Encrypted? | Chain verified? | Host verified? | Survives a MITM? |
|---|---|---|---|---|
| `disable` | no | — | — | yes |
| `allow` | maybe | no | no | yes |
| **`prefer`** *(the default)* | maybe, **falls back to plaintext** | no | no | yes |
| `require` | yes, **no downgrade** | **no** | no | yes — against any cert |
| `verify-ca` + rootcert | yes | yes | no | no |
| `verify-full` + rootcert | yes | yes | yes | no |

- **Default is `prefer`** — `pgconn/config.go:937-940`, `if sslmode == "" { sslmode = "prefer" }`,
  under the comment `// Match libpq default behavior`.
- **`prefer` = TLS *and* a plaintext fallback**: `return []*tls.Config{tlsConfig, nil}, nil`
  (`:1092-1094`); `require`/`verify-ca`/`verify-full` return exactly one non-nil config (`:1095`), so
  there is nothing to fall back to. **`require` does not downgrade** — `startTLS`
  (`pgconn/pgconn.go:597-613`) errors on any reply that is not `S`; the researcher proved this with a
  fake server answering `N` to SSLRequest.
- **`allow`/`prefer` downgrade on a *second, fresh* connection**, not on the one that was refused —
  visible only in `Config.Fallbacks` (`:644`, `config.Fallbacks = fallbacks[1:]`). A check that reads
  only the first error string misses the downgrade entirely.
- **`prefer` and `allow` set `InsecureSkipVerify = true`** (`:987-988`); **`require` does too unless a
  `sslrootcert` is present** (`:989-997`, with the comment pointing at PostgreSQL's own docs);
  `verify-ca` verifies the chain in a custom `VerifyPeerCertificate` while deliberately skipping the
  hostname (`:1001-1035`); `verify-full` is `tlsConfig.ServerName = host` (`:1036-1037`).
- **`sslrootcert=system` forces `sslmode=verify-full`** (`:957-965`) and reads the system pool;
  a file rootcert upgrades `require` → `verify-ca` (`:994-996`). `~/.postgresql/root.crt` is picked up
  from `$HOME` with no URL involvement (`pgconn/defaults.go:58-61`).
- **Unix sockets ignore TLS entirely** — `:621-623`, `// Ignore TLS settings if Unix domain socket
  like libpq`.
- **Four parameters do not exist in pgx and fail silently**: `sslminprotoversion`,
  `sslmaxprotoversion`, `usessl`, `tls` — zero occurrences module-wide. They land in `RuntimeParams`
  and are sent to PostgreSQL as unknown GUCs. `ssl=true` *is* real, as a URI-only alias for
  `sslmode=require` (`pgconn/parse_url.go:284-289`).
- **The parsed `Config` does not retain the mode.** `sslmode` is on the `notRuntimeParams` deny-list
  (`:543`), no `Config` field holds it, and `configTLS` consumes it locally. Probed: `RuntimeParams`
  comes back empty for a URL carrying `sslmode`.

**pgx's own recommended bundle** is worth quoting because it is the strongest available answer to
"what would a floor be": `sslmode=verify-full` **plus** `channel_binding=require` (binds auth to the
TLS channel so a terminating intermediary cannot relay credentials) **plus** `require_auth=scram-sha-256`
(refuses `AuthenticationCleartextPassword`/`MD5`) — `pgconn/doc.go:17-32`.

### §2 The lever surface: where a rule could live, and what each placement reaches

| Shape | Where | Can it see `Env`? | Can it see the effective `sslmode`? | What it reaches |
|---|---|---|---|---|
| Per-variable validator | `config.ValidateDatabaseURL` (`config_database.go:40`) | **no** — one string, no `*Config` | only what the URL says | boot **and** `lever rewrap` (`rewrap.go:205-210`) |
| Setter closure | `config_load.go:150-158` | **no, in practice** — `keyDatabaseURL` registers at `:150`, `keyEnv` at `:159`, so `cfg.Env` is still the `EnvDev` default | only the URL | boot only |
| Cross-field guard | `checkProdExposure(cfg *Config)` (`config_prod.go:94`), called at `config_load.go:552-556` | **yes** | only the URL | serve, `-migrate`, `internal/cmd/mintpair` |
| Pool-time check | `openPool` (`store.go:161-190`) | no (config is not passed) | **yes — the parsed `Config`** | every pool lever opens, including `rewrap`'s |

Three consequences a plan inherits:

- **`lever rewrap` is dispatched *before* `config.Load()`** (`cmd/lever/main.go:53-93`, deliberately:
  "a re-wrap must be runnable in EVERY state the operator can be in on the day a key leaks"), and reads
  `LEVER_DATABASE_URL` with `os.LookupEnv` + `config.ValidateDatabaseURL`
  (`cmd/lever/rewrap.go:205-210`). So a rule *inside* `ValidateDatabaseURL` reaches five tool paths; a
  rule *beside* it (a cross-field guard) reaches boot only and leaves `rewrap -new-key` opening a pool
  the boot path would refuse — precisely the drift `config_database.go:11-16` says the split exists to
  prevent.
- **The no-database invariant is protected by one branch**, `store.Open` at `store.go:91-97`:
  `if !cfg.DatabaseConfigured()` → warn + `NewDisabled()`. Any new rule must leave the empty-URL case
  alone; ~10 tests and two CI steps pin the property.
- **The no-echo rule is load-bearing.** `Error.Error()` renders `Value` verbatim whenever it is set
  (`config.go:83-85`), and the `keyDatabaseURL` setter builds an `*Error` with **no** `Value`
  (`config_load.go:150-156`) precisely because the URL carries a password. A new sslmode error must
  name the rule and the ways out without quoting the value.

**A loud startup warning has four precedents**, the strongest being the prod-only `Warn` in
`internal/web/session.go:405-415` — but none of the four is conditional on a *secret's content*, and
`store.Open`'s absent-database `Warn` (`store.go:93-95`) is the closest structural analogue.

### §3 The weight of the record — and three of its statements are wrong

- `docs/decisions/0006-settings-sync.md:362-372` states the fork as a **genuine binary** and says it
  "belongs in an ADR of its own and not in this one". **ADR 0006's body is never edited in place** —
  the rule is on the record twice (`docs/key-inventory.md:129-135`; 0006's own Addendum at `:430-437`).
  So the card's "update ADR 0006's gap note" means **a third `## Addendum`**, not an edit.
- ADR 0006's Consequences (`:423-427`) already lean one way: *"**Out of scope** … and **the DB leg's
  TLS posture**, which is an operator-topology question beside ADR 0004 rather than anything this
  record decides."* Answering the other way is an amendment to 0006's *scope*, not only its gap note.
- `docs/decisions/0007-total-sync-e2ee.md:528-535` is where the board note's "load-bearing" claim
  comes from, and it is accurate.
- **ADR 0013 is the next free number** (0001-0012 exist). Amend-without-supersede is the established
  pattern and ADR 0012 counts three precedents (`0012…md:12-20`); a DB-leg ADR that amends 0006's gap
  note and qualifies 0004's topology claim is a **fourth**.

### §4 Prior art and the honest other side

No project refuses on `sslmode=disable`. What refuses, refuses on **omission** for a non-local host
(mirabase, kitsunium, coria, kelir, mcp-router, kindgi). Vault: `verify-full` recommended, `disable`
"labelled not recommended". Grafana, Mattermost, GitLab: ship `disable`. PgBouncer: ships `prefer`,
documents it as a gap. lib/pq's maintainer argues against inventing a stronger default in writing.
libpq's own docs call `prefer` a mode that "makes no sense from a security point of view … only
provided for backward compatibility, and is not recommended".

CIS PostgreSQL's Impact note is the most useful sentence found anywhere in this research, because it
is the operational risk of enforcing anything at all: *"Once `hostssl` is enforced, any client not
configured for TLS will be refused; all applications, connection poolers, monitoring tools, and
replication clients must be configured for TLS before enforcement."* A lever-side refusal is the
client half of exactly that event.

### §5 Certificate distribution — cheaper than the card assumes, with two traps

- **Read-only is enough; do NOT widen `ReadWritePaths`.** `ProtectSystem=strict`
  (`lever.service:69`) already makes the hierarchy read-only, and pgx only does `os.ReadFile(caPath)`
  (`pgconn/config.go:969`). Widening to `/etc/lever` would make the **0640 root:lever env file
  writable by the lever process**, undoing the unit's own 30-line argument.
- **The best mechanism adds zero new `LEVER_` variables**: `?sslmode=verify-full&sslrootcert=/path/ca.pem`
  in the URL. `sslrootcert=system` is the zero-file variant and is un-downgradable, because pgx
  rewrites the mode to `verify-full` itself.
- **The distroless premise inverts.** `Dockerfile:43` is
  `gcr.io/distroless/static-debian12:nonroot`, which installs no ca-certificates package *of its own*
  but **ships one** and sets `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`. So `verify-full`
  against a public CA (a managed Postgres) works today with no Dockerfile change. **What breaks
  silently is `prefer`** — the default — because `Config.Safe()` masks the TLS config as `[set]`.
- **Root CAs are read once; client certificates reload per handshake** (`pgconn/config.go:1064-1080`).
  A rotated CA needs a restart, and with `MinConns = 0` it breaks on the first request rather than at
  deploy.
- **mTLS on the DB leg is technically supported** (`pg_hba.conf` `hostssl … cert` + `clientcert=verify-full`
  + `pg_ident.conf` maps, `clientname=DN` since PG 14). Splitting ADR 0004's rejection clause by
  clause: the *"per-device key generation"* and *"enrollment"* clauses **do not transfer** — one
  client, one host, no fleet, and the pairing code is not the bootstrap here. *"A CA"*, *"CRL/OCSP"*
  and key custody **do** transfer. Two extra facts: pgx **does not check private-key file permissions**
  (grep finds nothing; `lib/pq` has `ErrSSLKeyHasWorldPermissions`), and `sslcertmode=require` is the
  only flag that makes mTLS a *verified* fact rather than an assumption.

### §6 Cost, measured

| Shape | Cost of TLS |
|---|---|
| Pooled, long-lived (lever's shape) | ~0.3% on a 4M-row transfer (771K→769K rows/s) |
| Pooled, mixed workload | ~9-17% |
| Connect-per-transaction | 1.9 ms → 4.5 ms, about 2× |

The folklore figure ("15× slower") traces to a 2003 SSL-renegotiation bug that no longer exists.

### §7 The in-transit guarantee, drafted in ADR 0006's own frame

ADR 0006's at-rest guarantee (`0006…md:182-199`) is the model: what it CAN and CANNOT claim, in the
strongest terms the tree uses. The in-transit mirror, with the plaintext-in-the-wire inventory
verified against the tree:

**CAN** — a storage-layer leak of `user_settings.settings`, `sync_records.payload`,
`sync_vault_keys.wrapped_key` yields ciphertext, not plaintext (ADR 0006, ADR 0007).

**CANNOT** — a plaintext DB leg means the same rows cross the wire unencrypted, and the set that is
*never* encrypted at rest is the set that leaks in the clear:

| What crosses the DB leg | At rest | In transit |
|---|---|---|
| `devices.token_hash`, `pairing_codes.code_hash`, `sessions.id_hash` | SHA-256, one-way (`docs/key-inventory.md:50-58`) | hash only |
| `user_settings.settings` | AES-256-GCM ciphertext | ciphertext |
| `sync_records.payload`, `sync_vault_keys.*` | reversible, key never on the server (ADR 0007) | ciphertext + metadata |
| **`users.email`, `users.email_verified`** | **plaintext** (`0008_users_email.sql:145-149`) | **plaintext** |
| `notification_queue` | no address, no subject, no body (`0009…sql:86-101`) | metadata |
| **the DB credential itself** | — | **plaintext in every mode, including `require`** — it is in the startup packet |
| record metadata (id, version, size, timestamp) | plaintext | **plaintext** |

What TLS on this leg does **not** protect against, and an ADR must say so: a compromised lever host,
a compromised database superuser, a malicious DBA, a leaked backup. `sslmode` is a wire guarantee and
nothing more. One related correction the cert-ops angle found: ADR 0006's CANNOT sentence quotes
`systemctl show lever` printing the env file's contents, and **ADR 0010 retracts that claim**
(`lever.service:17-24` carries the corrected version) — the guarantee's wording needs that fix
wherever it is mirrored.

---

## The option set

The card asks for two axes — *what is enforced* and *failure vs warning* — and ADR 0004's actual
precedent adds a third the card's binary omits: **does lever add a knob at all.**

### Option A — the ADR 0004 split: no knob, one boot refusal on an explicit contradiction

No new `LEVER_` variable. One cross-field rule beside the SMTP guard (`config_load.go:541-544`), in
the same `l.err == nil` form: *if a database URL is set, `Env == prod`, and the pool's TLS is
plaintext-or-unverified → refuse at boot, naming `LEVER_DATABASE_URL` and the ways out.* The rule
lives in `config_database.go` as an exported validator so `rewrap` shares it; it never echoes the URL.
Docs: ADR 0013, an Addendum on 0006, a paragraph in `ARCHITECTURE.md` beside `:503-507`, the CA story
beside `lever.service:13-30`.

- **Precedent:** ADR 0004's exact shape. The dev exemption comes free from rule 1 of the existing
  guard's ordering (`config_prod.go:95-97`).
- **Cost:** `ARCHITECTURE.md` crosses 600 lines and the split rule fires; the `sslmode=disable`
  examples in `Makefile:27`, `ci.yml:81` and `README.md:160` must be re-justified as *dev/CI* rather
  than left reading as the recommended value.
- **Risk:** the `prefer` hole. A rule that only looks for `disable` misses the tree's own
  `.env.example`. Deciding what "absent" and "unverified" mean **is** the design.

### Option B — the same analysis, a warning instead of a refusal

`store.Open` logs a `Warn` naming the risk when the pool it built is not TLS-authenticated — the
shape already used for the absent database (`store.go:92-97`) and the prod plaintext cookie
(`session.go:405-415`). Nothing stops booting.

- **Defensible because:** it leaves AGENTS.md's "runs with no Postgres" invariant untouched by
  construction, it satisfies the card's own escape hatch verbatim, and it can warn about **what the
  pool actually is** rather than what the URL said — which is the only placement that sees `PGSSLMODE`
  and the Unix-socket case.
- **Cost:** a boot `Warn` in journald is the one control ADR 0004 already considered and did not
  choose, and `README.md:164-175` documents at length why a signal that is invisible in the summary
  line is worth little.

### Option C — a floor in prod, with an escape declaration beside the URL

A minimum (`verify-ca` or stronger, per §1's table) enforced in prod, plus a declaration variable
that settles what the process cannot see — the `LEVER_TRUSTED_PROXIES` move.

- **Strongest security answer**, and the only one that closes the `prefer` hole by construction.
- **Cost:** it adds a variable, and `README.md:216` is the standing warning about a declaration set
  "merely to silence the guard". It must name `require`'s caveat or ship a false claim. And it moves
  lever from "we do not implement TLS" toward "we police TLS" — a different relationship to the
  operator's infrastructure than ADR 0004 established.

### Option D — documentation only

ADR 0013 states that the DB leg's TLS is the operator's, records §7's inventory, changes no code.
Coherent as a reading of `ARCHITECTURE.md:568-569` — but it leaves every `sslmode` hit in the tree as
an example, which is the done-when's literal negation. It would need the done-when read as satisfied
by prose.

### A cross-cutting sub-fork, whichever option wins

**Where the check reads.** Config-side (`ValidateDatabaseURL` / a cross-field guard) is where the
tree's precedents live and where `rewrap` shares it, but it cannot see `PGSSLMODE`, `PGSERVICE`,
`~/.postgresql/root.crt`, or the Unix-socket case. Pool-side (`openPool`, after `ParseConfig`) sees
the effective configuration and can distinguish "no TLS at all" from "TLS, unverified", at the cost of
a second place the rule lives. `ParseConfigOptions.ConnStringAllowedKeys` is the only *enforcement*
hook pgx ships, it fails closed, and it constrains the connection string only. A defensible answer may
be config-side for the refusal and pool-side for the warning — which is two placements, and the ADR
has to say why that is not drift.

---

## Unresolved contradictions

1. **`ARCHITECTURE.md:546-547` vs `:562-570`.** One says the DB leg's TLS "ha[s] closed", the other
   describes the gap in the present tense. The second is true; the first is not. Both are shipped
   prose. Resolving this is part of the card's done-when, not a courtesy.
2. **ADR 0004's characterisation.** Four documents summarise it as "the topology is the operator's";
   the ADR itself is a split with an enforced refusal and a declaration knob. The card should not
   inherit the summary.
3. **The Unix-socket fact vs any uniform floor.** `sslmode` is ignored over a socket, so a floor
   cannot be stated without saying how lever tells a socket from a TCP connection. This is unresolved
   in the option set, not resolved by it, and it is the strongest argument on the operator-topology
   side.
4. **The record's weight.** ADR 0006's Consequences and `ARCHITECTURE.md:568-569` both read the fork
   as settled in the operator's favour. That is the weight of the record, and overturning it is an
   amendment to 0006's scope as well as its gap note.

## Gaps

- **The decision itself.** This report lays out A-D and the sub-fork; it does not choose. That is
  ADR 0013's job, in a session started from this card.
- **No real PostgreSQL was contacted.** Every server-side statement (SSLRequest refusal, `hostssl`
  enforcement, `cert` auth) comes from the pgx module cache, libpq's docs, or fake-server probes. A
  plan that enforces anything should verify one behaviour against a real Postgres before shipping —
  `make db-up` already provides one.
- **pgx v5.11.0/v5.12.0 are not in the module cache**, so the version-delta claims rest on the
  changelog only. The pinned v5.13.0 is read directly.
- **The distroless image's actual contents were not inspected** (`skopeo inspect` timed out, no
  Docker daemon). "The base image ships a CA bundle" is established from upstream build files, not
  from the image lever would run.
- **`$HOME` under `User=lever` was not measured.** `~/.postgresql/root.crt` pickup depends on it.
- **Next step, one line:** a session started from this card writes ADR 0013 from this report's option
  set and then plans the validator, the `ARCHITECTURE.md` reconciliation (three tallies, one under
  600 lines), the ADR 0006 Addendum, the `lever.service` CA prose, and the re-justification of the
  eight example URLs.

## Evidence

Five grounding reports, in `~/.cache/agent-plans/db-leg-tls/` (scratch, not tracked — re-derivable
from the tree and the web):

| Angle | File | What it settled |
|---|---|---|
| pgx v5.13.0 mechanics | `ground-pgx-tls.md` (738 lines) | §1, including the `Fallbacks` and `ConnStringAllowedKeys` findings |
| lever's local surface | `ground-lever-surface.md` (533 lines) | §2, the placement table, the fixture counts |
| standards and prior art | `ground-standards.md` (1,429 lines) | §4 and §8's ASVS/CIS/NIST/PCI readings, the cost measurements |
| certificate distribution | `ground-cert-ops.md` (879 lines) | §5, the topology matrix, the mTLS split of ADR 0004 |
| repo precedent | `ground-repo-precedent.md` (1,019 lines) | §3, §7, the option set |

Credibility, in order: the pinned module cache and this tree (primary, read directly) → libpq /
PostgreSQL / OWASP / CIS documentation → pgx's own `doc.go` warnings → the projects' shipped defaults
→ maintainer arguments. Where a claim rests on a fake-server probe rather than a real server it is
marked in §Gaps.

The main session re-verified independently of the subagents: `pgconn/config.go:937-940` (the `prefer`
default), `:1092-1095` (the fallback pairs), `:987-997` (`InsecureSkipVerify` for `allow`/`prefer`/
`require`), `:621-623` (Unix sockets), `:148-175` (`ConnStringAllowedKeys`), `:329-334` (the stale
fallbacks warning), `:455` + `:739-779` (the four-layer merge), and in the tree: `.env.example:31`,
`Dockerfile:43`, `ARCHITECTURE.md:407,546-547,562-570`, `cmd/lever/main.go:53-99`,
`internal/store/store.go:91-97`, `internal/config/config_database.go:40`,
`docs/decisions/0006-settings-sync.md:362-372,423-427`.