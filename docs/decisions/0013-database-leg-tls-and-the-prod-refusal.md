---
status: accepted
date: 2026-12-16
amended: 0006-settings-sync.md
superseded-by:
---

# lever implements no TLS on the DB leg, adds no setting for it, and prod refuses a `LEVER_DATABASE_URL` whose posture lever cannot verify

**The evidence base is `docs/research/db-leg-tls-sslmode-policy.md`**, which read the pinned
driver (`pgx/v5@v5.13.0`), measured what each `sslmode` actually decides, laid out the four-option
set, and drafted the in-transit guarantee below; the sections named here are cited there rather
than re-derived. This record is 0013 and not 0003 or 0004: ADRs run 0004…0012 in the tree, 0013 was
free at `7054dc0`, and no existing ADR is renumbered or retitled by this one.

**Why `amended:` holds a filename and not a date.** The tree carries two forms and no record states
which is canonical: `0004:4` is a bare date (a self-amendment), `0006:4` is a filename (an amendment
of another record), `0012:4` is present-but-empty. This ADR amends *another* record — 0006 — so it
takes the filename form, because the filename form names the record being amended, which is what
this ADR does. (`UNVERIFIED`, D9: no shipped rule makes the filename form canonical for
cross-record amendments; the choice is reasoned, not inherited.)

## The decision

**The decision.** lever implements no TLS on the DB leg — no `TLSConfig`, no certificate handling,
no CA story of its own — and adds **no setting** for it: no `LEVER_DATABASE_SSLMODE`, no floor
variable, no escape declaration. The one thing it does is refuse. `checkDatabaseTLS`
(`internal/config/config_dbtls.go`), registered beside the prod-exposure guard and shaped like the
SMTP cross-field rule (`internal/config/config_load.go:541-544`), refuses boot when
`LEVER_ENV=prod` and `LEVER_DATABASE_URL` names a posture lever cannot verify. In prod the accepted
modes are exactly two, `verify-ca` and `verify-full`; `disable`, `allow`, `prefer` — which is what
an *absent* `sslmode` is — and `require` are all refused, because each is plaintext, unverified TLS
with a plaintext fallback, or unverified TLS (see "The floor" below).

**Two things sit above that mode list, and neither is a mode.** A root certificate promotes
`require` to `verify-ca` (`pgconn/config.go:989-997`, `goto nextCase` at `:995`) — it is the one
statement that raises `require` above the floor, and it never reaches the hostname. And the literal
`sslrootcert=system` promotes **anything but `disable`** to `verify-full`: pgx's `if sslrootcert ==
"system"` branch (`pgconn/config.go:957`) loads `x509.SystemCertPool()` and then assigns `sslmode =
"verify-full"` at `:965` **unconditionally** — no guard on the incoming mode, and the assignment runs
*before* the switch at `:984` — so an **absent** `sslmode` is promoted too (`:938-940`'s
default-to-`prefer` runs first and `:965` overwrites it), and so is `prefer` and `allow`. That is
why `isVerifyingTLSMode` accepts `sslrootcert=system` on its own (`internal/config/config_dbtls.go:82`),
which is a promise the refusal's own `Detail` and `docs/deployment.md` §3 way 2 had always made while
the predicate refused the very URL both recommended. The promotion is **MEASURED** against the pinned
`v5.13.0`, not read off the source: `ParseConfig` of `?sslrootcert=system` with `PGSSLMODE` unset
yields `InsecureSkipVerify=false`, `VerifyPeerCertificate=nil` and `ServerName` set — the shape
`?sslmode=verify-full` yields (recorded at `internal/config/config_dbtls.go:52-56` and in `f767cbb`'s
message). The ordering above is read from the source directly; the two agree.

It has **one boundary, and the rule keeps it**: `case "disable"` returns at `:985-986` with the value
`:965` just wrote, so `sslmode=disable&sslrootcert=system` is not rescued — pgx leaves its `TLSConfig`
nil and the connection is plaintext — and the refusal still refuses it. The predicate's
`sslmode != "disable"` guard is therefore a mirror of pgx's own ordering and not a stricter rule
invented here.

**A third refusal path is not a mode at all: a REPEATED key in the ssl family refuses whatever its
values are.** `sslmode`, `sslrootcert` and `ssl` may each be spelled once
(`sslFamilyKeys`, `internal/config/config_dbtls.go:114`; the check at `:231-235`). The reason is a
**measured over-accept**, not a style choice: `url.Values.Get` reads the FIRST occurrence of a
repeated key while pgx honours the LAST (`parseURLQueryParams` assigns `settings[key] = value` once
per pair at `pgconn/parse_url.go:281`, under the comment "last occurrence wins" at `:222`), so
`?sslmode=verify-full&sslmode=disable` classifies as `verify-full` while pgx connects with `TLSConfig`
nil — **no TLS at all**. The rule refuses either ordering rather than replicating pgx's parser:
knowing which occurrence pgx would honour means forking its query parser into a config validator,
which is the fork this record declines everywhere else, and an operator who means the posture spells
the key once. `docs/deployment.md` §3.1 carries the operator's half, including the two-row table.

A socket-shaped URL is refused in prod rather than exempted (limit 2 below). Under `LEVER_ENV=dev`
nothing changes: the store-less boot, the compose default and the integration suite keep working
exactly as before. This is ADR
0004's split taken to its enforced half — `0004:17-28` refused a plaintext public exposure at boot
*and* added no TLS machinery; this record does the same for the database leg.

## Considered options

The four options are the report's (`db-leg-tls-sslmode-policy.md:321-373`); each is rejected or
accepted here on a named mechanical reason rather than argued, which is the standard `0004:30-106`
sets — nine bullets, every one verified against the package or standard it names.

- **A (chosen) — the ADR 0004 split: no knob, one boot refusal on an explicit contradiction.**
  *Precedent:* `0004:17-28` is the exact shape — a refusal at boot, no new TLS surface, the
  operator free to do anything the refusal does not contradict; the dev exemption comes free from
  the existing guard's ordering (`config_prod.go:95-97`, `cfg.Env != EnvProd` returns nil first).
  *Cost:* `ARCHITECTURE.md` would grow past 600 lines (measured after the fact: it was 599 at
  `7054dc0` and is 483 at this branch's tip, Task 3 having split the file rather than grown it, so
  the cost did not land), and the `sslmode=disable` examples in the `Makefile`'s `DATABASE_URL ?=`
  assignment, `.github/workflows/ci.yml`'s `LEVER_DATABASE_URL` service env and `README.md:160`
  must be re-justified as dev/CI values rather than left reading as the recommended value.
  *Risk:* a rule that only looks for `disable` misses the
  tree's own `.env.example:31`, which states no `sslmode` at all — and absent is `prefer`, weaker
  than `disable` because pgx gives it unverified TLS *with a plaintext fallback*
  (`pgconn/config.go:987-988`, `:1092-1094`). Deciding what "absent" means is therefore part of the
  design, and this ADR decides it: absent is refused in prod. Closed.
- **B — the same analysis, a warning instead of a refusal.** Rejected. `README.md:164-175`
  documents at length that a signal invisible in the summary line is worth little — `t.Skip` prints
  `ok` exactly as a pass does, and on 2026-12-14 that blind spot hid a real defect for four waves;
  a boot `Warn` in journald is the one control ADR 0004 already considered and did not choose, and
  ASVS v5.0.0-12.3.1 (L2) is MUST-flavoured ("TLS on all connections including … databases"), which
  a warning does not discharge. Recorded honestly: B was the only placement that could see
  `PGSSLMODE` and the Unix-socket case, because it reads the pool *after* pgx merges the effective
  configuration — and its loss is the reason the limits in "What this decision does NOT close"
  exist. That is a cost of A, stated rather than buried.
- **C — a floor in prod plus an escape declaration beside the URL.** Rejected. It adds a variable,
  and `README.md`'s `LEVER_TRUSTED_PROXIES` row is the standing warning about a declaration set
  "merely to silence the guard" (cited by variable rather than by line: that row is `:227` at this
  branch's tip and was `:216` when this ADR was written — the same row either way, and the phrase
  survives there verbatim). That variable already carries the failure mode, and a second declaration
  would widen it. It must name `require`'s caveat or ship a false claim (the section below). And it
  moves lever from
  "we do not implement TLS" to "we police TLS" — a different relationship to the operator's
  infrastructure than `0004:18` established. Noted for a future reader: C is the **strongest
  security answer** and the only one that closes the `prefer` hole by construction; the choice of A
  over C is a deliberate trade of coverage for no-new-surface, so C can be reopened with the trade
  stated rather than rediscovered.
- **D — documentation only.** Rejected. It leaves every `sslmode` hit in the tree as an example,
  which is card #36's done-when's literal negation — and the tree has already argued this against
  twice, at `docs/decisions/0007-total-sync-e2ee.md:528-535` ("an E2EE sync feature over an
  `sslmode=disable` pool is a worse combination than either alone") and `docs/api-v1.md:1672-1673`
  ("total sync does not close it, it makes it worse to leave open"). D would need the done-when read
  as satisfied by prose, which two shipped records already refuse.

## The floor, and why `require` is not it

`sslmode=require` **encrypts but does not authenticate**, and this section exists so that no future
document can name it "the floor" without contradicting a shipped ADR. The pinned driver says so in
its own code and its own words: at
`pgx/v5@v5.13.0/pgconn/config.go:989-997`, the `require` case sets `tlsConfig.InsecureSkipVerify =
true` unless an `sslrootcert` is present (in which case it degrades to `verify-ca` behaviour — the
comment at `:990-993` quotes PostgreSQL's documentation to that effect), so even its best case
verifies the CA and never the hostname. pgx's package doc, `pgconn/doc.go:23-26`, names the whole
ladder: `verify-full` verifies the certificate against `sslrootcert` **and** the hostname, while
"Weaker modes (disable, allow, prefer, require) either permit plaintext fallback or skip
certificate verification, allowing a network attacker to impersonate the server." The only mode that
resists a network attacker is `verify-full`; `verify-ca` resists everything except a stolen or
mis-issued certificate for a different name. Those two are the accepted modes in prod because they
are the two the driver's own documentation puts on the safe side of that sentence.

## What this decision does NOT close

Four named limits, stated rather than hidden, in the register `config_prod.go:85-93` sets for the public
leg's own remaining limit — a limit an ADR names is a limit the next reader can inherit; a limit an
ADR omits is a limit they will find.

**`docs/deployment.md` §7 is numbered "The three limits, named" and it reproduces limits 1–3 below in
that order, each with an explicit back-pointer to this section.** Limit 4 is **not** in §7. It
deliberately stays out, because §7 is the operator's list and limit 4 is a property of the code's
refusal path rather than of where the rule sits — §7's own frame — while the `ssl=true` residual is
something an operator meets as a URL they typed. So the operator's copy lives in §3.1, whose closing
paragraph names it and tells them what to do ("Drop the `ssl=` key and name the mode instead"). A
reader who expects four limits on both pages should read this paragraph rather than filing a
disagreement.

1. **`PGSSLMODE` / `PGSERVICE` / `~/.postgresql/root.crt`.** pgx merges settings
   `defaults < env < service < connection string` (`pgconn/config.go:455`, with the env mapping at
   `:739-779` — `PGSSLMODE` is row `:751`) and discards `sslmode` from the merged settings after
   parsing (`:543`), so a rule that reads only `LEVER_DATABASE_URL` cannot see the others. An
   operator can set `PGSSLMODE=disable` in `/etc/lever/lever.env` — the file `lever.service:55`
   (`EnvironmentFile=`) already points at — and the rule never sees it. Closing this needs
   `pgxpool.ParseConfigWithOptions` + `ConnStringAllowedKeys` (pgx's only *enforcement* hook, and it
   fails closed) or the pool-side placement after `ParseConfig` — both of which this ADR declined as
   the second place the rule would live. This gap is a card of its own; see Consequences.
2. **The Unix socket — and the fact that lever cannot exempt it.** `sslmode` is ignored when the
   *resolved* host is an absolute path (`pgconn/config.go:621-623`, "Ignore TLS settings if Unix
   domain socket like libpq"), so no uniform floor is honest across topologies. But pgx resolves the
   host from `defaultHost()`'s `os.Stat` probes over `/var/run/postgresql`, `/private/tmp`, `/tmp`
   (`pgconn/defaults.go:92-106`), **not** from the URL, so a URL-shaped predicate cannot mirror it:
   measured against Go 1.27's `net/url`, `u.Hostname()` is `""` for both
   `postgres://lever@/var/run/postgresql/lever` and `postgres:///var/run/postgresql/lever` (the path
   lands in `u.Path`), a `%2F`-encoded socket path fails `url.Parse` outright, and the
   authority-as-written can never start with `/` because the authority ends at the first one.
   Measured behaviour: both URLs resolve to `Host = "/tmp"` and pgx discards every TLS setting.
   Mirroring pgx from a validator would mean `os.Stat`ing the filesystem at config time, so **lever
   refuses a socket-shaped URL in prod instead of exempting it** — fail-closed, and stated here
   because an operator on a same-host socket will otherwise read the refusal as a bug. Under
   `lever.service`'s `PrivateTmp=true` (`:71`) the `/tmp` candidates are namespaced away, leaving
   `/var/run/postgresql` as the only candidate that can resolve.
   `UNVERIFIED: whether /var/run/postgresql exists on the deploy host.`
3. **`lever rewrap`'s `-new-key`-supplied branch.** It reads `LEVER_DATABASE_URL` with
   `os.LookupEnv` (`cmd/lever/rewrap.go:205`), never calls `config.Load()` on that branch
   (`:182-186`, a deliberate design so a re-wrap cannot fail for an unrelated broken environment),
   and builds `&config.Config{DatabaseTimeout: 5 * time.Second}` at `:204`, so `cfg.Env` is `""` and
   a prod-gated rule cannot reach it. Its `-new-key`-absent branch does inherit the rule, because
   that branch calls `config.Load()` (`rewrap_keys.go:225`). `mintpair`
   (`internal/cmd/mintpair/main.go:87`) and `lever -migrate` (`cmd/lever/migrate.go:49`) both inherit
   it through `config.Load()` as well.
4. **A SINGLE `sslmode=verify-full&ssl=true` — pgx's `ssl=true` alias, measured as an over-accept the
   rule does not close.** pgx's URI parser rewrites a `ssl` key whose value is the literal `true` to
   `sslmode=require`, but only when `ssl` is the LAST of the two keys in the query: `parseURLQueryParams`
   tracks `sslWasLast` (`pgconn/parse_url.go:226-229`, "the alias wins only when it occurs after the
   final explicit sslmode") and applies the rewrite at `:284-289`. Measured against the pinned
   `v5.13.0`, the same two keys in opposite orders give opposite answers:

   | `LEVER_DATABASE_URL` query | what lever's guard read | what pgx actually did |
   |---|---|---|
   | `?sslmode=verify-full&ssl=true` | `verify-full` — **accepted** | `require` — **UNVERIFIED** |
   | `?ssl=true&sslmode=verify-full` | `verify-full` — accepted | `verify-full` — agrees |

   The first row is an over-accept — the guard says the leg is vouched for while pgx connects
   unverified — and it is left open on purpose. **No key repeats**, so the repeat rule recorded in "The
   decision" above cannot see it; the query read says `verify-full` and is right about what it read;
   and the only way
   to know pgx landed on `require` is to reimplement `parseURLQueryParams` inside a config validator —
   the fork this record refuses everywhere else, and the same fork that makes limits 1 and 2
   uncloseable from here. Closing it is therefore **pool-side**, the one place that sees pgx's merged
   effective configuration: drop the key and name the mode (the operator's instruction, `docs/deployment.md`
   §3.1), or `pgxpool.ParseConfigWithOptions` with `ConnStringAllowedKeys` — the same mechanism limit 1
   would be closed with, which is a reason to close both together rather than twice. A **repeated**
   `ssl` is already refused by the repeat rule, so the residual is the single-spelling case alone.

   **UNVERIFIED: no test pins this residual** — a test would have to assert a defect, and a test that
   reddens when the driver behaves badly is a test nobody can keep green. The two rows above are
   measured against the pinned `v5.13.0` and recorded in `f767cbb`'s message and at
   `internal/config/config_dbtls.go:157-179`; re-measure before acting on the table.

## The in-transit guarantee, in ADR 0006's frame

ADR 0006's at-rest guarantee (`0006…md:182-199`) is the model: what it CAN and CANNOT claim, in the
strongest terms the tree uses. The in-transit mirror, carried from the research report's §7
(`db-leg-tls-sslmode-policy.md:290-317`) verbatim in structure, with the plaintext-in-the-wire
inventory verified against the tree:

**CAN** — a storage-layer leak of `user_settings.settings`, `sync_records.payload`,
`sync_vault_keys.wrapped_key` yields ciphertext, not plaintext (ADR 0006, ADR 0007).

**CANNOT** — a plaintext DB leg means the same rows cross the wire unencrypted, and the set that is
*never* encrypted at rest is the set that leaks in the clear. The refusal above shrinks the window
in prod; it does not change what the rows are:

| What crosses the DB leg | At rest | In transit |
|---|---|---|
| `devices.token_hash`, `pairing_codes.code_hash`, `sessions.id_hash` | SHA-256, one-way (`docs/key-inventory.md:52-58`) | hash only |
| `user_settings.settings` | AES-256-GCM ciphertext | ciphertext |
| `sync_records.payload`, `sync_vault_keys.*` | reversible, key never on the server (ADR 0007) | ciphertext + metadata |
| **`users.email`, `users.email_verified`** | **plaintext** (`internal/store/migrations/0008_users_email.sql:145-149`) | **plaintext** |
| `notification_queue` | no address, no subject, no body (`internal/store/migrations/0009_notification_queue.sql:86-101`) | metadata |
| **the DB credential itself** | — | **plaintext in every mode, including `require`** — it is in the startup packet |
| record metadata (id, version, size, timestamp) | plaintext | **plaintext** |

The two bolded rows are the ones the at-rest guarantee hides: `users.email` is plaintext at rest
**and in transit**, and the database credential itself crosses in the startup packet in every mode,
`require` included — TLS encrypts the packet, it does not empty it.

What TLS on this leg does **not** protect against, and an ADR must say so: a compromised lever host,
a compromised database superuser, a malicious DBA, a leaked backup. `sslmode` is a wire guarantee and
nothing more. One related correction the cert-ops angle found: ADR 0006's CANNOT sentence quotes
`systemctl show lever` printing the env file's contents, and **ADR 0010 retracts that claim**
(`lever.service:17-24` carries the corrected version) — the guarantee's wording needs that fix
wherever it is mirrored.

## Corrections to what the record had wrong

Per the rule `0006:432-437` states — "each superseded sentence is quoted here and the corrected
position given, because this record's accepted body is never edited in place" — four sentences in
shipped documents are wrong, each quoted with its `path:line` and corrected here rather than
edited where it stands.

1. **`ARCHITECTURE.md`'s "Seams left open on purpose" tally — "TWO of the four bullets still stand —
   the device-token expiry sweep and key rotation; notifications and the DB leg's TLS have both
   closed since."** Cited by heading because the file is shorter now than when this record measured
   it: `ARCHITECTURE.md` was 599 lines
   at `7054dc0` and is 483 at this branch's tip, so the tally's old `:546-547` runs past EOF. **That
   quoted sentence no longer exists as a sentence in the file — this branch rewrote it** into "ONE
   bullet still stands — the device-token expiry sweep; notifications, key rotation and the DB leg's
   TLS are CLOSED…", with the correction recorded in the parenthetical beside it. The quote above is
   therefore `7054dc0`'s text, kept as the record of what was wrong rather than as a live quotation.
   False when written and false now: four independent documents said the DB leg's TLS was open —
   that same section's own DB-leg bullet (cited as `:562-570` at `7054dc0`; one file contradicting
   itself two sections later),
   `docs/api-v1.md:1666-1673`, `docs/decisions/0007-total-sync-e2ee.md:528-535`, and this record's
   evidence report. The sentence is corrected here, and this branch's Task 3 did fix the file: the
   bullet now reads CLOSED and the tally counts ONE seam.
2. **The "every example URL in the tree uses `sslmode=disable`" claim**, standing in that same
   section's DB-leg bullet (cited as `ARCHITECTURE.md:564-565` at `7054dc0`; that bullet is now
   CLOSED and its sentence rewritten, so the claim is gone from the file) and in the database-leg
   bullet beside it in `docs/api-v1.md` (cited as `docs/api-v1.md:1669-1671` at `7054dc0`). **Both
   quoted sentences are therefore `7054dc0`'s text, kept as the record of what was wrong rather than
   as live quotations — this branch rewrote the api-v1 sentence away as well**, into "every example
   that *states* `sslmode` states `disable`", which is the position this correction argues for
   below. The claim also stands in three frozen `docs/research/*`
   files, which are not edited. The claim is wrong, and the correction carries the command that
   proves it rather than a bare number — an undated, unsourced count is what let the original claim
   stand unchallenged across five documents. Measured at `7054dc0`:
   ```
   grep -rn 'postgres://\|postgresql://' . --exclude-dir=.git --exclude-dir=docs --exclude-dir=bin \
     | grep -v sslmode | grep -v '_test.go:' \
     | grep -v 'config_database.go\|store/store.go' | wc -l
   ```
   which returns **4**: three operator-facing examples that state no `sslmode` at all
   (`.env.example:31`, `Makefile:26`, `README.md:113`) plus `README.md:195`, which is the config
   table naming the accepted schemes rather than an example. **That command no longer returns 4 on
   this branch's tip, and every difference is this wave's own doing** — which is exactly why the
   count is pinned to a command and a revision instead of asserted bare. Two comment URLs in
   `internal/config/config_dbtls.go` arrived (illustrative socket shapes inside a production
   comment, not operator-facing examples), and the README config-table row that used to stand at
   `:195` was EDITED, not merely moved: this branch's Task 4 (commit `8cfe7cc`) appended a sentence
   that mentions `sslmode` to it, so `grep -v sslmode` now drops the row and the count falls to 3.
   Its move from `:195` to `:206` is a CONSEQUENCE of that edit and not its cause — the row's own
   content is what removed it from the count, which is the whole lesson here: a row that names the
   accepted schemes is one sentence away from leaving the tally, and no line number records that.
   The amended command — excluding the one new production file — is what a future reader should run:
   ```
   grep -rn 'postgres://\|postgresql://' . --exclude-dir=.git --exclude-dir=docs --exclude-dir=bin \
     | grep -v sslmode | grep -v '_test.go:' \
     | grep -v 'config_database.go\|config_dbtls.go\|store/store.go'
   ```
   It returns **3** lines at the tip of this branch — the same three operator-facing examples and
   nothing else — so the number stays stable across edits that add no new operator-facing example.
   Separately, **11 of the 21** connection-string literals in `*_test.go` stated no `sslmode` at
   `7054dc0`; on this branch's tip the same measurement is **15 of the 44**, the growth being this
   wave's own tests. So the truth is neither "every example states `disable`" nor "no example states
   anything": some state `disable`, some state nothing, and **absent is `prefer`**, which is weaker
   than `disable` because
   pgx gives it unverified TLS *with a plaintext fallback*
   (`pgconn/config.go:987-988`, `:1092-1094`).
   `docs/research/settings-sync-schema-contract-and-secrets.md:382` is the only place in the tree
   that ever got this right — *"`sslmode=disable` **or omits it**"*. The claim itself appears in
   **6** places tree-wide (`grep -rn 'every example URL' . --exclude-dir=.git | wc -l` → 6), three
   of them frozen `docs/research/*` records.
3. **ADR 0004's characterisation as "the topology is the operator's."** That summary — carried at
   `0006:370-371` and `ARCHITECTURE.md`'s DB-leg bullet in "Seams left open on purpose" (cited as
   `:568-569` at `7054dc0`; the summary survives there, inside a bullet that now reads CLOSED),
   among others — drops the enforced half. ADR 0004 is
   a split, per `0004:17-28`: the operator's topology, *and* a boot refusal on plaintext-plus-non-
   loopback-plus-no-declared-proxy. This record inherits the split, not the summary, and no card
   should inherit the summary either.
4. **Card #36's own body.** It names `validateDatabaseURL` in `internal/config/config_validate.go`;
   the function is exported `ValidateDatabaseURL` and lives at `internal/config/config_database.go:47`
   (measured at `7054dc0` as `:40`; this branch's 7-line file header moved it, and the card's point —
   the wrong FILE — does not depend on the line). It says the OIDC client secret
   crosses the DB leg; it does not — the secret lives in the environment and is never persisted
   (`internal/config/config_oidc.go:71-74`, which also refuses to echo it into a startup error).
   And `internal/presence` is in-memory, so presence leases do not cross the DB leg either.

## Consequences

- **The `PGSSLMODE` gap is a card of its own** (limit 1 above), and it is the one with a shipped
  fix: `pgxpool.ParseConfigWithOptions` + `ConnStringAllowedKeys` constrains the connection string
  and fails closed; the pool-side placement is the alternative. Whoever takes it inherits the
  report's cross-cutting sub-fork (`db-leg-tls-sslmode-policy.md:375-384`) — config-side for the
  refusal, pool-side for what the pool actually is — and must say why two placements are not drift.
- **The `ssl=true` residual (limit 4 above) belongs to that same card, not to a second one.** Both it
  and limit 1 close at `pgxpool.ParseConfigWithOptions` + `ConnStringAllowedKeys`, because both are
  cases a config-side query read cannot see: one because pgx merges `PGSSLMODE` after the URL, the
  other because pgx rewrites the alias inside its own URI parser. A card that takes either should say
  so for both, or the tree ends up with two cards describing one placement and one of them reading as
  drift.
- **This record's own text was corrected in place, which the next section's rule forbids for a
  shipped body — and that is a distinction a future reader should inherit rather than rediscover.**
  The never-edit-in-place rule at `0006:432-437` exists so that a record other documents quote stays
  quotable: ADR 0006's body is a shipped record, and its gap note and Consequences bullet are amended
  by ADR 0013 through 0006's Addendum rather than edited. **0013 was written by this branch and has
  never shipped**, so commit `f767cbb`'s two behaviour changes are recorded here by correcting this
  record's own sentences and not by bolting an Addendum onto it: an ADR that documents an amendment to
  itself on the day it is written is a record of a conversation, not of a decision. What the rule does
  keep is the *evidence* discipline — every sentence added above is cited to the code line or the
  measured driver behaviour that forced it, and the claims the change invalidated are named rather
  than quietly deleted: the refusal `Detail`'s `sslrootcert=system` clause (once a promise the
  predicate broke) and the "two limits" count in "Considered options" B (now four).
- **`require` may never be described as "the floor"** — in any document, in any card, in any comment
  — without contradicting this ADR and `pgconn/config.go:989-997` at the same time. The accepted
  modes in prod are `verify-ca` and `verify-full`, and the difference between them (hostname
  verification) must be stated whenever either is named, per the section above.
- **`docs/deployment.md` is the operator's document, and it is created in wave 2 of this plan**
  (Task 4), so this ADR names it as the destination rather than describing its contents: the
  refusal's remediation, the CA story, and the socket case belong on the operator's page, not in
  this record. That division now holds, and §7 is the seam to watch: it is titled "The three limits,
  named" and opens "These are ADR 0013's limits", so **a limit added to this record without a
  matching sentence in §7 is a chain the operator's page hangs off and does not carry** — which is
  why the count note above records limit 4 as deliberately absent from §7 rather than as a
  disagreement between the two pages. The `sslmode=disable` examples in the `Makefile`'s
  `DATABASE_URL ?=` assignment and at `README.md:160` are re-justified there as dev/CI values.
- **What a future card inherits from ADR 0006:** the gap note at `0006:362-372` and the
  Consequences bullet at `0006:423-428` are amended by ADR 0013 through 0006's new Addendum, per
  the never-edit-in-place rule; nothing above either sentence in 0006's body changed.
