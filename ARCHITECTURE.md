# Architecture

What each package owns, the one rule that keeps them honest, and the procedures
a contributor repeats: add an endpoint, add a route-scoped middleware, add a
notification channel, add a migration.

**[AGENTS.md](AGENTS.md)** is binding and owns the file-size rule (a file that
crosses ~600 lines gets split, not appended to) and the settled stack decisions.
This file does not restate them; it says where the seams are that the rule splits
along.

## The dependency rule

```
cmd/lever ─┬→ internal/server ─┬→ internal/auth       (imports nothing of ours)
           │                   ├→ internal/notify ───→ internal/config
           │                   └→ internal/ratelimit ─→ internal/config
           ├→ internal/web ────┬→ internal/oidc ─────→ (go-oidc)
           │                   └→ internal/config
           ├→ internal/settings → (stdlib only)      leaf: a cipher, imports nothing of ours
           ├→ internal/store ──→ (pgx)
           └→ internal/store/migrations ─→ (pgx)     (only -migrate reaches this)

internal/config — leaf: imports nothing of ours; everything may import it.
internal/oidc  — leaf too: nothing of ours; its only external library is go-oidc,
                 and discovery is the ONE place that library is used.
internal/settings — a leaf in the same standing, and the newest one: it holds the
                 AES-256-GCM cipher and the HKDF-SHA-256 derivation over
                 LEVER_SETTINGS_MASTER_KEY, and every import is the standard
                 library, so the direct-dependency count does not move. Its
                 importers are internal/server (handlers_settings.go and
                 settings_service.go, which name settings.ErrUndecryptable and
                 settings.Service) and cmd/lever's settings.go, which builds it;
                 internal/web never names it and internal/store must never import
                 it — the direction is settings over store, never the reverse,
                 which is why store.SettingsView is declared in the store package
                 rather than imported.
internal/sync  — a leaf in the SAME standing as internal/settings and with ONE
                 difference worth stating, because the graph above does not draw
                 it: NOTHING IMPORTS IT YET. `go list -f '{{.ImportPath}}:
                 {{join .Imports " "}}' ./... | grep internal/sync` returns the
                 package's own line and no importer's. That is deliberate and not
                 an oversight — total sync's server side holds CIPHERTEXT ONLY, so
                 no lever package has a Seal or an Open to call, and the browser
                 that does the sealing is not in this tree (ADR 0007 Decision 10a).
                 The package exists so the wire format is pinned by code the client
                 can be checked against rather than by prose. Every import is the
                 standard library — crypto/aes, crypto/cipher, crypto/pbkdf2,
                 crypto/rand, crypto/sha256, encoding/binary, errors, fmt,
                 unicode/utf8 — so the direct-dependency count stays at four.
internal/web   — imports internal/config and internal/oidc only. It never names
                 internal/store, internal/auth or internal/server, so every seam it
                 needs is declared in it and adapted in cmd/lever.
```

Two things that look like edges and are not. **`internal/server` does not import
`internal/web`**: the website reaches the router as a plain `http.Handler` field on
`server.Deps`, so the dependency rule stays one-way and the website is handed down
the same way `Deps.Limiter` is. And the rule above is drawn from the real graph,
re-checked with the `go list` line below rather than predicted — `cmd/lever` is the
only package importing `web`, `oidc` and `store` together.

One way, no cycles. Check it with
`go list -f '{{.ImportPath}} -> {{join .Imports " "}}' ./... | grep archimedes`.

- `config` is a leaf. Nothing of ours appears in its imports.
- `ratelimit` imports only `config` of ours and `golang.org/x/time/rate`. It
  never imports `net/http` and never writes a response: it returns a `Decision`
  and `internal/server` renders it.
- Handlers never import `pgx` — `internal/server` does not import it at all.
  Everything a handler needs is a method on `store.Store` or a field on
  `server.Deps`.
- `store` never imports `server`, and neither do `auth` or `notify`:
  `auth.RequireDeviceToken` writes its own error JSON for exactly this reason.
- `auth` imports no package of ours at all. `auth.PairingStore`,
  `auth.TokenVerifier` and `auth.UserStore` are declared where they are
  consumed, so the pairing card implements them without `auth` depending on
  `store`. Satisfaction is NOT uniform, and the difference is the types:
  `*store.PG` satisfies `auth.PairingStore` and `auth.TokenVerifier`
  directly, because those interfaces' methods return plain strings; it does
  NOT satisfy `auth.UserStore`, whose methods return `auth.User` where the
  store returns `store.User` — same fields, different types — so
  `cmd/lever` carries `userStoreAdapter`. The website's `web.DeviceLister`
  is the same shape of mismatch (`web.Device` versus `store.DeviceRow`) and
  gets the same treatment. Do not write "structurally" where the types
  differ.
- `cmd/lever` is the only package reaching `internal/store` AND `internal/server`
  from OUTSIDE those two packages — the website's store-backed collaborators
  (sessions, provisioning, the device lister) are named there and nowhere else,
  and `internal/server`'s own files importing `internal/store` are not a
  counter-example, because that package IS `internal/server`. `cmd/lever` is
  also the only one calling `os.Exit`.
  Everything else returns `fmt.Errorf("…: %w", err)`.

The rule earns its keep one specific way: the router takes a `store.Store`
interface and `store.Disabled` satisfies it, so the **whole HTTP server is built
and tested with no database running** (`internal/server/server_test.go`). That is
why every later card is cheap to test, and AGENTS.md asks each card to keep it.

## What each package owns

| Package | Owns | Deliberately does not own |
| --- | --- | --- |
| `cmd/lever` | Composition root; `-migrate`; signal handling; process exit; the website's adapters, the login budget's middleware and the **seven** background sweepers (the claim budget, the login budget, expired SESSION rows, lapsed pairing codes, the notification queue's worker, the presence registry's expired leases and the storage tripwire's catalog probe). | Any handler or SQL statement. |
| `internal/config` | `LEVER_*` parsing, validation, `Safe()` masking. | Defaults for other packages. |
| `internal/server` | The chi router, middleware, handlers (including the two device self-management routes), JSON responses. | Business rules; persistence. |
| `internal/web` | The website: HTML views, the human session, CSRF, and the human routes — login, the per-provider start, the callback, logout, the devices page, the mint form (`POST /mint`, the mint route's home), the settings view and reset, and the total-sync browser surface (`GET /sync`, `GET /sync/export`, the one same-origin `.js` asset). Imports `config` and `oidc` only. | `/v1`: every JSON route stays in `internal/server`, and the website never names `store` or `auth` — its seams are declared here and adapted in `cmd/lever`. |
| `internal/oidc` | The OIDC client: discovery, PKCE, state and nonce, ID-token verification, the provider registry. Pure: imports nothing of ours; go-oidc is used for discovery only. | Session or user concerns — it ends at a verified identity. |
| `internal/settings` | The at-rest cipher: AES-256-GCM over one HKDF-SHA-256-derived key per user, the AAD binding (`user_id`, key version, format version), the two sentinels (`ErrNotConfigured`, `ErrUndecryptable`). Pure: every import is the standard library, so the direct-dependency count does not move. | HTTP: it renders no status and knows nothing of `chi`. It also never canonicalises — that is `internal/server`'s `SettingsService.Put`, and `Seal` encrypts the bytes it is given. |
| `internal/sync` | The end-to-end encryption seam: the vault key's PBKDF2-HMAC-SHA-256 derivation from a user-supplied password, the record seal (AES-256-GCM with `user_id` and `record_id` bound into the AAD), the two byte layouts that make browser and server agree on the wire format, and the two sentinels (`ErrShortPassword`, `ErrUnopenable`). Pure: every import is the standard library, so the direct-dependency count does not move. | HTTP: it renders no status and knows nothing of `chi`. It also holds no route and touches no `Store` — the five `/v1/sync` handlers move opaque bytes and never call `Seal` or `Open`, because the records are sealed client-side (ADR 0007). |
| `internal/auth` | Codes, tokens, hashing, `RequireDeviceToken`, `TokenVerifier`, the device self-read service, and `UserService.Provision` — the writer that populates `users`. | The router: it returns middleware, not routes. |
| `internal/ratelimit` | The attempt budgets — the claim one and the login one, both from `config.AttemptBudget`: bucket parameters, the per-address key, `Decision`. | HTTP. It never writes a response and renders no status. |
| `internal/notify` | The `Notifier` seam, one file per channel, the fan-out, and the queue's POLICY and PASS (`queue_policy.go`, `queue_loop.go`), the channel set (`channelconfig.go`) and the two fixed prose pairs (`prose.go`). | Who decides to notify. **It avoids "when" ENTIRELY:** `Queue.DrainOne` owns how long ONE pass works and nothing about when the next starts — `Queue.Run`, which owned an idle tick, was deleted for having no production caller — so all of "when" stays in `cmd/lever`: the goroutine, the interval from `LEVER_NOTIFY_QUEUE_INTERVAL`, the join, and the final drain bounded by `LEVER_SHUTDOWN_TIMEOUT`. |
| `internal/store` | The `Store` seam, `PG` (including the device self-read, the users rows and the sessions rows), `Disabled`. Its `migrations/` subpackage owns the embedded schema and runner. | HTTP status codes. |

`server.Deps` is the injection point: `Store` (required), `Notifier` (defaults
to `notify.Log`, so there is no "no notifier" 503 branch anywhere and the log
notifier answers a deployment with no SMTP), `NotifierAddress` (the collaborator
the real notification route reaches to resolve its owner's verified address, an
interface on `SettingsStore`'s and `SyncStore`'s reasoning, nil with no database ⇒
`POST /v1/notifications` answers 503 while the `/test` probe still works because it
takes its address from the request), `NotificationQueue` (the ONE-METHOD collaborator
the real notification route writes a `notification_queue` row through instead of
sending — the `*store.PG` with no adapter, nil with no database ⇒ the route falls back
to the synchronous send and answers 204, which is the pre-queue behaviour kept
testable rather than deleted), `Pairing`, `Devices` and `Verifier` (the three nil together
when `LEVER_DATABASE_URL` is unset ⇒ `POST /v1/pairing/claim` and the two
`/v1/devices/current` routes answer 503 and protected routes answer 503 with a
bearer token), `Settings` (the collaborator the two `/v1/settings` routes reach,
nil with no database OR no `LEVER_SETTINGS_MASTER_KEY` ⇒ those two routes answer
503), `Sync` (the collaborator the five `/v1/sync` routes reach, nil with no
database and with NO second cause ⇒ those five routes answer 503), `Web` (the
website as a plain `http.Handler`, nil with no
database ⇒ the mount is skipped and everything outside `/v1` and `/healthz`
answers the JSON 404), and the build identity. `New` validates only what would
otherwise nil-dereference in a request goroutine.

`Settings` and `Sync` are both interfaces — `server.SettingsStore` and
`server.SyncStore`, each with exactly one implementation, `*SettingsService` and
`*SyncService` — where `Pairing` and `Devices` are concrete pointers. Both shapes
keep the property that matters, a real nil a handler can test for, and the
difference is what each has to be driven through in a test: the settings routes'
412, 500 and undecryptable arms, and the sync routes' truncated pull and
missing-vault-key arms, are unreachable over a poolless `*store.PG`, which answers
`store.ErrDisabled` for every statement, and a concrete field could not be
substituted for one. Do not add a second implementation: the seam exists for the
arms above, not because a second production store is foreseeable.

`Sync` differs from `Settings` in ONE way that is a decision rather than an
accident, and it is the way the end-to-end guarantee is enforced structurally:
`SettingsStore`'s implementation pairs a store with a CIPHER, while
`SyncStore`'s pairs a store with NOTHING. There is no key field on `*SyncService`
and there must never be one — the records are sealed client-side (ADR 0007), and
a `Seal` or an `Open` call on this route would be adding a decrypt path to a route
whose contract is that the server cannot read the records. `internal/sync` is the
package that would supply those calls, and the fact that no lever package imports
it is the guarantee, stated as a graph edge rather than as a comment.

`Limiter` (nil ⇒ `POST /v1/pairing/claim` carries no attempt budget) is the one
collaborator mounted on a single route rather than a group, and it is the only
one `New` deliberately does not default: a budget nobody configured must not
invent one. The website's login budget does not travel through `Deps` at all: it
rides inside the `Web` handler, through `web.WebsiteConfig`'s `LoginBudget` seam,
mounted on the `/auth/login` leaf by `internal/web`'s own route table.

> The procedures for adding an endpoint, a route-scoped middleware, and a notification channel moved to [docs/architecture/procedures.md](docs/architecture/procedures.md) verbatim; `## Adding a migration` and `### Rolling back` stay here.

## Adding a migration

1. `internal/store/migrations/NNNN_name.sql` — four-digit sequence, lowercase
   name (asserted in `migrations_test.go`; zero-padding makes filename order
   equal apply order).
2. Nothing else. The files are `//go:embed`-ed, so the binary carries its own
   schema; the runner applies pending files in order, each with its
   `schema_migrations` row in the same transaction — a re-run is a no-op and a
   crash mid-migration records nothing as applied.
3. Feature tables belong to the card that needs them: `0001_init.sql` is
   pairing's schema and nothing else. Do not widen a file for a new feature.

### Rolling back

**Migrations are additive-only. There are no down migrations and none will
exist**, so every change is a forward fix. The card that lands a migration also
decides how the thing it changed gets unwound, and `migrations.Down` exists only
to say no: `migrations.DownUnsupported` is the sentinel, `TestDownIsExplicitlyUnsupported`
pins it, and its own message points here. An operator never wonders whether the
schema reverted, because it did not.

**Why.** A generated down is a guess about data the generator has never seen, and
the schema holds device credentials: a destructive rollback on this database
risks destroying data nobody can restore. The deployment it would run against is
one self-hosted Linux box with a `lever.service` unit, so the recovery path is
"apply the next migration", not "unwind" — the same reasoning `DownUnsupported`
states at its definition, and the one
`0002_users_and_owner.sql` records as a consequence rather than a surprise:
*"Changing it later needs a forward-fixing migration — `migrations.Down` refuses
(`migrations.DownUnsupported`), so there is no rollback to fall back on."*

**What "additive" means, and what a card does instead.** Additive is: a nullable
column, a new table, a new index, a constraint widened. Every file in
`internal/store/migrations/` is one of those — 0002's owner columns are nullable
precisely so minting works before `users` has a writer, and 0005's `scope` is an
`ALTER` with a `DEFAULT`, not a narrowing of a credential already issued.
Changing a column's MEANING is not additive, so it gets a forward-fixing
migration written the steps above already describe; if the old column must go,
it is dropped in a LATER migration, once nothing reads it.

`make migrate-down` prints the refusal rather than acting, and it is worth being
precise about where that happens: `runMigrations` in `cmd/lever/main.go` returns
`migrations.DownUnsupported` **before** it checks whether a database is
configured, so the refusal is reached with no Postgres, and `migrations.Down`
itself — and therefore this sentinel — is only ever reached by a caller that
calls it directly.

Three questions this section used to leave open, answered against the code as it
stands.

**Concurrent migration runs.** Two processes running `-migrate up` at once are
NOT serialised: the runner takes no advisory lock, and there is no `advisory`,
`pg_try_advisory` or `LOCK TABLE` anywhere in production code
(`grep -rniE 'advisory|LOCK TABLE' --include='*.go' internal/ cmd/` returns
nothing). What does exist is narrower and worth naming exactly. Each migration
file and its `schema_migrations` row are written in ONE transaction (`applyOne`),
and `schema_migrations.name` is the `PRIMARY KEY`, so two runners racing on the
same file cannot both record it: the loser fails on the duplicate key instead of
applying the migration twice. That is safety by construction against
double-apply — the failure mode that would corrupt a schema — and it is NOT a
lock: the loser's run reports an error rather than waiting. The exposure is
smaller than it sounds, because lever's own boot never runs migrations (next
bullet), so the realistic case is two operators typing `make migrate-up` at once.
No lock is added here; if one is ever wanted, it belongs on a card of its own.

**Automatic startup migration.** lever does NOT apply pending migrations when it
boots. `run()` never calls `runMigrations`; the only call site is inside
`if *migrate != ""` in `main`, so `./bin/lever` with no flag serves the schema it
was built against and changes nothing. That is the policy rather than an
omission: an operator applies the schema explicitly. A boot that mutates the
schema turns a rolling restart into a schema change, and a deployment that cannot
reach its database cannot boot at all — which is the opposite of the property
AGENTS.md asks every card to keep, that lever serves with no Postgres configured
and no SMTP. `/readyz` is NOT that probe, and this file used to say it was: the
handler pings the store and nothing else, so it answers whether the database is
reachable, and a process running against an old schema pings happily and answers
`{"ready":true}`. A probe that needs the schema to be CURRENT would need a
`migrations.CheckStatus`-backed surface, which has no production caller yet —
that is the next section's subject, and building it is a card, not a sentence.

**The schema-version surface.** `migrations.CheckStatus` and `Status` (including
`Status.String()`) exist, and today they have NO production caller: there is no
`make migrate-status` target, no endpoint, and no startup log line that reports
them. They are exercised by tests only, and they are the API a future
`migrate-status` target, operator tooling, or a schema-currency `/readyz` variant
would call — the surface a probe that needs the schema CURRENT would hang off, if
one is ever built — recorded here so nobody reads their existence as a shipped
feature. What an operator can do today is read
the database directly: `psql` against `schema_migrations` (`SELECT name,
applied_at FROM schema_migrations ORDER BY name;`, against `Names()` in
`internal/store/migrations/` for what should be there). No target and no endpoint
is added for it: stating the policy is not the same as building the surface, and
building one is a feature and a card.

## Seams left open on purpose

Nothing here claims to be implemented that is not. **ONE seam is left open, and it
is not an HTTP route**: the device-token expiry sweep, which nothing runs — the
**seven** background sweepers `cmd/lever` owns and joins are the claim budget, the
login budget, expired SESSION rows, lapsed pairing codes, the notification queue's
worker, the presence registry's expired leases and the storage tripwire's catalog
probe, and no sweeper touches `devices`.

The queue's worker joined that set on the card that landed it (ADR 0009), so the count
in this paragraph moved from four to five and the rule it illustrates did not; the
presence registry and the storage tripwire took it to seven and left the rule alone
again, so this sentence pattern is the paragraph's history rather than an exception
to it. What the rule is: every goroutine `cmd/lever` starts is started in `cmd/lever`,
joined by
`startBackgroundSweepers` (`cmd/lever/sweepers.go`). `runBackgroundSweepers` is not
that function under an old name — it is not a function at all:
`grep -rn "^func runBackgroundSweepers" --include=*.go .` returns nothing, and so
does a search for any call to it. What DOES survive is the NAME, in prose: 49
comment lines across 20 files, plus 19 more inside test-failure message strings,
which are the only non-comment occurrences and are text rather than code. An
earlier revision of this paragraph read the empty `^func` result backwards and
claimed the name itself was gone from the tree, which the plain
`grep -rn runBackgroundSweepers --include=*.go .` contradicts on sight.
`internal/server` starts none: it holds
nil-able references, and a sweeper started there would outlive the store it sweeps,
which is a use-after-close rather than a leak and no health check shows it.

THE ORDER IS A RULE AND NOT A COUNT, so it is stated as one here rather than as
"first of the five" — a count this paragraph no longer carries. The seven joins are
performed SERIALLY, in `joinBackgroundSweepers` (`cmd/lever/sweepers_join.go`), and
each `joinSweeper` waits on its channel with no timeout: a join is either answered
or waited for forever. That seriality is the whole of what makes the ORDER worth
writing down, and the rule the order implements is the one the next paragraph
names: **whoever can still be blocked on something outside this process or on a
lock joins FIRST, and the entry that cannot block joins LAST.** The queue's worker is
first because it DRAINS on the way out and a drain holds a connection across a
send. The two budget sweepers join SECOND and THIRD because their goroutines are
still sweeping when the join begins — `ratelimit.Memory.Run` joins its own
eviction goroutine and sweeps once more on the way out. The storage
tripwire joins THIRD rather than last because a catalog read holds a pool reference
for as long as its statement runs, and **that position is safe only because
`storageStatTimeout` bounds the probe at 2 s** — without the deadline a probe
blocked behind `ACCESS EXCLUSIVE` would stall every join behind it, and all seven
are serial. The presence registry joins LAST
because it holds no pool reference at all — it is a map — so it is the one entry that
cannot be waiting on a connection, and it joins accordingly.

**The order is NOT "the pool-capable half first", and an earlier revision of this
paragraph said it was — as did seven code comments: four in `cmd/lever/sweepers.go`,
two in `cmd/lever/sweepers_join.go` and one in
`cmd/lever/sweeper_background_test.go`.** That rule does not survive contact with
the list: the two budget sweepers, which join SECOND and THIRD, are
`ratelimit.Limiter` fields — `ratelimit.Memory` holds a map behind a mutex — that
touch no pool at all. There is no pool-capable half to sort into; what the order
actually rests on is which entries can still be blocked on a statement when their
join begins, and the one entry that can block for an unbounded time — the catalog
probe — is the one whose statement carries a deadline of its own. All seven of
those comments now state the same rule this paragraph states; `grep -rn
"pool-capable" cmd/lever/ ARCHITECTURE.md` prints FIVE lines — two in
`cmd/lever/sweepers.go`, three in this paragraph — and NOT ONE OF THEM ASSERTS THE
RULE: the first sweepers.go line is the sentence that retracts it at
`startBackgroundSweepers`, the second is the paragraph that explains why it could
not stand, and the three here name it in order to retire it. The word survives
only as the record of a retraction, which is the same shape this paragraph is in.

**NOTHING UNDER `/v1` IS A SEAM ANY MORE, AND THE 501 CONVENTION HAS NO MEMBERS
LEFT.** `POST /v1/notifications/test` and `POST /v1/notifications` are both
implemented (`internal/server/handlers_notifications.go`), so
`grep -rn StatusNotImplemented --include='*.go' . | grep -v _test.go` returns
nothing and the record of the convention lives in `internal/server/handlers_seams.go`,
which is where the mint route's retirement is recorded too. The 501 rule is HISTORY
now, not an available convention: a route wired to an unbuilt feature USED to answer
501 rather than 404 — a 404 from a deployed lever reads as "your client is pointed at
the wrong server" — and `handlers_seams.go`'s own words are that "the tree's LAST 501
IS GONE. No handler in this package answers 501 any more, and none may be
reintroduced without a reason this file can name", so every registered `/v1` route is
implemented and adding another 501 needs a reason recorded in that file rather than
assumed from this one. `auth.ErrNotImplemented` survives for
the one case that is not a route: the nil verifier, where
`RequireDeviceToken`'s unconfigured verifier reports that no credential can be
checked and the middleware answers 503.

The mint seam is closed. `POST /v1/pairing/code` is gone from `/v1` and answers
the router's JSON 404; its real handler is `POST /mint` in `internal/web`, behind
`RequireHumanSession`, minting for the signed-in human — the mint route
this file used to list as open, in the shape ADR 0002's Consequences named as
its reopening trigger. The writer behind it exists too:
`auth.UserService.Provision` populates `users` over `store.UpsertUser`, scoped
by `(oidc_issuer_label, oidc_subject)`, and the OIDC front door (login, the
per-provider start, the callback, logout) is implemented in `internal/web` over
`internal/oidc`. What the front door did NOT close is ADR 0002's decision:
device tokens still have no expiry, and the reasons recorded there stand.

Per-device scope is no longer a seam either: `devices` carries a `scope` column,
written at claim time, and `auth.RequireDeviceToken` enforces it per route
against a requirement table `internal/server` owns — `auth` receives a
`ScopeResolver` callback, so it still returns middleware and still owns no
route. A route that declares no requirement answers 503 rather than serving the
request, and a token whose scope does not cover the route answers 403 with
`error="insufficient_scope"`. FIVE protected groups stand behind
`requireDeviceToken` — `routeNotifications`, `routeDevices`, `routeSettings`,
`routeSync` and `routeControl` — and FOUR of them require the one scope the tree
ships, `{lever:device}`; `routeSync`'s three `/v1/sync*` keys instead require
`{lever:device, lever:sync}`, because card #39 gave a minted pairing code a
scope and ADR 0014
(`docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md`) widened
those three keys rather than narrowing any of them to a value no device holds. So
the 403 arm has no traffic from an existing device yet — but it is reachable now,
by a device minted `lever:sync` against any of the eleven keys that were not
widened. (The count used to read "both protected groups", which stopped being
true the day the device routes were split out of `routeNotifications`, then read
"FOUR" with `routeControl` missing from its own list, and has now been wrong
three times; the scope claim beside it was wrong a fourth time when the sync
three widened. `grep -c 'requireDeviceToken()'
internal/server/routes.go` is the count, and it returns 5;
`TestEveryProtectedRouteHasADeclaredScope` is what walks the five groups' leaves
and fails when one has no `routeScopes` entry.) ADR 0005
(`docs/decisions/0005-device-token-scope.md`) is the record, and it supersedes
ADR 0002 in full on the scope half only: expiry is reaffirmed on new grounds,
and the mint seam above stays closed.

Pairing itself is no longer a seam: `auth.PairingService` mints and claims, `*store.PG`
implements `auth.PairingStore` — directly, because that interface's methods
return plain strings — and `cmd/lever` supplies both `server.Deps.Pairing`
and `server.Deps.Verifier`, so the two cannot disagree about whether a database
exists. Each is nil only when `LEVER_DATABASE_URL` is unset — then the claim route
answers 503, and a protected route answers 503 with a bearer token and 401 without
one, exactly as it did while the code was unwritten.

Device self-management is no longer a seam either: `GET` and `DELETE
/v1/devices/current` are implemented, `*store.PG` satisfies `auth.DeviceReader`
structurally — its single method returns plain strings, the one pairing-side
seam the store meets directly — and `cmd/lever` supplies `server.Deps.Devices`
over the same `*store.PG` — nil exactly when `Pairing` is nil, so the two routes
answer 503 exactly when the claim route does. The revoke reuses
`PairingService.RevokeDevice` untouched; a revoked device gets lever's existing
single 401, proved end to end by `cmd/lever/devices_test.go`. The website's
device lister is NOT structural, though: `store.DevicesForUser` returns
`[]store.DeviceRow` where `web.DeviceLister` wants `[]web.Device`, so
`cmd/lever` maps the rows.

`Deps.Limiter` is no longer a seam, and its old caveat is retired with it. It is
mounted on `POST /v1/pairing/claim` alone, `cmd/lever` builds it from
`LEVER_CLAIM_BURST`/`LEVER_CLAIM_INTERVAL` and owns its eviction goroutine —
`internal/server` never calls `Sweep`, because an O(live addresses) map pass on
the one `/v1` route an unauthenticated client can reach is the opposite of an
abuse budget. The key it partitions on is no longer renameable by the attacker:
`chimw.RealIP` is out of the middleware chain, and a lever-owned resolver
(`internal/server`'s `clientip.go`) puts the client address on the request
context — the TCP peer by default, and `X-Forwarded-For` believed only when the
peer is a configured trusted proxy (`LEVER_TRUSTED_PROXIES`). The second budget,
the login one, is mounted the same way on the website's `/auth/login` leaf
alone; the callback carries no budget, because refusing a human mid-flow is
worse than the flood it prevents.

The resolver is one decision, and ADR 0004
(`docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md`) is its record — including the
topology it belongs to (a reverse proxy terminates TLS and lever never does) and the `prod`
guard beside it. ONE thing the resolver does **not** close stays open, not settled: an
attacker on a *trusted* network path still controls what that proxy reports — a filed gap, not
a closed one. The resolver used to leave a second gap open too — an IPv6 client rotating inside
its own /64 won a fresh bucket per request, because nothing between the resolver and the budgets
masked the address — but that one is now CLOSED: both budgets key on
`server.CanonicaliseClientAddress` (`internal/server/clientkey.go`), which masks an IPv6
address to its /64 and leaves IPv4, v4-mapped and zoned addresses untouched, and
`grep -rn 'CanonicaliseClientAddress' internal/server cmd/lever` finds the definition and its
two consumers, `internal/server/claim_budget.go` and `cmd/lever/login_budget.go`. The
canonicalisation deliberately lives in the consumers and not in `internal/ratelimit`, which
stays a leaf that never resolves an address — so the old `internal/ratelimit` grep still
returns nothing, and that is by design, not a leftover. The full record is the addendum to
ADR 0004.

The DB leg's TLS takes the same posture, and ADR 0004's split is the precedent
it follows: **no knob, no default, no clamp — one `prod` boot refusal, in
`checkDatabaseTLS` (`internal/config/config_dbtls.go`), on a posture lever that
cannot verify the connection** (`LEVER_DATABASE_URL`'s `sslmode`); the floor a
`prod` URL must meet is `verify-ca`-equivalent, and `require` is NOT it, because
`require` encrypts without authenticating. The decision and its limits are
ADR 0013 (`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`); the
operator-facing setup is `docs/deployment.md`. The DB leg is thus the SECOND leg
of the split ADR 0004 took for the public one — same posture, same shape — so
the two ADRs read as one position rather than two. One residual the reader will
otherwise discover in production: `PGSSLMODE` in the environment overrides
`sslmode` in the URL and so defeats the rule; that is ADR 0013's named limit,
not a bug.

`cmd/lever` also holds the one translation no other package can make: the store
reports a device miss as `pgx.ErrNoRows`, which `auth` cannot name and cannot mirror,
so the adapter in `cmd/lever/pairing.go` labels it `auth.ErrInvalidToken`. Without
that label a revoked device answers 503 "your credential is fine, lever is broken"
instead of 401. Neither `auth` nor `store` may import the other, and
`cmd/lever` is the only package that may import both.

**Settings sync is not a seam any more, and the ONE seam this section still counts
is the device-token expiry sweep: NONE of what is listed below is under `/v1`,
and three of the four entries are records of seams that have since CLOSED and are kept
because this list is a record rather than a live inventory.** `GET`/`PUT /v1/settings` are
implemented over `0006_settings_sync.sql`: `*store.PG` carries the four statements
(`ReadUserSettings`, `WriteUserSettings`, `DeleteUserSettings`, and `ListUserSettingsAfter` — the
fourth is the re-wrap's, and the one with NO ownership predicate: an operator-scoped, LIMIT-bounded,
keyset-paged walk over `user_id`) and they are on
`*PG` and NOT on the four-method `Store` interface, so `Disabled` gains no stub and
the no-database boot property holds by construction; `internal/settings` is the
AES-256-GCM leaf that seals and opens; `server.SettingsService` pairs the two so no
handler ever holds a plaintext byte; and `cmd/lever`'s `settings.go` decides whether
there is a key and whether there is a store. Each half is nil with no database OR
no `LEVER_SETTINGS_MASTER_KEY`, and then the two routes answer 503 rather than
storing plaintext. ADR 0006 (`docs/decisions/0006-settings-sync.md`) is the record —
the one row per user, the version as a strong `ETag`, the CAS with zero-rows-as-signal,
412 for stale and 428 for a missing `If-Match`, AES-256-GCM with a per-user DEK and
the AAD binding — and it carries the verbatim at-rest guarantee, the two places where
the tree corrected the design, and the open seams this section listed when the
settings card landed. **ONE bullet still stands — the device-token expiry sweep;
notifications, key rotation and the DB leg's TLS are CLOSED, and the DB leg's
TLS closed as a seam with a documented limit filed beside it, not vanished**
(corrected 2026-12-15, card #36: the tally here said "TWO of the four bullets
still stand" while the DB leg's TLS bullet below it described a rule that had
already landed as a card of its own — the same class of uncounted-bullet drift
the parenthetical below records). (The prose here used to
say "FOUR of them, of which ONE still stands" and never closed arithmetically: the settings card's
own list was four entries and did not include the device-token sweep, which is a fifth entry added
later, so the prose's "four" and this list's four-plus-one were never the same four.) Each is marked
below as open or closed rather than removed, because this list is a record:

- **The device-token expiry sweep — OPEN, and the ONE this section counts.** Unchanged and still
  nothing: no sweeper in
  `cmd/lever` touches `devices`, and ADR 0002's decision stands.
- **The notifications seam — CLOSED, and recorded here rather than deleted** because
  this list is the record of what that card found open. `POST /v1/notifications/test`
  was a 501; it is now a real handler, beside the real `POST /v1/notifications`, and
  both are in `internal/server/handlers_notifications.go`. What the notifications card
  left open is nothing under `/v1`, which is why this entry is closed rather than open
  — and it is why the 501 convention above has no members left either.
- **The DB leg's TLS — CLOSED as a seam, with a filed limit, and never a `/v1` seam.**
  `internal/store/store.go` passes `LEVER_DATABASE_URL`
  straight to `pgxpool.ParseConfig`; enforcement now lives in
  `checkDatabaseTLS` (`internal/config/config_dbtls.go`), a `prod`-only boot
  refusal whose floor is `verify-ca`-equivalent — decided in ADR 0013
  (`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`), with the
  operator setup in `docs/deployment.md`. The examples in the tree state the
  shape, not one number: every URL that *states* `sslmode` states `disable`, and
  the operator-facing ones that do not (`README.md`, `Makefile`, `.env.example`)
  state nothing — absent means `prefer` in libpq terms, which is weaker than
  `disable` because pgx gives it unverified TLS *with a plaintext fallback*. ASVS
  v5.0.0-12.3.1 (L2) asks for TLS on all connections including databases. This is a
  property of the whole database leg rather than of settings sync, so it was a
  card of its own — the same fork ADR 0004 took for the public leg, where the
  answer was that the topology is the operator's — and it is recorded beside the
  at-rest guarantee because "TLS in transit" is half of what that guarantee
  claims.
- **Storage and capacity — a MEASUREMENT that landed, and the seam it leaves open.**
  Nothing under `/v1` and nothing in the schema is owed here; what is owed is a
  decision, and it is not lever's to make. Half of card #38 shipped: a storage
  tripwire sweeper writes one INFO line per `LEVER_STORAGE_STAT_INTERVAL`
  (`cmd/lever/sweeper_storage.go`, subject `"sync storage: sync_records"`) over the
  three sizes split so TOAST is visible and a `tripwire` flag against autovacuum's own
  trigger, labelled LOCAL POLICY. What ships is a log line and not a reclaim: no mechanism
  in the tree returns bytes to the operating system, no per-user quota
  exists, and nothing in lever reads the line's output. What an operator does when
  the tripwire fires is
  `docs/runbooks/sync-records-storage.md` — the confirm-then-decide steps, the
  measured numbers, and the mechanisms that were considered and rejected.
- **Key rotation — CLOSED as a seam, closed-with-a-filed-limit and not on the section's count.** What the code owed
  this entry has landed and the seam is CLOSED: `cmd/lever rewrap` is the offline re-wrap (open each
  `user_settings` row under the old master key, seal the plaintext under the new one, CAS it back at
  a version bump), the two-slot model is ACTIVE/PREVIOUS with no per-row key version, and the key
  inventory (`docs/key-inventory.md`) and the compromise runbook
  (`docs/runbooks/settings-key-compromise.md`) exist. ASVS v5.0.0-11.2.2 (L2) asks that key
  replacement be possible; it is now possible AND built. What keeps this entry a
  record rather than an open seam is a DECISION, not a tool: rotating the key is an operator act — run `lever rewrap` until
  `failed == 0`, then swap the env file — and lever refuses to do it for you. Losing the key still
  loses every user's document permanently, because `migrations.Down` refuses and there is no
  RECOVERY path. ADR 0006's "The key obligation" section is where the inventory, the two-state
  model, the re-wrap path and the compromise runbook were first written down as owed; ADR 0010
  (`docs/decisions/0010-settings-key-rotation-and-re-wrap.md`) is where they are decided.

The 501/503 distinction is still the right distinction, but the two halves of it are
no longer in the same state: **503 is load-bearing today** — an unconfigured
collaborator, a nil verifier and an undeclared route scope each answer it, and the
notifications routes answer it when no database is configured — while **the 501 half
has no members left**. A route wired to a seam used to answer 501 rather than a
plausible fake or a 404, and that was the point: a 404 sends someone to debug their
URL, a 501 points at the right backlog. What changed is which routes are wired to
seams: a route whose feature has LANDED is not a seam and must not answer 501 — the
mint route answered 501 until the day it shipped, and on that day it MOVED to the
package that can authenticate it and `/v1` answers 404, the honest answer for a path
this server does not serve any more. `POST /v1/notifications/test` is the second half
of that history and the opposite move: it STAYED put and got BUILT, which is what
retired the tree's last 501 (`internal/server/handlers_seams.go`). So a new 501 is not
an available convention — it is a reintroduction that file has to be given a reason
for.
