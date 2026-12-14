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
| `cmd/lever` | Composition root; `-migrate`; signal handling; process exit; the website's adapters, the login budget's middleware and the **five** background sweepers (the claim budget, the login budget, expired SESSION rows, lapsed pairing codes and the notification queue's worker). | Any handler or SQL statement. |
| `internal/config` | `LEVER_*` parsing, validation, `Safe()` masking. | Defaults for other packages. |
| `internal/server` | The chi router, middleware, handlers (including the two device self-management routes), JSON responses. | Business rules; persistence. |
| `internal/web` | The website: HTML views, the human session, CSRF, and the human routes — login, the per-provider start, the callback, logout, the devices page, the mint form (`POST /mint`, the mint route's home), the settings view and reset, and the total-sync browser surface (`GET /sync`, `GET /sync/export`, the one same-origin `.js` asset). Imports `config` and `oidc` only. | `/v1`: every JSON route stays in `internal/server`, and the website never names `store` or `auth` — its seams are declared here and adapted in `cmd/lever`. |
| `internal/oidc` | The OIDC client: discovery, PKCE, state and nonce, ID-token verification, the provider registry. Pure: imports nothing of ours; go-oidc is used for discovery only. | Session or user concerns — it ends at a verified identity. |
| `internal/settings` | The at-rest cipher: AES-256-GCM over one HKDF-SHA-256-derived key per user, the AAD binding (`user_id`, key version, format version), the two sentinels (`ErrNotConfigured`, `ErrUndecryptable`). Pure: every import is the standard library, so the direct-dependency count does not move. | HTTP: it renders no status and knows nothing of `chi`. It also never canonicalises — that is `internal/server`'s `SettingsService.Put`, and `Seal` encrypts the bytes it is given. |
| `internal/sync` | The end-to-end encryption seam: the vault key's PBKDF2-HMAC-SHA-256 derivation from a user-supplied password, the record seal (AES-256-GCM with `user_id` and `record_id` bound into the AAD), the two byte layouts that make browser and server agree on the wire format, and the two sentinels (`ErrShortPassword`, `ErrUnopenable`). Pure: every import is the standard library, so the direct-dependency count does not move. | HTTP: it renders no status and knows nothing of `chi`. It also holds no route and touches no `Store` — the five `/v1/sync` handlers move opaque bytes and never call `Seal` or `Open`, because the records are sealed client-side (ADR 0007). |
| `internal/auth` | Codes, tokens, hashing, `RequireDeviceToken`, `TokenVerifier`, the device self-read service, and `UserService.Provision` — the writer that populates `users`. | The router: it returns middleware, not routes. |
| `internal/ratelimit` | The attempt budgets — the claim one and the login one, both from `config.AttemptBudget`: bucket parameters, the per-address key, `Decision`. | HTTP. It never writes a response and renders no status. |
| `internal/notify` | The `Notifier` seam, one file per channel, the fan-out, and the queue's POLICY and PASS (`queue.go`, `queue_loop.go`), the channel set (`channelconfig.go`) and the two fixed prose pairs (`prose.go`). | Who decides to notify. **It avoids "when" ENTIRELY:** `Queue.DrainOne` owns how long ONE pass works and nothing about when the next starts — `Queue.Run`, which owned an idle tick, was deleted for having no production caller — so all of "when" stays in `cmd/lever`: the goroutine, the interval from `LEVER_NOTIFY_QUEUE_INTERVAL`, the join, and the final drain bounded by `LEVER_SHUTDOWN_TIMEOUT`. |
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

## Adding an endpoint

1. **Handler** in `internal/server/handlers_<subject>.go` — a new file once the
   subject is new, not another method on the existing pile. Reach collaborators
   through `s.deps`, never through a `pgx` import. Where a handler needs to pair a
   store with something else — `settings_service.go` pairs `*store.PG` with
   `internal/settings` — the pairing is a collaborator beside the handlers, so no
   handler ever holds an intermediate value it might log.
2. **Route** in `internal/server/routes.go`, inside the `Group` for its subject —
   one line. Protected routes go in a group that already `Use`s
   `s.requireDeviceToken()`, and each subject gets its OWN group: a group-level
   `r.Use` wraps every sibling, so adding to `routeDevices` would silently change
   what that route table claims.
3. **Test** in `handlers_<subject>_test.go`, driving `srv.Router()` through
   `httptest` — the real chain, no socket.
4. **Declare the scope**, one line in `internal/server/scope_resolver.go`'s
   `routeScopes`, or the route answers 503 "route scope is not declared" to every
   caller including one holding a valid token. The key is the pattern `chi.Walk`
   reports, so a nested `r.Route("/v1/x")` + `Get("/")` will not match a flat
   `"/v1/x"` entry — `TestEveryProtectedRouteHasADeclaredScope` compares `Walk`'s
   pattern against the table, and `routeSettings` in `routes.go` carries the measured
   table of the four registration forms.

Already handled for you, so do not re-implement it: the request id, the request
log record, panic→500, and JSON `404`/`405`. Answer with `respondJSON` /
`respondError` (`respond.go`) and the `Content-Type` and the
marshalling-before-headers behaviour come with them. An UNBUILT route used to be
registered anyway and answer **501** rather than 404 — `handlers_seams.go` says why
that distinction was worth a file — but that convention now has no members: that
file's words are "the tree's LAST 501 IS GONE", no handler in `internal/server`
answers 501 any more, and none may be reintroduced without a reason recorded in that
file. A new route is a built route.

## Adding a route-scoped middleware

`claim_budget.go` is the in-tree example: a middleware that runs on ONE route
instead of on every request. Three things are easy to get wrong.

- **A group-level `r.Use` wraps every sibling route.** `r.Route(...)` is a fresh
  `NewRouter` holding all of them and `Group` is `With()`, so either wraps
  `/v1/pairing/code` as well as `/v1/pairing/claim`. `r.With(mw).Post(pattern,
  handler)` is the only chi form that reaches one leaf (`chi@v5.5.0/mux.go:241-262,
  428-451`). Mounting the claim budget on the group would spend a client's budget
  on a route that never asked for it. (The route this example was written around
  — `/v1/pairing/code` — has since MOVED to `internal/web`, so the sibling it
  would have burned the budget on is now the router's 404; the leaf-mounting
  argument is unchanged and the claim route's own mount is what this paragraph
  is about.)
- **A mount-stub endpoint DOES carry a pattern, and it is the mount prefix — not
  `""`.** `Mount` registers `mALL|mSTUB` handlers for the prefix, `prefix` and
  `prefix+"/"` (`mux.go:338-341`), `setEndpoint` takes that pattern as a PARAMETER
  and stores it on the stub's own endpoint struct — `h.pattern = pattern` for the
  `mALL`, every-method and named-method branches alike (`tree.go:353`, body
  `353-380`) — and `FindRoute` appends the matched endpoint's pattern to
  `rctx.RoutePatterns` (`tree.go:400-402`). So a stub reads the prefix, which is
  versioned and would silently start matching a new sub-route.
  `chi.RouteContext(ctx).RoutePattern()` is exported and this package already calls
  it on every request (`middleware.go`'s request record). The claim audit record
  still pins `"POST /v1/pairing/claim"` as a **constant** — a choice about drift,
  not a limitation of chi: the middleware mounts on one route, so a constant cannot
  move without an edit review sees. Two further reasons to prefer it in a
  middleware that answers *before* `next.ServeHTTP`: chi's own doc says to read
  `RoutePattern` **after** calling the next handler (`context.go:133-136`), and the
  root `Mux` registers no `mALL` endpoint for `"/"`, so a route matching at the
  root reads `""`.
- **`buildMiddlewareChain` is the stack every request runs through, and
  `/healthz` and `/readyz` are deliberately outside every limit.** Nothing that
  can refuse a request belongs there: an operator must be able to ask "is it up"
  when the answer is "no". `/healthz` is LIVENESS — it answers a static
  `{"status":"ok"}`, touches nothing and NEVER fails — so an uptime monitor or a
  systemd/k8s liveness probe polls it; `/readyz` is READINESS, it pings the store
  and MAY answer 503, so the probe that decides whether traffic should be routed
  here polls that one — and the ping proves the database to be REACHABLE and
  answering, not the schema to be current: `handleReady` calls only `Store.Ping`,
  so a process on an old schema pings happily and answers `{"ready":true}`.
  Neither carries a throttle, a claim budget or auth: a probe that can be
  refused cannot see the outage it was watching for, and the 503 `/readyz` is
  allowed to give comes from the store, not from a limit.
  `TestHealthzIsNeverRateLimited` probes both and pins the absence of a limit.

A per-route **deadline** follows the same shape — one line in the handler, with
`internal/store` untouched, because store is a leaf that cannot know what a
request is worth. `LEVER_CLAIM_TIMEOUT` is that line on the claim path; a future
card extending it adds a line per route.

## Adding a notification channel

`notifier.go` holds the interface and the channel-neutral `Message`.

1. New file named for the channel — `slack.go`, `discord.go`, `pushover.go` —
   with a type implementing `Send`. Never add a channel to `email.go`.
2. Validate with `msg.Validate()` first, then answer **the right one of two
   sentinels** when something is missing, because "this channel is off" and "this
   notifier cannot deliver anything" are DIFFERENT ANSWERS once there is a fan-out:
   - `ErrChannelDisabled` when THIS CHANNEL's credential is empty — a fan-out
     (`fanout.go`) skips it and the other channels still answer. It maps to
     `CauseChannelDisabled`, which `QueueNext` rule 3 parks on attempt 1.
   - `ErrNotConfigured` when the notifier as a whole cannot deliver — no SMTP host
     and no From, a destination that is not the pinned host — which parks a queued
     row as `CauseConfig`.

   The instruction used to say only the second, and it predates the fan-out: collapsing
   the two would mean a deployment with Discord configured and Slack not parks every
   notification instead of sending the Discord one. `errors.go` is the record of the
   two, and `classifySentinel` is the one place the mapping to a `Cause` lives.
3. Map `Message.Kind` onto whatever the transport offers; keep channel-specific
   fields in the implementation, not in `Message`.
4. Add the credential to `internal/config` (a `LEVER_` variable, masked by `Safe()`)
   and to `notify.ChannelConfig` in `internal/notify/channelconfig.go`, append the
   constructor to `buildChannels` — which is what `buildNotifier`'s ONE call into
   `notify.ChannelChannels` reaches — and mirror the test file naming
   (`slack.go` → `slack_test.go`). The channel is then in the fan-out and in the
   queue's delivery path together, because both are built from that one set.

`Send` runs on REQUEST goroutines on the synchronous fallback path AND on the
notification worker's goroutine on the queued path, so an implementation must be
concurrency-safe either way — one worker with one in-flight send per channel is the
bound the second path puts on it, and no channel may keep per-send state of its own.

WHAT THE ROUTE DOES AND DOES NOT DECIDE, and it is worth reading before adding a
channel, because the two routes are the only production callers `Send` has ever had.
`POST /v1/notifications` takes `{"kind":…}` and nothing else: the recipient is the
authenticated device's OWNER, resolved by `store.PG.NotifyAddress`, which filters on
`email_verified` and on `email IS NOT NULL` — so a human whose provider sends nothing
or sends an unverified address gets a **204 and NOTHING QUEUED**, which is ADR 0008's
stated cost rather than a defect. A human WITH a verified address gets a **202**: the
owner id is written to `notification_queue` and the ADDRESS IS DISCARDED, because it is
resolved at DELIVERY instead (ADR 0009's section 2 — a `to` column would void the
at-rest property for one column). The subject and body are lever's own, chosen by a
`switch` over `Message.Kind` returning two fixed-literal pairs that live in
`internal/notify/prose.go`, so nothing a device sends can reach the mail.
`POST /v1/notifications/test` is the operator probe and is
the one route that takes an address in its request, so a channel can be checked
without a provisioned human — and it ALWAYS sends synchronously, because a probe has
no owner to queue.

A new channel therefore needs **no handler change**, and the sentence is still true
with a queue in the path — but it is true for a sharper reason than it was, so read it
as a claim about WHERE the composition lives rather than about how much work a channel
is. `submitNotification` composes prose and calls `Notifier` on the synchronous path
only; the queued path writes a row and never touches a notifier, and the worker
delivers through `notify.Fanout` over the SAME channel set the fallback uses. So a new
channel is reached by both paths from one credential and one constructor call, and the
handler is untouched by either.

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
**five** background sweepers `cmd/lever` owns and joins are the claim budget, the
login budget, expired SESSION rows, lapsed pairing codes and the notification
queue's worker, and no sweeper touches `devices`.

The queue's worker joined that set on the card that landed it (ADR 0009), so the count
in this paragraph moved from four to five and the rule it illustrates did not: every
goroutine `cmd/lever` starts is started in `cmd/lever` and joined by
`runBackgroundSweepers`, and `internal/server` starts none — it holds nil-able
references, and a sweeper started there would outlive the store it sweeps, which is a
use-after-close rather than a leak and no health check shows it. What the queue's
worker adds is a goroutine that HOLDS POOL REFERENCES across a send, which is why it is
joined FIRST of the five rather than last.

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
`error="insufficient_scope"`. FOUR protected groups require the one scope the
tree ships, `{lever:device}` — `routeNotifications`, `routeDevices`,
`routeSettings` and, since total sync, `routeSync` — so the 403 arm has no
traffic yet. (The count used to read "both protected groups", which stopped being
true the day the device routes were split out of `routeNotifications` and has been
wrong twice since; the scope claim beside it never was. `grep -c 'requireDeviceToken()'
internal/server/routes.go` is the count, and
`TestEveryProtectedRouteHasADeclaredScope` is what walks the four groups' leaves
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

`cmd/lever` also holds the one translation no other package can make: the store
reports a device miss as `pgx.ErrNoRows`, which `auth` cannot name and cannot mirror,
so the adapter in `cmd/lever/pairing.go` labels it `auth.ErrInvalidToken`. Without
that label a revoked device answers 503 "your credential is fine, lever is broken"
instead of 401. Neither `auth` nor `store` may import the other, and
`cmd/lever` is the only package that may import both.

**Settings sync is not a seam any more, and the two seams this section still counts
are the device-token expiry sweep and key rotation: NONE of what is listed below is under `/v1`,
and two of the four entries are records of seams that have since CLOSED and are kept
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
settings card landed. **TWO of the four bullets still stand — the device-token expiry sweep and
key rotation; notifications and the DB leg's TLS have both closed since.** (The prose here used to
say "FOUR of them, of which ONE still stands" and never closed arithmetically: the settings card's
own list was four entries and did not include the device-token sweep, which is a fifth entry added
later, so the prose's "four" and this list's four-plus-one were never the same four.) Each is marked
below as open or closed rather than removed, because this list is a record:

- **The device-token expiry sweep — OPEN, and one of the TWO this section counts.** Unchanged and still
  nothing: no sweeper in
  `cmd/lever` touches `devices`, and ADR 0002's decision stands.
- **The notifications seam — CLOSED, and recorded here rather than deleted** because
  this list is the record of what that card found open. `POST /v1/notifications/test`
  was a 501; it is now a real handler, beside the real `POST /v1/notifications`, and
  both are in `internal/server/handlers_notifications.go`. What the notifications card
  left open is nothing under `/v1`, which is why this entry is closed rather than open
  — and it is why the 501 convention above has no members left either.
- **The DB leg's TLS — a CARD OF ITS OWN, and not a `/v1` seam.**
  `internal/store/store.go` passes `LEVER_DATABASE_URL`
  straight to `pgxpool.ParseConfig`, `sslmode` is neither enforced nor defaulted by lever, and
  every example URL in the tree uses `sslmode=disable`. ASVS v5.0.0-12.3.1 (L2) asks
  for TLS on all connections including databases. This is a property of the whole
  database leg rather than of settings sync, so it is a card of its own — the same
  fork ADR 0004 took for the public leg, where the answer was that the topology is the
  operator's — and it is recorded beside the at-rest guarantee because "TLS in
  transit" is half of what that guarantee claims.
- **Key rotation — CLOSED as a seam, and the entry the section still counts.** What the code owed
  this entry has landed and the seam is CLOSED: `cmd/lever rewrap` is the offline re-wrap (open each
  `user_settings` row under the old master key, seal the plaintext under the new one, CAS it back at
  a version bump), the two-slot model is ACTIVE/PREVIOUS with no per-row key version, and the key
  inventory (`docs/key-inventory.md`) and the compromise runbook
  (`docs/runbooks/settings-key-compromise.md`) exist. ASVS v5.0.0-11.2.2 (L2) asks that key
  replacement be possible; it is now possible AND built. What keeps this entry on the section's
  count is a DECISION, not a tool: rotating the key is an operator act — run `lever rewrap` until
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
