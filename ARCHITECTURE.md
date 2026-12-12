# Architecture

What each package owns, the one rule that keeps them honest, and the three
procedures a contributor repeats: add an endpoint, add a notification channel,
add a migration.

**[AGENTS.md](AGENTS.md)** is binding and owns the file-size rule (a file that
crosses ~600 lines gets split, not appended to) and the settled stack decisions.
This file does not restate them; it says where the seams are that the rule splits
along.

## The dependency rule

```
cmd/lever ─┬→ internal/server ─┬→ internal/auth      (imports nothing of ours)
           │                   ├→ internal/notify ─→ internal/config
           │                   └→ internal/ratelimit ─→ internal/config
           ├→ internal/store ─→ (pgx)
           └→ internal/store/migrations ─→ (pgx)   (only -migrate reaches this)

internal/config — leaf: imports nothing of ours; everything may import it.
```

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
- `auth` imports no package of ours at all. `auth.PairingStore` and
  `auth.TokenVerifier` are declared where they are consumed, so the pairing card
  implements them without `auth` depending on `store`.
- `cmd/lever` is the only package reaching both `store` (to open it, and for
  `-migrate`) and `server` (to serve), and the only one calling `os.Exit`.
  Everything else returns `fmt.Errorf("…: %w", err)`.

The rule earns its keep one specific way: the router takes a `store.Store`
interface and `store.Disabled` satisfies it, so the **whole HTTP server is built
and tested with no database running** (`internal/server/server_test.go`). That is
why every later card is cheap to test, and AGENTS.md asks each card to keep it.

## What each package owns

| Package | Owns | Deliberately does not own |
| --- | --- | --- |
| `cmd/lever` | Composition root; `-migrate`; signal handling; process exit. | Any handler or SQL statement. |
| `internal/config` | `LEVER_*` parsing, validation, `Safe()` masking. | Defaults for other packages. |
| `internal/server` | The chi router, middleware, handlers (including the two device self-management routes), JSON responses. | Business rules; persistence. |
| `internal/auth` | Codes, tokens, hashing, `RequireDeviceToken`, `TokenVerifier`, the device self-read service. | The router: it returns middleware, not routes. |
| `internal/ratelimit` | The claim attempt budget: bucket parameters, the per-address key, `Decision`. | HTTP. It never writes a response and renders no status. |
| `internal/notify` | The `Notifier` seam and one file per channel. | Who decides to notify, or when. |
| `internal/store` | The `Store` seam, `PG` (including the device self-read), `Disabled`. Its `migrations/` subpackage owns the embedded schema and runner. | HTTP status codes. |

`server.Deps` is the injection point: `Store` (required), `Notifier` (defaults
to `notify.Log`), `Pairing`, `Devices` and `Verifier` (the three nil together
when `LEVER_DATABASE_URL` is unset ⇒ `POST /v1/pairing/claim` and the two
`/v1/devices/current` routes answer 503 and protected routes answer 503 with a
bearer token), and the build identity. `New` validates only what would otherwise
nil-dereference in a request goroutine.

`Limiter` (nil ⇒ `POST /v1/pairing/claim` carries no attempt budget) is the one
collaborator mounted on a single route rather than a group, and it is the only
one `New` deliberately does not default: a budget nobody configured must not
invent one.

## Adding an endpoint

1. **Handler** in `internal/server/handlers_<subject>.go` — a new file once the
   subject is new, not another method on the existing pile. Reach collaborators
   through `s.deps`, never through a `pgx` import.
2. **Route** in `internal/server/routes.go`, inside the `Group` for its subject —
   one line. Protected routes go in a group that already `Use`s
   `s.requireDeviceToken()`.
3. **Test** in `handlers_<subject>_test.go`, driving `srv.Router()` through
   `httptest` — the real chain, no socket.

Already handled for you, so do not re-implement it: the request id, the request
log record, panic→500, and JSON `404`/`405`. Answer with `respondJSON` /
`respondError` (`respond.go`) and the `Content-Type` and the
marshalling-before-headers behaviour come with them. A route for an unbuilt
feature is registered anyway and answers **501**, not 404 — `handlers_seams.go`
says why that distinction is worth a file.

## Adding a route-scoped middleware

`claim_budget.go` is the in-tree example: a middleware that runs on ONE route
instead of on every request. Three things are easy to get wrong.

- **A group-level `r.Use` wraps every sibling route.** `r.Route(...)` is a fresh
  `NewRouter` holding all of them and `Group` is `With()`, so either wraps
  `/v1/pairing/code` as well as `/v1/pairing/claim`. `r.With(mw).Post(pattern,
  handler)` is the only chi form that reaches one leaf (`chi@v5.2.3/mux.go:236-257,
  428-433`). Mounting the claim budget on the group would spend a client's budget
  on a route that answers 501.
- **A mount-stub endpoint DOES carry a pattern, and it is the mount prefix — not
  `""`.** `Mount` registers `mALL|mSTUB` handlers for the prefix, `prefix` and
  `prefix+"/"` (`mux.go:322-327`), `setEndpoint` stores that pattern on the stub's
  endpoint (`tree.go:344-368`), and `FindRoute` appends the matched endpoint's
  pattern to `rctx.RoutePatterns` (`tree.go:388-392`). So a stub reads the prefix,
  which is versioned and would silently start matching a new sub-route.
  `chi.RouteContext(ctx).RoutePattern()` is exported and this package already calls
  it on every request (`middleware.go`'s request record). The claim audit record
  still pins `"POST /v1/pairing/claim"` as a **constant** — a choice about drift,
  not a limitation of chi: the middleware mounts on one route, so a constant cannot
  move without an edit review sees. Two further reasons to prefer it in a
  middleware that answers *before* `next.ServeHTTP`: chi's own doc says to read
  `RoutePattern` **after** calling the next handler (`context.go:109-118`), and the
  root `Mux` registers no `mALL` endpoint for `"/"`, so a route matching at the
  root reads `""`.
- **`buildMiddlewareChain` is the stack every request runs through, and
  `/healthz` is deliberately outside every limit.** Nothing that can refuse a
  request belongs there: an operator must be able to ask "is it up" when the
  answer is "no".

A per-route **deadline** follows the same shape — one line in the handler, with
`internal/store` untouched, because store is a leaf that cannot know what a
request is worth. `LEVER_CLAIM_TIMEOUT` is that line on the claim path; a future
card extending it adds a line per route.

## Adding a notification channel

`notifier.go` holds the interface and the channel-neutral `Message`.

1. New file named for the channel — `slack.go`, `discord.go`, `pushover.go` —
   with a type implementing `Send`. Never add a channel to `email.go`.
2. Validate with `msg.Validate()` first and return `ErrNotConfigured` when the
   settings are missing: a caller must never mistake "channel off" for
   "delivered".
3. Map `Message.Kind` onto whatever the transport offers; keep channel-specific
   fields in the implementation, not in `Message`.
4. Wire the choice in `cmd/lever/main.go:buildNotifier`, and mirror the test file
   naming (`slack.go` → `slack_test.go`).

`Send` runs on request goroutines, so an implementation must be concurrency-safe.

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

**There are no down migrations, and `Down` refuses rather than guessing.**
`migrations.DownUnsupported` is the sentinel and `make migrate-down` surfaces it,
so an operator never wonders whether the schema reverted. A generated down for a
table holding device credentials risks destroying data nobody can restore, so
each card decides its own rollback — a reversible `ALTER`, or a forward-fixing
migration — once it knows what it is rolling back.

## Seams left open on purpose

Nothing here claims to be implemented that is not. The seams still open are marked
`UNIMPLEMENTED` at their definitions: `POST /v1/pairing/code` — still a 501,
because minting a code needs an authenticated caller and there is no writer for
`users` and no OIDC yet (ADR 0001), not because nothing authenticates a device
(`RequireDeviceToken` is mounted and `VerifyDeviceToken` is implemented) —
`POST /v1/notifications/test`, and the expiry sweep, which nothing runs.

Pairing itself is no longer a seam: `auth.PairingService` mints and claims, `*store.PG`
implements `auth.PairingStore`, and `cmd/lever` supplies both `server.Deps.Pairing`
and `server.Deps.Verifier`, so the two cannot disagree about whether a database
exists. Each is nil only when `LEVER_DATABASE_URL` is unset — then the claim route
answers 503, and a protected route answers 503 with a bearer token and 401 without
one, exactly as it did while the code was unwritten.

Device self-management is no longer a seam either: `GET` and `DELETE
/v1/devices/current` are implemented, `*store.PG` satisfies `auth.DeviceReader`
structurally, and `cmd/lever` supplies `server.Deps.Devices` over the same
`*store.PG` — nil exactly when `Pairing` is nil, so the two routes answer 503
exactly when the claim route does. The revoke reuses `PairingService.RevokeDevice`
untouched; a revoked device gets lever's existing single 401, proved end to end by
`cmd/lever/devices_test.go`.

`Deps.Limiter` is a seam of the same kind and a different kind of open. It is
mounted on `POST /v1/pairing/claim` alone, `cmd/lever` builds it from
`LEVER_CLAIM_BURST`/`LEVER_CLAIM_INTERVAL` and owns its eviction goroutine —
`internal/server` never calls `Sweep`, because an O(live addresses) map pass on
lever's only unauthenticated route is the opposite of an abuse budget. What it
still does not close is the key: `chimw.RealIP` trusts the leftmost
`X-Forwarded-For`, so until the proxy-trust card (`tsk_bdee67d5`) lands the
per-address key is renameable by the attacker. The budget REDUCES that exposure;
it does not close it, and no doc here may claim otherwise.

`cmd/lever` also holds the one translation no other package can make: the store
reports a device miss as `pgx.ErrNoRows`, which `auth` cannot name and cannot mirror,
so the adapter in `cmd/lever/pairing.go` labels it `auth.ErrInvalidToken`. Without
that label a revoked device answers 503 "your credential is fine, lever is broken"
instead of 401. Neither `auth` nor `store` may import the other, and
`cmd/lever` is the only package that may import both.

A route wired to a seam answers 501 or 503 — never a plausible fake, never a 404.
That distinction is the point: a 404 sends someone to debug their URL, a 501 points
at the right backlog.
