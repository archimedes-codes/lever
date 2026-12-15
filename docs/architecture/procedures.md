# Architecture: procedures

THIS FILE IS A SPLIT OF ARCHITECTURE.md, and it gets a header of its own for the
same reason `cmd/lever/migrate.go`'s does: the reason for the file is the reason
the file should not be re-folded later. ARCHITECTURE.md stood at 599 lines, one
under AGENTS.md's 600-line tripwire, with policy prose queued behind it — and
AGENTS.md's rule is that a file about to cross the tripwire is split in the same
commit that crosses it, "while the reason for it is still obvious." The reason is
obvious here: ARCHITECTURE.md's own header sentence names four procedures a
contributor repeats — add an endpoint, add a route-scoped middleware, add a
notification channel, add a migration — and the first three of those are one
contiguous block. `## Adding a migration` and `### Rolling back` STAY in
ARCHITECTURE.md: three in-tree citations name "Rolling back" by name or line
(including an exported error string in `internal/store/migrations/runner.go`,
user-facing output), and moving it would send an operator to a section that is
not there, or mean editing a second production package for a docs move.

UNVERIFIED, stated honestly: no document in the tree records a split convention
for ARCHITECTURE.md, so this seam was chosen along the file's own header sentence
and the reason is written here rather than cited. `docs/` holds `decisions/`,
`research/` and `runbooks/` beside its top-level documents, and `architecture/`
is a NEW subdirectory added by this split — there was no home for it before, and
nothing moved into it from elsewhere.

WHAT STAYS IN ARCHITECTURE.md: what each package owns, the dependency rule,
`## Adding a migration` with `### Rolling back`, the seams section, and the
policy that lives beside ADR 0004's prose there. The moved sections' bodies are
verbatim; rewording them is a separate subject.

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
