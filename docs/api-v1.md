# lever v1 — the wire contract, as built

Every route lever's JSON API answers today, the exact JSON key sets, every status each one can
produce, and the rules a client must follow to use them. It is written for the Archimedes client:
the point is to build against a spec rather than against a guess, and the guess this file replaces is
"read the handlers and hope".

**What this file is not.** It is not a generated artefact and it is not machine-readable: nothing in
this tree consumes an OpenAPI, Swagger or JSON-Schema document — `grep -rli 'openapi\|swagger\|
json-schema'` over the repo finds exactly one hit, a research note that mentions the words — so a
generator would be a toolchain for a document no code reads, and the settled four-direct-dependency
count in `AGENTS.md` would move for nothing. **The executable half of the contract is the tests**, and
the key-set assertions are the ones to trust when this file and the code disagree:
`TestCurrentDeviceCarriesExactlyFiveKeys` is the idiom, decoding a response into
`map[string]json.RawMessage` rather than a struct, because **a struct cannot notice a key it has no
field for**. Its settings siblings are `TestSettingsGetCarriesExactlyThreeKeys` and
`TestSettingsPutCarriesExactlyTwoKeys`.

**Scope.** **Twenty-two** method+path pairs across **eighteen** distinct paths, all under `/v1`. The pair
count is the table's row count and is exact; the distinct-path count is stated explicitly below.
**Seventeen** of those distinct paths carry device-token protection; `POST /v1/pairing/claim` is the
only unauthenticated row:

| # | Method and path | Auth | Answers |
| --- | --- | --- | --- |
| 1 | `POST /v1/pairing/claim` | none — the code IS the credential | 201, 400, 409, 410, 429, 500, 503 |
| 2 | `GET /v1/devices/current` | device token | 200, 401, 500, 503 |
| 3 | `DELETE /v1/devices/current` | device token | 204, 401, 500, 503 |
| 4 | `GET /v1/settings` | device token | 200, 304, 401, 403, 404, 500, 503 |
| 5 | `PUT /v1/settings` | device token | 200, 400, 401, 403, 412, 413, 428, 500, 503 |
| 6 | `POST /v1/sync/records` | device token | 200, 400, 401, 403, 413, 500, 503 |
| 7 | `GET /v1/sync/records` | device token | 200, 400, 401, 403, 500, 503 |
| 8 | `GET /v1/sync/manifest` | device token | 200, 401, 403, 500, 503 |
| 9 | `GET /v1/sync/vault` | device token | 200, 401, 403, 500, 503 |
| 10 | `PUT /v1/sync/vault` | device token | 200, 204, 400, 401, 403, 413, 500, 503 |
| 11 | `GET /v1/sync/vault/key` | device token | 200, 401, 403, 429, 500, 503 |
| 12 | `POST /v1/sync/snapshots` | device token | 200, 401, 403, 500, 503 |
| 13 | `GET /v1/sync/snapshots/{id}/records` | device token | 200, 400, 401, 403, 404, 500, 503 |
| 14 | `POST /v1/notifications` | device token | 202, 204, 400, 401, 403, 413, 500, 502, 503 |
| 15 | `POST /v1/notifications/test` | device token | 204, 400, 401, 413, 502, 503 |
| 16 | `GET /v1/control/stream` | device token | 200, 401, 403, 503; a stream that outlives a method check also answers 405 |
| 17 | `POST /v1/control/beat` | device token | 200, 400, 401, 413, 500, 503 |
| 18 | `POST /v1/control/release` | device token | 204, 401, 500, 503 |
| 19 | `GET /v1/control/targets` | device token | 200, 400, 401, 500, 503 |
| 20 | `POST /v1/control/commands` | device token | 200, 202, 400, 401, 403, 404, 409, 413, 429, 500, 502, 503 |
| 21 | `GET /v1/control/commands/recent` | device token | 200, 400, 401, 403, 500, 503 |
| 22 | `POST /v1/control/decisions` | device token | 403, 401, 503 |

Rows 6 to 13 are **total sync** (ADR 0007). The first five move sealed record ciphertext or vault
metadata; row 11, `GET /v1/sync/vault/key`, deliberately delivers the wrapped key and its KDF inputs
to the authenticated device owner; rows 12 and 13 are the **atomic corpus snapshot pair** — creation
and one bounded keyset page — which serve one consistent, sealed-corpus view for the confirmed Replace
flow instead of a client-side cursor-0 replay. All eight answer no 404 for an empty state, except the
snapshot page route, which answers 404 for an unknown, foreign or replaced snapshot id — one answer for
all three, so the route cannot enumerate another tenant's snapshots. A nil `Deps.Sync` is the
handler-level 503 cause among them — no database, and no master key, because the server holds
ciphertext and never decrypts it.

**Rows 16 to 22 are the CONTROL surface** (ADR 0012, `docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md`):
the seven routes a **Control session** is made of, and sections 16 to 22 document all seven. They join
the table rather than sitting beside it, which is the opposite of the `POST /v1/pairing/code` case
below — that route answers the router's 404 and has no handler here, and these seven have handlers,
keys and status taxonomies. One of them, row 22, exists **in order to refuse**, and the route that
accepts is not under `/v1`; section 22 names it rather than dropping it.

Pairing's mint is NOT in this list, and the omission is deliberate: `POST /v1/pairing/code` was a 501
seam until the website card retired it. Its real handler is `POST /mint` in `internal/web`, behind
`RequireHumanSession`, and `POST /v1/pairing/code` now answers the router's JSON **404** — which
`ARCHITECTURE.md`'s "Seams left open on purpose" records. Also outside this file, and named so no one
reads the omission as an oversight: `GET /healthz`, `GET /readyz` and `GET /v1/version` are the
unauthenticated operational trio (`{"status":"ok"}`, `{"ready":…,"store":"postgres"|"disabled"}`,
`{"version":…,"commit":…}`); and everything outside `/v1` and `/healthz` is the website, a different
contract with cookie sessions.

**THE TWO NOTIFICATION ROUTES WERE PROMOTED INTO THE TABLE ABOVE, and the promotion is the point of
this paragraph's edit rather than a tidying.** They used to be listed here as a seam that answered
501. Once both are real, leaving them in this paragraph while the count said twelve would produce a
file that promises twelve routes and tabulates ten, so sections 14 and 15 below carry them with the
same per-route status tables every other row has. `POST /v1/notifications/test` is a SEPARATE ROW
from `POST /v1/notifications` and not a footnote on it: the two take different request bodies, and
the probe's answers are missing two statuses the real route can produce (403 and 500, both of which
exist only because the real route resolves an owner).

**THE FIGURES IN THE SCOPE SENTENCE HAVE BEEN STALE ONCE IN THIS FILE'S OWN HISTORY, so the
arithmetic below is stated in full rather than asserted, and it is stated so that a reader can
reproduce every number from the table rather than take it on trust.** `ARCHITECTURE.md` records the
same habit about a DIFFERENT figure — the number of protected groups, "wrong twice since" — so a stale
count is a property of hand-kept counts here and not bad luck in this file. What the table holds
today:

- **Rows 1 to 15: fifteen method+path pairs across ELEVEN distinct paths.** `/v1/devices/current`,
  `/v1/settings`, `/v1/sync/records` and `/v1/sync/vault` each carry two verbs, so 15 − 4 = 11.
- **Rows 16 to 22: seven pairs across seven distinct paths.** `/v1/control/commands` and
  `/v1/control/commands/recent` are two patterns carrying one verb each, so the control surface
  contributes exactly one row per path and shares no key.
- **Therefore twenty-two pairs across eighteen distinct paths; seventeen of those paths are protected.**

**AND THE PATH FIGURE NEEDS ONE SENTENCE OF CARE, because it is the figure that has gone wrong in
this repo before.** The Scope sentence counts **method+path PAIRS**, while the path figures below are
**distinct paths**, not paths that merely carry a row. `/v1/pairing/claim` is one row whose path carries
no second verb. Counted explicitly, the table has **eighteen distinct paths**, of which **seventeen are
protected** and only `POST /v1/pairing/claim` is unauthenticated. Both figures are reproducible from
the table's second column alone:

```bash
grep -cE '^\| [0-9]+ \| `' docs/api-v1.md                                  # pairs: 22
grep -oE '^\| [0-9]+ \| `(GET|POST|PUT|DELETE) /v1[^`]*`' docs/api-v1.md \
  | sed -E 's/^\| [0-9]+ \| `(GET|POST|PUT|DELETE) //; s/`$//' | sort -u | wc -l   # distinct: 18
grep -oE '^\| [0-9]+ \| `(GET|POST|PUT|DELETE) /v1[^`]*` \| device token' docs/api-v1.md \
  | sed -E 's/^\| [0-9]+ \| `(GET|POST|PUT|DELETE) //; s/` \| device token//' | sort -u | wc -l # protected distinct: 17
```

A third check reproduces the pair count from the code rather than from the prose:
`TestEveryProtectedRouteHasADeclaredScope`'s pinned list enumerates the **twenty-one**
method+path rows the device-token groups register — twenty-one and not twenty-two, because
`POST /v1/pairing/claim` is unauthenticated and is not in that list — and fails loudly if the router
and the list ever disagree.

## Rules that hold across the whole API

**One content type, one error shape.** Every response that carries a representation is
`application/json; charset=utf-8`, including the 404 and the 405. Every failure body has exactly one
key, `error`, holding a fixed string that is safe to show a client — never a wrapped internal error,
which can carry SQL, a host or a connection string:

```json
{"error":"the pairing code is not valid"}
```

There is no machine-readable error code anywhere in v1. Two statuses that a richer API would
distinguish by code are instead distinguished by status alone (412 rather than 409 for a stale write,
because 409 is already spent on credential replay). **A client must branch on the status, never on the
message text** — the messages are prose for a human reading a log.

**`502 Bad Gateway` is the API's answer for "a collaborator this route reached out to returned an
error", and the remote-control card widened it from one pair of routes to three.** It is a NEW member
of this API's status set: before the notifications card `grep -rn StatusBadGateway` returned zero hits
across Go and Markdown, and it does not contradict the rule above, because 502 *is* distinguished by
status alone. The collaborator was configured and reached, and it returned an error. The arms do
**not** all have the same delivery or retry meaning:

- **Enqueue failure:** `POST /v1/notifications` can answer 502 when `EnqueueNotification` fails before
  anything was queued or sent; a retry is safe. The probe has no enqueue arm.
- **Synchronous pre-DATA failure:** an SMTP failure before DATA does not accept the message at that
  channel, and the configured notifier may retry it synchronously. A 502 from the whole fan-out still
  does not prove that no other channel accepted: `Fanout.Send` succeeds when any channel accepts, so
  an all-failed result can include an ambiguous channel failure.
- **Post-DATA/ambiguous failure:** a synchronous notifier error does not prove that nothing went out.
  SMTP can fail at/after DATA after the relay accepted the message, and an HTTP channel can accept
  before its response is lost; a client retry may therefore duplicate the notification. The probe has
  the same synchronous ambiguity and writes no queue row.
- **Control failure:** `POST /v1/control/commands` records the command in the ledger before the
  write to a Target stream that EXISTED fails (today: its queue is full), so the body says so and a
  retry of that KEY is a replay rather than a second execution (section 20). **It is NOT a 202**:
  202 on this route means "recorded, and no stream was open to write to", which is a different fact
  from "a stream was there and the write failed" —
  `TestControlCommandToAnUnreadableStreamIsA502AndNotA202` is the pin.

It does not mean "your credential is fine but lever is broken" (that is 503), and it is not the
address-lookup failure status (that is 500). An enqueue 502 can specifically be a database/queue
failure; the route-specific bodies below keep that case distinct from a channel failure.

**The two bodyless statuses are not alike.** A `204` carries the content type and no body. A `304`
carries **no** `Content-Type` and no body, because RFC 9110 §8.6 forbids a field describing a
representation that is not there. Both are lever's own guarantee in `respond.go`, not the transport's
silence: `respondJSON` used to marshal `nil` to `"null"` and write it, and a route test could not see
the difference.

**Every request is logged as one JSON record** — `method`, `path` (never the query string, so a token
in a URL cannot reach the log), `status`, `duration`, `duration_ms`, `request_id`, `bytes`, `remote`,
`route` — and the id is echoed in `X-Request-ID`, honouring a caller-supplied one.

**Device tokens.** `Authorization: Bearer <token>` and nothing else: the scheme is matched
case-insensitively, a token in any other header is not read, and the 401 for "no credential presented"
carries a bare `WWW-Authenticate: Bearer` with no error code (RFC 6750 §3.1 requires that the
no-credential case carry none). A revoked device's token is dead immediately — the store lookup
filters `revoked_at IS NULL`, so a revoked token answers 401 like any unknown one, and `401` never
means "your credential is fine but our database is down" (that is 503).

**Every request behind a device token also stamps `devices.last_used_at`**, throttled to at most one
write per window, so a `GET /v1/settings` is not free. That is a visibility column and not an
enforcement one: nothing in lever expires a device for an old value.

**Rate limits.** Every `/v1` group carries a concurrency throttle (`ThrottleBacklog`: 256 in flight, a
128-deep backlog, 5 s of waiting). `POST /v1/pairing/claim` alone carries a per-address attempt
budget, which answers **429** before the handler runs, with a whole-second `Retry-After` rounded up —
and with **no** `Retry-After` at all when the wait would exceed 600 s or is zero, because a header
promising 9223372036 seconds is a worse lie than none. Neither the devices group nor the settings
group carries an attempt budget.

**The flat-path rule.** `GET`/`PUT /v1/settings` are registered as flat leaves, and `/v1/settings/`
with a trailing slash is a DIFFERENT path that this router does not serve: on an unmounted router it
answers the JSON 404, and in a composition that mounts the website at `/` it resolves to the mount's
catch-all. It is never a settings response and never a 503. The reason is load-bearing and not
tidiness — the scope table in `internal/server/scope_resolver.go` is keyed on what `chi.Walk`
reports, and only the flat form makes `Walk` and `Find` agree on `"/v1/settings"`, so the nested form
would fail `TestEveryProtectedRouteHasADeclaredScope` and then answer 503 "route scope is not
declared" to every caller. `TestSettingsPathIsRegisteredFlatAndNotNested` pins both spellings on both
verbs, so a future "tidy" that reintroduces the `r.Route` wrapper fails a named test.

**Unknown paths and unknown methods.** An unmatched path is the JSON 404 `{"error":"route not
found"}`; a known path with an unsupported method is `405 {"error":"method not allowed for this
route"}`. The two are distinct on purpose — collapsing them would hide a client bug behind a missing
route.

**Seventeen keys cover every protected route, and ELEVEN of them carry exactly one value; the six
`/v1/sync*` keys carry two.** The requirement table in `internal/server/scope_resolver.go` carries an
entry for every one of the six `/v1/sync*` patterns — `/v1/sync/records`, `/v1/sync/manifest`,
`/v1/sync/vault`, `/v1/sync/vault/key`, `/v1/sync/snapshots` and `/v1/sync/snapshots/{id}/records` —
and each of those six is **`{auth.ScopeDevice, auth.ScopeSync}`**, so a device
holding **either** `lever:device` or `lever:sync` is admitted by the scope gate on all eight sync handlers.
The other **eleven** keys — the device, notification, settings and seven control keys — remain exactly
**`{auth.ScopeDevice}`**, the same scope every other `/v1` route carries. **No route is narrowed**, and
the reason is structural rather than a matter of taste: **`Device.Scope` holds ONE string**
(`internal/auth/pairing.go`), read whole by one statement in
`internal/store/store_device_lookup.go`, and nothing anywhere in the tree splits it. A route requiring
`{lever:sync}` alone would therefore 403 every device minted today, which is the live lockout
`internal/server/scope_resolver.go`'s header, ADR 0005, ADR 0006's Decision 12 and ADR 0012 all warn
against — invisibly to CI, because the middleware's own tests hand back whatever scope they like. So
the requirement side widened while the credential side stayed single-valued.

**Do not "finish the job" by narrowing any key to a disjoint value.** A minted pairing code CAN carry a
scope now — `auth.PairingService.MintPairingCode` takes a `scope string`, `0011_pairing_code_scope.sql`
gives `pairing_codes` a `scope` column, and the claim copies the code's scope onto the device row it
creates — so the reason this paragraph used to give ("a narrower scope cannot be issued, because the
mint path has no way to express one") **is gone**. What survives is the rule, on a new reason: making
a disjoint requirement safe needs a device to hold TWO values, and it cannot, because `Device.Scope` is
one string. **`{auth.ScopeSync}` alone on any key would 403 every device in existence**, and a device
minted `lever:sync`-only passes the eight sync leaves and is refused by the other eleven. Turning that
cumulative state into something real is a TWO-change problem — a list-valued `devices.scope` plus a
splitting `ScopeSet.Covers` — both rewriting a hot path in `internal/auth`, and the second contradicting
`CONTEXT.md`'s glossary term for **Scope** ("a closed `resource:action` string, **not a list a client
picks from**"). ADR 0014 records it under "What this decision does NOT close" as a card of its own, so
it is refused by decision rather than deferred by oversight. `auth.ScopeSync` and its store twin
`defaultSyncScope` are the second members of the vocabulary, and the widening of the six sync keys is
what they were minted for.

**THE SEVEN CONTROL LEAVES JOIN THE DEFAULT-VALUE SET BY DECISION, AND NOT BY OMISSION** — which is
the difference this paragraph exists to record, because a reader who found the table's eleven
non-sync keys all reading `{auth.ScopeDevice}` could otherwise conclude the control surface was never
given a scope of its own. It was considered: ADR 0012 decides that a control scope is an **additive
entry** in `routeScopes` and a value in the enum, that **nothing in that record has to be unwound**
when it lands, and that ADR 0012's invitation is still ahead of us rather than discharged.

⚠️ **The reason the sync leaves used to give for the control leaves is no longer the reason, and the
clause that attributed it here is corrected rather than quietly dropped.** This paragraph used to say
"the reason it is not there today is the same one this paragraph gives for the sync leaves — the value
cannot be issued, so declaring it would 403 every device in existence". The first half is **false as
of ADR 0014**: a control scope IS issuable now, because a minted pairing code carries a scope and
nothing in the mint path restricts the value to one vocabulary member. What is unchanged is the
conclusion, and it now stands on its own: **declaring a control scope would still 403 every device in
existence**, because no device in existence HOLDS one — `Device.Scope` is a single string, so
declaring `{lever:control}` anywhere would refuse every caller that exists. Issuable-and-undeclared is
the state, and ADR 0012's Decision 3 owns the decision to reopen it. (The six `/v1/sync*` keys
widened precisely because a WIDENED set does not lock anyone out; a disjoint one does, and no control
key is widened.)

A control session's authority is therefore bounded by **its connection and by the device row's own
revocation state**, not by a scope string: a held stream is re-checked against `devices` every 30 s
and closed on a miss, and the beat refreshes the **Presence lease** rather than the credential
(section 16). So the single value in this table is doing less work on the control surface than
anywhere else, and the security boundary there is R1's absent vocabulary plus the re-check — not a
scope.

**The eight sync routes use four protected groups: the original sync group is the fourth, the key-delivery group the fifth, and the two snapshot no-store groups the sixth and seventh; the seven control leaves are the eighth.**
`routeSync` in `internal/server/routes.go` mounts `ThrottleBacklog` and
`requireDeviceToken` on its original `r.Group`, so it has its own 256-in-flight
/ 128-deep / 5 s concurrency throttle and **no** per-address attempt budget (the budget exists for
`POST /v1/pairing/claim`, the one route an unauthenticated client can reach). Its five original leaves are
registered FLAT, for the reason **the flat-path rule** above gives: a nested `r.Route("/v1/sync")`
would make `chi.Walk` report `"/v1/sync/records/"`, which is not a `routeScopes` key, and the leaf
would answer 503 to every caller. Eight handlers need six keys and that is the pattern-keyed table's
documented semantics, not an oversight — `POST` and `GET /v1/sync/records` share one key, `GET`
and `PUT /v1/sync/vault` share one, `/v1/sync/manifest` and `/v1/sync/vault/key` each have one verb,
and the snapshot pair is two leaves on two patterns — the collection path and the member path with its
`{id}` parameter.

The key-delivery leaf has its own flat group with the middleware order **no-store → throttle → device auth → handler**.
That order is load-bearing: `Cache-Control: no-store` covers the handler's 200 and error responses as
well as the throttle's 429 and the authentication middleware's 401/403/503 responses. It is not mounted
on the original sync group, so sibling routes do not inherit that policy. The two snapshot leaves each
get their own flat no-store group on the same order and for the same reason: the snapshot page carries
sealed corpus ciphertext, and every response it can produce must carry `Cache-Control: no-store`.

**The path-level contract is absolute, and it is backed by path-scoped root middlewares.** chi resolves
wrong-method 405s and not-found 404s at the mux level, BEFORE any route-group middleware runs — so the
group-level no-store middlewares cannot cover them. Root-level `vaultKeyPathNoStoreMiddleware` and
`snapshotPathNoStoreMiddleware` are therefore mounted before every other middleware and set
`Cache-Control: no-store` whenever the request path is exactly `/v1/sync/vault/key`, exactly
`/v1/sync/snapshots`, or under the `/v1/sync/snapshots/` member prefix, regardless of method or
fallback. This makes the approved contract — every response from those paths carries no-store — true
for every response the router can produce, without changing any sibling route's cache policy.
`TestVaultKeyPathNoStoreOnWrongMethodAndFallback` and `TestSnapshotPathNoStoreOnWrongMethodAndFallback`
pin this on the production router: a wrong-method request to those paths answers 405 with no-store,
and a sibling route's 405 does NOT inherit the header.

**`routeControl` is the sixth group and it needs SEVEN keys for seven handlers, because every control
leaf is one verb on one pattern.** There is **no `GET /v1/control/commands`**, and adding one to
"complete the pair" would register a pattern whose key already exists, so
`TestEveryProtectedRouteHasADeclaredScope` would stay green while
`TestUndeclaredRouteScopeTableHasNoWebEntries` silently stopped matching what the router registers.
The group mounts the same `ThrottleBacklog` the other groups carry and **one thing that makes it
different**: `GET /v1/control/stream` occupies a throttled request for as long as it is open, so a
deployment holding many streams spends the same budget as one serving many claims. That is accepted
rather than engineered around, and the reason it is affordable is that the stream holds **no
database connection** for its life — the re-check is a point query that starts and ends inside one
tick (`MaxConns` is 10). `cmd/lever` logs the open-stream count at shutdown, and the count is the
only observable signal that a drain expired, because a held connection is NOT cut by `Shutdown`
(section 16).

## 1. `POST /v1/pairing/claim`

The one-time exchange: a human pastes a pairing code, the client claims it, and lever answers with the
device token it may now use. **The code is the credential**, so this is the only `/v1` route an
unauthenticated client can reach — which is also why it is the only one with a per-address attempt
budget and the only one with a per-request deadline (`LEVER_CLAIM_TIMEOUT`).

**Request.** A JSON object with exactly one key, and unknown keys are REFUSED rather than ignored
(`dec.DisallowUnknownFields()`), so a client sending anything else is either a version skew or probing
for a field this handler never reads:

```json
{"code":"lever_pair_…"}
```

`lever_pair_` followed by 44 base64url characters is the whole value; the body is bounded at 512
bytes, which is room for indentation and a few extra keys and not for a flood. There is no device name
here on purpose: the name is supplied at mint time by the trusted caller, the claim transaction reads
`device_name` out of the `pairing_codes` row, and accepting one here would create a second source of
truth for a field the client cannot influence.

**Responses.**

| Status | Body | When |
| --- | --- | --- |
| **201 Created** | `{"token":"…"}` | The claim succeeded. **The token is shown exactly once** — only its SHA-256 hash is stored, so a client that loses it must pair again. One key, on purpose: the store returns a device id too and the service withholds it, because RFC 8628 §3.3's token response has the same shape. |
| **400 Bad Request** | `{"error":"a pairing code is required"}` | The body is absent, unparseable, over 512 bytes, carries an unknown key, or carries an empty `code`. It deliberately does not say "the code is wrong": an unparseable body must not leak whether a code exists, and reusing the 410 message would hand an attacker a free oracle on formatting. An empty body is also 400 — there is no document to claim. |
| **409 Conflict** | `{"error":"the pairing code has already been claimed"}` | A replay. Checked **before** expiry, because a code can be both consumed and expired and that is a replay rather than a dead code — stamp-and-keep preserves the evidence, so the replay answer must win the race. |
| **410 Gone** | `{"error":"the pairing code is not valid"}` | Three states, byte-identical: expired, matched-but-unlabelled, and a hash that was never inserted. "Does this code exist" is the one answer worth hiding, so the three share ONE message constant and the collapse is structural rather than a convention. |
| **429 Too Many Requests** | `{"error":"too many claim attempts"}` plus `Retry-After` (or nothing, per the rule above) | The per-address attempt budget refused it. The message says nothing about the code because the code was never looked at. |
| **500 Internal Server Error** | `{"error":"the claim could not be completed"}` | Every error that is not one of the four store sentinels: a driver failure, a cancelled context. **Never a 401**, which would blame the client for lever's outage, and never a 410, which would tell a client to go mint a new code while the database is down. |
| **503 Service Unavailable** | `{"error":"pairing is unavailable: no database is configured"}` | `LEVER_DATABASE_URL` is unset. Answered as the handler's FIRST statement, so a deployment with no database spends no work on parsing. |

A rejected claim writes TWO log records — a `WARN` `msg "claim rejected"` with five fields (`reason`,
`status`, `route`, `remote`, `request_id`) and the generic request record — and no record on either
line carries a code, a hash of one, or a body.

## 2. `GET /v1/devices/current`

A device reads its own row. **The device id comes from the request context, never from a URL**: there
is no path parameter and none may ever be added, which is what makes the route self-scoped by
construction — nothing to authorise, no ownership check, no 403 the HANDLER emits. (The scope gate in
front of the handler can still answer one; see below this section's status table.)

**Request.** No body and no parameters. `Authorization: Bearer <token>` is the whole request.

**Response — exactly five keys**, asserted by `TestCurrentDeviceCarriesExactlyFiveKeys`, which also
asserts `revoked_at` is ABSENT by name:

```json
{"id":"dev_7c2a","name":"my laptop","created_at":"2026-12-14T01:52:00Z","last_used_at":"2026-12-14T02:10:31Z","owner_id":"usr_9f2c1a"}
```

`last_used_at` is `null` when the device has never been seen since lever started recording it, and it
is a **visibility** signal only — a client must not read it as an enforcement deadline, because
nothing in lever retires a device for an old value. `revoked_at` is absent by decision rather than by
oversight: a device that reached this route is authenticated and therefore not revoked, so the field
could only ever be `null`, and a field that cannot carry information is worse than no field.

`owner_id` is the `users.id` of the human who owns this device — IDENTITY, never a credential, safe to
log beside the device's own id and name — and it is the AAD's user half on a sync client, which is why
a client that cannot read it cannot sync. **An empty `owner_id` means the device is UNOWNED**, and a
client must refuse to seal records under one: every record an install seals is authenticated under that
string, so an empty owner is a fail-closed AAD and sealing under anything else (a device name, say)
would be a fail-silent one. `TestCurrentDeviceAnswersAnUnownedDeviceWithAnEmptyOwnerID` pins that the
key is still PRESENT with an empty string on an unowned device, through a settable fake verifier, so
the assertion is non-vacuous.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the five keys above | The caller's own row. |
| **401 Unauthorized** | `{"error":"invalid token"}` | The credential is missing, malformed, unknown, or belongs to a revoked device. The message is fixed: a revoked token and a never-minted one are the same answer, and the 401 path's header is pinned unchanged by `TestUnauthorizedHeaderIsUnchangedByScope` (a bare `WWW-Authenticate: Bearer`, no attributes). |
| **500 Internal Server Error** | `{"error":"the device could not be read"}` | A driver failure or a cancelled context. Never a 401. |
| **503 Service Unavailable** | `{"error":"device management is unavailable: no database is configured"}` | No database, so `Deps.Devices` is nil. |

**The handler emits no 403 of its own, and the scope gate CAN.** There is nothing to authorise here —
the route is self-scoped — so no handler-level 403 exists, and this table correctly omits one. But the
middleware's `insufficient_scope` 403 **is reachable on this exact route, and is reachable now**: a
caller holding `lever:sync` is refused by `/v1/devices/current`, whose `routeScopes` key is
`{auth.ScopeDevice}` alone — one of the ELEVEN keys this branch did not widen. The passage this
replaces called that 403 unreachable and traffic-less, on the grounds that "every device holds
`lever:device` and every route requires exactly that"; **both halves are false.** A minted pairing
code can carry a scope, so a device can now be born holding `lever:sync` ALONE, and a device holding
only that value is admitted by the six `/v1/sync*` keys and refused by this one. See the scope
section under **Rules that hold across the whole API**, and
`TestASyncOnlyDeviceIsRefusedByANonSyncRoute`
(`internal/server/scope_widening_test.go`), which drives this exact path through the router and
asserts the 403, the `error="insufficient_scope"` challenge and the body.

## 3. `DELETE /v1/devices/current`

A device retires itself. The revoke is `PairingService.RevokeDevice` reached untouched — revocation
already had one path and this route does not add a second — and the row SURVIVES with a `revoked_at`
stamp, so audit history outlives the machine (`CONTEXT.md`'s **Revoke** entry).

**Request.** No body. `Authorization: Bearer <token>`.

**Response.** **204 No Content** with an empty body and lever's content type. There is no message and
no key set: `respondJSON` is given `nil`, and the 204 arm writes a header and nothing else.
**Do not restore a body here** — the status, the content type and the absence of any payload are what
this handler owes.

| Status | Body | When |
| --- | --- | --- |
| **204 No Content** | *(empty)* | The row is stamped revoked. Revoking yourself needs no special case: verification is per-request, so the in-flight handler is unaffected by the stamp it writes, and the caller learns its token is dead from its next 401 — RFC 7009 §2.1's contract. |
| **401 Unauthorized** | `{"error":"invalid token"}` | As above. |
| **500 Internal Server Error** | `{"error":"the device could not be read"}` | A driver failure or a cancelled context. |
| **503 Service Unavailable** | `{"error":"device management is unavailable: no database is configured"}` | No database, so `Deps.Pairing` is nil; or the store reported `auth.ErrStoreUnavailable`. The same fact as the read route's 503, reported by the same constant. |

**One more 503 shape exists on both device routes and is not a different failure.** When the verifier
cannot be consulted — in production that means `LEVER_DATABASE_URL` is unset, so the nil verifier is
consulted in any test that wires none — `auth.RequireDeviceToken` answers
`{"error":"token lookup failed"}` before the handler runs. It is still lever's one-key error shape,
but `internal/auth` writes it with its own helper rather than `server`'s, because `auth` may not
import `server`; the body is the same and the status is the same.

## 4. `GET /v1/settings`

One user's settings document, opened. **The owner is `devices.user_id` of the authenticating device**,
resolved in SQL from the device's own row and never taken from a path, a query parameter or a body
field — so the route is owner-scoped in the data sense while the credential stays self-scoped, and
`TestSettingsIsScopedToTheAuthenticatedDevice` drives a query-string and a body impersonation attempt
to prove no request field can change the owner.

**Request.** No body. `Authorization: Bearer <token>`, and optionally `If-None-Match`.

**Response — exactly three keys**, asserted by `TestSettingsGetCarriesExactlyThreeKeys`:

```json
{"settings":{"theme":"dark","editor.tabSize":2},"version":7,"updated_at":"2026-12-14T01:52:00Z"}
```

- `settings` is the document as the client pushed it, opened and copied through untouched — lever
  does not parse it and does not know its keys. It is `json.RawMessage`, not `any`, precisely so the
  document is NOT re-encoded on the way out.
- `version` is the row's integer version and it is ALSO the validator. There is deliberately **no
  `etag` key**: the validator travels in the `ETag` HEADER, where RFC 9110 puts a validator, and the
  test asserts `etag`, `e_tag`, `ETag`, `document`, `user_id` and `device_id` are all absent.
- `updated_at` is the database's clock (written by `now()` in the same statement that wrote the
  version), so the two cannot disagree.

**Headers on every 200 and 304:**

- `ETag: 7` — **strong and UNQUOTED**. RFC 9110 §13.1.1 requires strong comparison for `If-Match`, so
  a weak tag would never match and would silently disable the CAS; unquoted because that is what this
  server emits and a quoted value could be mistaken for the weak form. A client may send either
  spelling back.
- `Cache-Control: no-cache` on EVERY GET, because a document whose validator is the version is only
  useful if a client revalidates: a shared cache holding it would answer 200 with a version nothing
  can push against.

**The conditional GET.** `If-None-Match` equal to the current version — bare (`3`) or quoted (`"3"`) —
answers **304 Not Modified** with the `ETag` still set and NO `Content-Type` and no body. The matcher
is deliberately not RFC 9110 §13.2.2's full one: `*` means "any" and a list means "any of these",
neither of which a client that read this server's own strong tag can produce, and a server that
honoured `*` would be told to revalidate by a proxy rather than by the device that holds the
document. **An exotic matcher is ignored and the request answers 200 with the current document** —
`TestSettingsConditionalGetIgnoresAnExoticMatcher` pins `*`, a list, a weak tag and a stale version
all to 200. That is the safe direction to fail: the alternative is a 304 for a document the caller
never saw.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the three keys above | The document exists and opened. |
| **304 Not Modified** | *(empty, no Content-Type)* | `If-None-Match` matched the current version. |
| **401 Unauthorized** | `{"error":"invalid token"}` | Missing or unknown bearer credential. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync settings"}` | The device is authenticated and correctly scoped but has NO OWNER, so there is no document to read. This is the first 403 any handler in the tree emits (the middleware's `insufficient_scope` 403 has no traffic from a device holding `lever:device` — but it is reachable, by a device minted `lever:sync`, on the eleven keys that were not widened), it is constructed deliberately in tests, and the empty user id is never handed to the store — which is what keeps the 404 arm below from meaning two different things. |
| **404 Not Found** | `{"error":"no settings document exists for this user yet: push one with a PUT and If-Match \"0\" to create it"}` | The user has never pushed. 404 rather than an empty 200, because a missing document and an empty one are different states and a client that cannot tell them apart cannot tell whether to push. |
| **500 Internal Server Error** | `{"error":"the settings document could not be read or written"}` | A driver failure, a cancelled context, or `settings.ErrUndecryptable` — a row that cannot be opened is a key change or a corrupt value, never anything the caller did, and it must never be reported as a client error. The log line carries the error's TYPE and not its text, because a pgx error can carry a row value and on this route the row value is the sealed document. |
| **503 Service Unavailable** | `{"error":"settings sync is unavailable: no database (LEVER_DATABASE_URL) or no LEVER_SETTINGS_MASTER_KEY is configured"}` | The collaborator is nil, which is ONE fact with two causes — no database or no master key — and the message names both because a client that can tell them apart can fix its own deployment. Answered as the handler's first statement. |

There is no `429` on this route beyond the group's concurrency throttle, and no attempt budget: the
budget exists for the claim route, the one `/v1` route an unauthenticated client can reach.

## 5. `PUT /v1/settings`

The write, and it is a compare-and-swap whose validator is REQUIRED. Two devices of one user editing
one document is the case the whole design is shaped around: the loser is told, nothing is written, and
its retry at the version it re-reads wins.

**Request.** `Authorization: Bearer <token>`, **`If-Match` (required)**, and a JSON body that must be
ONE JSON object:

```json
{"theme":"dark","editor.tabSize":2}
```

`If-Match` takes a bare non-negative integer (`7`) or the same integer quoted at both ends (`"7"`) —
both, because RFC 9110 §12.3 quotes an entity tag and this server emits an unquoted one, so refusing
either spelling would make the wire a trap. **`If-Match: 0` is the first push** and creates the row at
version 1; zero means "never written", so a push at 0 against a user with no row is the create
operation and not a stale write. A half-quoted value (`"7`) is malformed rather than lenient.

The body is bounded at **256 KiB**, a constant beside the handler rather than a `LEVER_` variable,
because nothing branches on the number. It is ~129× the measured ~2 kB TOAST crossover — or ~128×
on the rounded 2048-byte denominator; an earlier revision of this file said 24×, which no pair of
figures yields either way, and ADR 0010 records the correction. It is a measurement of synthetic
data, not a requirement, and the bound exists so one device cannot make every other device of that
user read a multi-megabyte document.

**What the server does with the body, in order.** It is read as one JSON object (an array or a scalar
is refused at the door even though `jsonb` would store it forever — nothing below the HTTP layer would
ever catch it), trailing data after the first value is refused rather than silently discarded, and the
resulting bytes are **canonicalised before they are sealed**: unmarshalled and marshalled back out,
which sorts map keys recursively. That step is what makes "two devices push the same settings in
different key orders and pull back byte-identical documents" true — `jsonb` normalisation cannot do it
(the stored value is an opaque JSON string with no keys to reorder) and encryption certainly cannot
(a fresh nonce per seal makes ciphertext non-deterministic by construction). ADR 0006 records it as a
correction to the design, and `settings_canonical_test.go` pins it.

**Response — exactly two keys**, asserted by `TestSettingsPutCarriesExactlyTwoKeys`, with `etag`
asserted absent:

```json
{"version":8,"updated_at":"2026-12-14T02:01:14Z"}
```

The version the row landed AT, so a client can chain its next push without a second read — and the
same `ETag` and `Cache-Control: no-cache` headers as the GET, set before the body write, because a
header set after `respondJSON`'s `WriteHeader` is dropped.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | `{"version":…,"updated_at":…}` plus `ETag` and `Cache-Control: no-cache` | The CAS won. `version` is `version + 1` in the same statement that proved the version it replaced. |
| **400 Bad Request** | `{"error":"If-Match must be a single strong entity tag"}` — or `{"error":"the request body must be a JSON object"}` | `If-Match` is present but is not a strong integer tag: a weak tag (`W/7`), a list (`"3", "4"`), a negative version, or not a number. RFC 9110 §12.3 lets a recipient IGNORE a malformed `If-Match`, and that is the one reading which would turn this into an unconditional write. The second message is the body's: it is absent, unparseable, carries a second JSON value, or is not an object — and the client gets the requirement, never `encoding/json`'s byte offset, because quoting one back would echo the caller's own payload into a response. |
| **401 Unauthorized** | `{"error":"invalid token"}` | Missing or unknown bearer credential. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync settings"}` | An unowned device, as on the GET. |
| **412 Precondition Failed** | `{"error":"the document has moved on: re-read /v1/settings and retry the push at the version it reports"}` | The CAS lost: the row's version is not the one `If-Match` named. **Nothing was written** — the WHERE clause refuses the statement before it can touch the row, so the stored document is byte-unchanged. 412 and not 409 because lever already spends 409 on credential replay and the error body has no code field to distinguish the two. No log line at `ERROR`: a conflict is a normal outcome of two devices editing one document. |
| **413 Payload Too Large** | `{"error":"the settings document is too large"}` | The body is over 256 KiB. Recognised by `*http.MaxBytesError`, and the bound is this route's property rather than the router's. |
| **428 Precondition Required** | `{"error":"a PUT to /v1/settings requires If-Match"}` | `If-Match` is absent. 428 (RFC 6585 §3) exists for exactly this case, and it is what makes the CAS non-optional: a PUT that could omit its validator would be an unconditional write. |
| **500 Internal Server Error** | `{"error":"the settings document could not be read or written"}` | A driver failure, a cancelled context, or a cipher failure. Never a 401. A FIRST push — `If-Match: 0` — can also answer 500 on a race the client cannot see: the device was revoked, or its owner's row was deleted, between authenticating the bearer token and the write landing, and the INSERT then hits the `users` foreign key. If you see that 500 on a first push, your `If-Match: 0` is not wrong; re-read and retry, and if it persists the credential or the tenant is gone. |
| **503 Service Unavailable** | the same two-cause message as the GET | The collaborator is nil: no database or no `LEVER_SETTINGS_MASTER_KEY`. |

Every refusal above that concerns the request is answered **before** the store is touched, and the
tests assert the store was never asked — a request refused at the boundary must not have spent a
seal, a write or a version. The statement order is deliberate: nil collaborator (503) first, then the
defensive 401, then the unowned 403, then the validator header, then the body — reading a body before
the caller is authenticated would let a client make lever parse a payload it was going to refuse
anyway.

**Two 500s worth knowing about.** A first push can fail on the `users` foreign key (no such tenant) or
on the primary key (two devices of one user both pushed at 0), and both arrive as SQLSTATE 23503. They
are NOT distinguished by constraint name, because both answer 500 and the client's recovery is
identical either way — re-read, then push at the version it sees. Labelling the missing-owner arm a
conflict would tell a client its version is stale when the truth is that no tenant exists. In
production the missing-owner arm is unreachable, because the 403 above fires first.

## 6. `POST /v1/sync/records`

One push: a bounded JSON array of sealed records, stored whole. **The owner is `devices.user_id` of
the authenticating device**, resolved in SQL from the device's own row and never taken from a path, a
query parameter or a body field — the rule sections 4 and 5 state, and for the same reason. A body
field named `user_id` changes nothing, because this handler never reads one;
`TestAPushingDeviceCannotNameAnotherUsersRecords` drives two devices with a body claiming a third user
and asserts the collaborator was handed the *authenticated* owner both times.

**Request.** `Authorization: Bearer <token>` and a body that is ONE JSON ARRAY of objects with the two
keys below:

```json
[{"record_id":"msg-7f3a","payload":"wq2CdHbF…"},{"record_id":"note-0001","payload":"AAECAxJkbg…"}]
```

- `record_id` is the client's own natural key — Archimedes' `(session_id, kind, message_key)` for a
  message, `(session_id, seq)` for a native message — and it is the `(user_id, record_id)` primary key
  half of the row, so **re-pushing an id REPLACES that record**. It must be 1 to 256 characters
  (`maxSyncRecordIDLen`); empty and over-length are both 400.
- `payload` is **base64 of the whole sealed blob, nonce included**, and **lever does not open it** —
  it has no key, no password and nothing to derive one with, which is why `sync_service.go` holds a
  `*store.PG` and no cipher. The blob is `nonce(12) ‖ ciphertext ‖ tag(16)`: 12 bytes of AES-GCM nonce,
  the ciphertext, then the 16-byte GCM tag (`internal/sync`'s layout). There is therefore **no separate
  `nonce` field on the wire and no `nonce` column in the table** (0007 §10) — hand lever the exact
  bytes your own seal produced, nothing re-framed.
- An EMPTY array `[]` is a valid push: it allocates nothing and answers 200 with `{"records":[]}`. A
  bare `null` is NOT `[]` and is refused as the shape error it is.
- The body is bounded at **`maxSyncPushBytes` = 4 MiB**, applied by `http.MaxBytesReader` inside the
  handler rather than by a middleware, because it bounds ONE push and is this route's property. The
  derivation is stated here in full (an earlier revision cross-referenced "the one
  `maxSettingsBytes` gives for its own", which was false — that constant gives a bare ratio with no
  derivation; ADR 0010 records the correction): the largest measured record is 129,491
  bytes, which seals to ~172 kB and base64's to ~230 kB, so 4 MiB is ~32× the largest measured SEALED
  record's wire form — a few dozen large records or ~1,700 typical ones. The bound's PURPOSE is the
  settings route's: one device must not make every other device's first pull multi-megabyte.
- **AND THE PUSH IS BOUNDED BY COUNT AS WELL AS BY BYTES: `maxSyncRecordsPerPush` = 4,096 records**,
  which is a SECOND bound rather than a restatement of the first, because the two answer different
  questions. `maxSyncPushBytes` bounds what one REQUEST may carry; 4,096 bounds how many STATEMENTS one
  TRANSACTION may run. `UpsertSyncRecords` allocates once and then runs one `QueryRow` per record
  inside a single transaction holding the user's `sync_record_versions` row lock for all of them, so a
  body inside the byte bound does not bound the LOCK: 4 MiB of ~100-byte records is ~40,000 sequential
  round trips with the tenant's counter locked the whole time, and every other device of that user
  blocks behind it. Against the measured distribution 4,096 is unreachable for a corpus of typical
  records (~2.3 kB sealed, where the byte bound already caps a push at ~1,700), so what it bounds is
  the shape the byte bound cannot see — a flood at or under the ~2.5 kB wire minimum of an empty sealed
  blob, where 4 MiB fits ~40,000. It is checked against the decoded ARRAY'S LENGTH before a single
  record is decoded, so an over-long push never spends 40,000 base64 decodes to arrive at an answer the
  array's own length already gave, and it is refused in the handler rather than the store because the
  transaction would already be open. A push of exactly 4,096 is accepted: the bound is inclusive of
  itself (`TestPushWithMoreRecordsThanTheBoundIs400`).

Trailing data after the first JSON value is refused rather than silently discarded, on
`readSettingsObject`'s reasoning: a push is ONE array, and a client that sent two has a bug worth a
400 rather than a silently truncated push.

**Response — one key, `records`**, one entry per pushed record **in the input's order**:

```json
{"records":[{"record_id":"msg-7f3a","version":5,"updated_at":"2026-12-14T09:30:00Z"},
            {"record_id":"note-0001","version":6,"updated_at":"2026-12-14T09:30:00Z"}]}
```

The `version` values come from a **per-user sequence** — `sync_record_versions`, one row per user,
bumped by an `INSERT … ON CONFLICT (user_id) DO UPDATE … RETURNING` that allocates the whole block in
one statement (0007 §4, `allocateSyncVersionsSQL`). **Those numbers are opaque and may skip; what they
mean for a client that pages through the corpus is documented once, on the route that consumes them —
section 7.** A push reports what was allocated; it carries no cursor and no continuation.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | `{"records":[…]}` | The push stored: one entry per input record, in order, each the echoed id, the allocated version and the row's `updated_at` (RFC 3339). `TestPushReturnsTheAllocatedVersions` pins the order and that what reached the store was the DECODED blob rather than its base64 text. |
| **400 Bad Request** | `{"error":"the request body is not valid JSON in the shape this route accepts"}` | The body is absent, unparseable, carries a second JSON value, is a bare `null`, is not an array, carries a `record_id` outside `[1,256]` characters, or carries a `payload` that is not standard base64. The client gets the fact and never the parse error's text: `encoding/json`'s syntax errors name a byte offset, and quoting one back would echo the caller's own payload into a response. `TestPushRejectsAMalformedBody` pins the taxonomy. |
| | `{"error":"a push carries more records than one push may carry"}` | The body parsed, was within 4 MiB and carried more than `maxSyncRecordsPerPush` = 4,096 records. **400 and NOT 413**, which is the whole reason this row is a second line and not part of the 413 below: the body is not too LARGE, it is too numerous — the same class as a `record_id` over 256 characters. The message is its own rather than the malformed-body one because that message would be FALSE here: a client that has to split its push needs to be told the COUNT was wrong and not to re-read its JSON. The collaborator is never reached, so the transaction is never opened. `TestPushWithMoreRecordsThanTheBoundIs400` pins the 400, its own message, and that a push of exactly 4,096 is a 200. |
| **401 Unauthorized** | `{"error":"invalid token"}` | Missing, malformed, unknown or revoked credential — answered by the middleware before this handler runs, which `TestUnauthenticatedRequestCannotPush` pins along with the collaborator never being reached. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | The device is authenticated and correctly scoped but has NO OWNER, so there is no corpus to write to. Section 4's reasoning for the settings 403 applies unchanged: 403 rather than 404, and the empty owner id is never handed to the store. |
| **413 Payload Too Large** | `{"error":"the request body is too large"}` | The body crosses `maxSyncPushBytes`, recognised by `*http.MaxBytesError` — the same technique `maxSettingsBytes` uses. `TestPushOversizedBodyIs413` pins it. |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | A driver failure or a cancelled context on the version allocation or the upsert. **Never a 401** — a store outage must not blame the device, which `TestStoreFailureIs500AndNever401` pins. The log line carries the error's TYPE and not its text, because a pgx error can carry a bound parameter and on this route that parameter is a sealed payload. |
| **503 Service Unavailable** | `{"error":"sync is unavailable: no database (LEVER_DATABASE_URL) is configured"}` | `Deps.Sync` is nil. **ONE cause, not two**: unlike the settings 503 this names no master key, because these routes hold ciphertext and need no key to name. Answered as the handler's FIRST statement, before any body is read, so a deployment with no database spends no work on parsing — `TestNilSyncCollaboratorIs503` drives all eight routes. |

**There is no 404 on any of the record, manifest or vault sync routes**, and no 412 or 428: a push creates, a pull answers
an empty page, the manifest answers an empty array, the vault GET answers `has_vault_key:false`, and
the key-delivery GET answers the same miss shape without a 404, so
"you have nothing yet" is never a failure status here. The absence is a decision rather than an
oversight.

## 7. `GET /v1/sync/records`

The keyset pull. **The owner is `devices.user_id` of the authenticating device**, resolved from the
device's own row and never from a parameter — so a cursor or a limit cannot move the owner, and the
only thing a caller controls is where in ITS OWN corpus it resumes.

**Request.** No body. `Authorization: Bearer <token>`, plus two optional query parameters:

| Parameter | Absent means | Accepted | Out of range |
| --- | --- | --- | --- |
| `cursor` | `0` — from the beginning | any integer | CLAMPED to `[0, 8388608]` |
| `limit_bytes` | `defaultSyncPullBytes` = **1 MiB** | any integer | CLAMPED to `[1, maxSyncPullBytes]` = **8 MiB** |

**An out-of-range integer is CLAMPED and not refused**, and the split between that and the 400 is the
whole parameter rule: the clamp is the server protecting the caller from its own arithmetic, and a 400
would teach clients to pre-clamp wrongly. So `cursor=-7` reaches the store as `0`, exactly as
`cursor=0` does (`TestPullClampsAnOverLargeCursor`), and `limit_bytes=99999999` reaches it as 8388608
(`TestPullClampsAnOverLargeLimitBytes`). A value that is not an integer AT ALL is a different fact and
earns a 400, because the server cannot clamp a typo: `?cursor=abc`, `?cursor=12.5` and `?limit_bytes=1e3`
are all 400, none echoes the offending value, and the collaborator is never reached
(`TestPullRefusesANonIntegerCursor`).

**The two parameters take DIFFERENT FLOORS, and the cursor's floor is `0`.** A cursor is a position in
the sequence, `0` means "from the beginning", and it is what an ABSENT cursor means — the pull's own
predicate is `version > $cursor`, so `0` admits every record the user has ever been allocated and
excludes nothing. The record at **version 1 is reachable only from a cursor of 0**, because a first push
does allocate it (`allocateSyncVersionsSQL` creates the sequence row at the record count, so a push of n
allocates 1..n), and flooring the cursor at 1 would make `version > 1` the beginning: a real record that
never arrives, while the pull answers `truncated:false` and looks caught up. That floor is not a tuning
choice, it is the correction the pull's tests carry, and `TestPullCursorFloorIsNotTheLimitBytesFloor`
asserts the two floors SEPARATELY in one request — `?cursor=0&limit_bytes=0` must reach the store as
`0` and `1` — because one shared clamp is how the version-1 record became unreachable in the first
place. `limit_bytes` keeps its floor of 1 for the opposite reason: a zero-byte page is meaningless
rather than meaningful, and a client loops on `truncated`, so a bound of 0 would answer an empty page
forever and stall the loop the server started.

`limit_bytes` is a CEILING and not a promise: **a single record whose payload is larger than the bound
is still returned**, because the bound is a floor on progress and not a refusal — a record that could
never be returned because it alone exceeds the bound could never sync at all. `truncated` is true in
that case and the client's next pull starts after it. The ceiling sits above the push bound
deliberately: a pull re-reads what was pushed over MANY pushes, since every device pulls the whole
corpus once, so its ceiling is the corpus size rather than one request's body. The default is small on
purpose, because the client controls how much it takes per round trip and a large default would make
every first pull pay for a corpus most clients paged through.

**Why a limit exists at all, in the design's own words for Firefox's docstring:** *"The limit lets us
make progress for large collections, where the sync is likely to be interrupted before we can fetch
everything."*

**The pull is KEYSET and NOT offset-paginated**, and the reason is measured rather than preferred: the
skip-n `OFFSET` form degraded **4.4×** across an 86,000-row table (10.753 ms at skip 85,000) where the
keyset form was **flat** (2.341 ms) — and on an append-only corpus a skip-n read skips n rows in
CURRENT PHYSICAL ORDER, so every append below the cursor shifts the window underneath a client mid-sync.
The statement is `WHERE user_id = $1 AND version > $2 ORDER BY version, record_id LIMIT $3`
(`pullSyncRecordsSQL`), and `TestSyncPullIsKeysetAndNeverOffset` pins it — including the literal
acceptance criterion that the word "offset" appears nowhere in `internal/store/store_sync.go`. The
SECOND sort key is a tie-break within one version and not part of the keyset argument: one push
writes a block of versions at once, so a same-version pair is ordinary here, `ORDER BY version` alone
leaves their relative order to the planner, and `record_id` is the table's second primary key column,
immutable and already in the `(user_id, record_id)` access path — so it costs a comparison and cannot
shift under a client mid-sync. `TestSyncManifestAndPullShareAnOrderBy` pins the exact clause, and
pins that the manifest orders the SAME two keys rather than a third of its own.

**Response — three keys**, each record entry carrying four:

```json
{"records":[{"record_id":"msg-7f3a","payload":"wq2CdHbF…","version":1,"updated_at":"2026-12-14T09:30:00Z"},
            {"record_id":"note-0001","payload":"AAECAxJkbg…","version":6,"updated_at":"2026-12-14T09:30:00Z"}],
 "next_cursor":6,"truncated":true}
```

- `records[].payload` is base64 of the whole stored blob, **nonce included** — byte-for-byte what went
  out of the push, since nothing is re-framed on the way through.
- `next_cursor` is **the last version actually returned**, never past it: a truncated page's cursor is
  the last record IN THE RESPONSE, so the next request re-asks for the record that did not fit rather
  than stranding it behind a cursor the client already moved past (`TestPullTruncatesAtTheByteBound`).
- `truncated` reports whether more records sit behind that cursor. A zero-record page returns the
  cursor it was given with `truncated:false`, which is what "you are caught up" looks like. The first
  record of a corpus sits at **version 1** and reaches a client on the first page of a corpus, which is
  only ever asked for from a cursor of `0` — see the two floors above.

### The version is opaque, and `next_cursor` is never `cursor + 1`

**This is the most likely client-side bug this API invites, so it is stated where the bug would be
written.** SyncStorage 2.0 states the opacity requirement outright: a version is *"an opaque integer
value… It is not guaranteed to increment sequentially, and clients should treat it as an opaque
integer."* The rule is quoted into `0007_total_sync.sql` §2 as the reason one sequence per user exists
rather than one per record — with per-record versions, a record at version 3 is invisible to a client
whose cursor is at 100.

The sequence is **monotonic, NOT contiguous**, and that is a property of the schema rather than a bug
in the writer (0007 §3). It advances past versions no row ever carries on the **ordinary re-push
path**, not only on a crash: a push of N records allocates a block of N (§4's upsert), and a record
that already exists takes a NEW version when it is re-pushed — so a push of 3 records, two of them
re-pushes of rows already stored, moves the sequence by 3 while only 1 row's version visibly changes.
**Gaps are the normal state of the table and no repair is owed or possible**: a gap is not a lost
record, it is an allocated number no row carries. Hence:

- `next_cursor` means **"the last version I saw"**, and NEVER **"the version the next record will
  have"**.
- **`cursor + 1` is not the next cursor.** A client that computes it skips every record whose version
  fell in a gap, forever, with no error anywhere: `WHERE version > $cursor` is correct across gaps by
  construction, and the client's arithmetic is not.
- The one safe operation is **echoing the cursor you were given**.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | `{"records":[…],"next_cursor":…,"truncated":…}` | The page. An empty `records` array with the cursor unchanged is a successful answer meaning caught up, and is not a 404. |
| **400 Bad Request** | `{"error":"cursor and limit_bytes must be integers"}` | A parameter is present and is not an integer. **Out of range is NOT in this row** — that is clamped above. The value is never echoed. |
| **401 Unauthorized** | `{"error":"invalid token"}` | As on section 6. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | An unowned device, as above. |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | A driver failure, a cancelled context, or a continuation `EXISTS` that could not be read — which the store resolves to "there IS more" rather than "you are caught up", because the safe direction is one more pull. Never a 401. |
| **503 Service Unavailable** | the same one-cause message as section 6 | `Deps.Sync` is nil: no database. |

There is no record-count limit on THIS route, no page token and no sort parameter: `limit_bytes` is the
only page size, `version` is the only order, and bytes are the unit the storage cost is denominated in.
The 4,096-record bound in section 6 is a bound on one PUSH's statement count and it is not reachable
here — this route reads, and reads no payload.

## 8. `GET /v1/sync/manifest`

The metadata read: what the caller's corpus contains, so a client can size its first full pull and
decide what to fetch **without fetching any of it**. **The owner is `devices.user_id` of the
authenticating device**, resolved from the device's own row and never from a parameter.

**Request.** No body and no parameters. `Authorization: Bearer <token>` is the whole request — no
cursor, no limit, no pagination. This route answers the corpus's metadata in one page, and that page is
BOUNDED: it carries at most `maxSyncManifestRows` = 5,000 rows, and `truncated` says when the corpus
ran past it.

**Response — three keys**, and it **selects no payload column**:

```json
{"records":[{"record_id":"msg-7f3a","version":5,"size":129491,"updated_at":"2026-12-14T09:30:00Z"},
            {"record_id":"note-0001","version":6,"size":2307,"updated_at":"2026-12-14T09:30:00Z"}],
 "total_size":131798,"truncated":false}
```

`size` is that record's payload byte length and `total_size` is the sum of them, so a client can size
its first pull against `limit_bytes` without a single payload crossing the wire. `records` is ordered
`(version, record_id)` — the same order the pull pages in, so a manifest and a pull agree. That
sentence became TRUE of both reads only when the pull gained `record_id` as its own tie-break, since
`ORDER BY version` alone leaves a same-version pair's relative order to the planner;
`TestSyncManifestAndPullShareAnOrderBy` pins the clause.

**`truncated` is the third key, and a client that ignores it is silently wrong.** The read is capped at
`maxSyncManifestRows` = **5,000 rows** (`internal/store/store_sync_manifest.go`), derived against the
~86,000-record corpus this schema is built for: an unbounded read of that corpus is 86,000 rows into one
slice on every browse-page render, and these rows carry no payload, so the thing to bound is the row
count rather than a byte total. The read therefore **over-reads one row past the cap and drops it**,
which is what makes `truncated` a FACT THE QUERY ANSWERED rather than an inference from a full page — a
`LIMIT` equal to the cap cannot tell "exactly at the cap" from "past it", and a count-based guess would
have been wrong at exactly the boundary. **So `total_size` is the sum of the records CARRIED and not of
the corpus**, and on a truncated manifest the two differ: a client that reads `total_size` as the corpus
size under-reports by whatever it did not get, with no way to notice. The flag is the whole of what a
caller is told about what it did not receive — the manifest has **no pagination and no cursor**, and the
dropped row is never scanned, so a client is never handed a record it could not name a cursor for.
`TestManifestReportsTruncation` asserts the key in BOTH directions, true and false, so that a client
cannot mistake `false` for "this version of the API predates the field";
`TestSyncManifestIsBoundedAtTheDocumentedCap` pins the cap and the over-read on the store side.

**The no-payload guarantee is two-sided, and both halves are pinned.** The statement is
`SELECT record_id, version, updated_at, length(payload)` (`selectSyncManifestSQL`): **the payload
column is never projected**, and `length(payload)` is taken BY THE DATABASE precisely because a
Go-side length would require the payload — the one column this statement must not select
(`TestSyncManifestSelectsNoPayloadColumn`). The handler's response type has **no payload field at
all**, so a payload could not reach a client even if a future store edit started selecting one
(`TestManifestNeverCarriesThePayload`, which asserts the raw JSON's key set and that the substring
`payload` appears nowhere in the body — asserted on the raw JSON for the reason this file's opening
gives: a struct cannot notice a key it has no field for). A manifest that carried payloads would make
the deciding request itself the multi-megabyte fetch the byte bound exists to prevent.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | `{"records":[…],"total_size":…,"truncated":…}` | The manifest. `{"records":[],"total_size":0,"truncated":false}` for a user with no records. |
| **401 Unauthorized** | `{"error":"invalid token"}` | As above. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | An unowned device. |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | A driver failure or a cancelled context. Never a 401. |
| **503 Service Unavailable** | the same one-cause message as section 6 | `Deps.Sync` is nil: no database. |

There is no 400 on this route, because it takes no input to be wrong about.

## 9. `GET /v1/sync/vault`

The derivation inputs for the user's **wrapped recovery key** — the values a client needs beside the
human's password to derive the vault key. **The owner is `devices.user_id` of the authenticating
device**, resolved from the device's own row and never from a parameter, so one user's derivation
inputs cannot be read with another user's credential.

**Request.** No body and no parameters. `Authorization: Bearer <token>` is the whole request.

**Response — four keys**, pinned on the raw JSON by `TestVaultGetNeverReturnsTheWrappedKey`, which
asserts the key COUNT rather than a fixed list so a fifth key cannot be added without failing it:

```json
{"kdf_params":"{\"iterations\":600000}","kdf_version":1,
 "kdf_salt":"1b2s3d4e5f6g7h8i9j0k1g==","has_vault_key":true}
```

- `kdf_params` is the stored JSON **verbatim and as a string**; the server never parses it.
  `{"iterations":600000}` in v1 (0007 §8) — the PBKDF2-HMAC-SHA256 round count that row's key was
  derived at, and **the count is measured rather than picked**: 600 000 is what a candidate set of
  200k / 400k / 600k / 800k / 1M landed on against two costs, what one derivation pays on the
  slowest device a user has and what an offline guesser pays (ADR 0007, "The PBKDF2 cost parameter
  is measured"). `internal/sync`'s `PBKDF2Iterations` holds the same number and `DeriveWithDefault`
  reads it, but the ROUND COUNT'S HOME is this JSON rather than a package constant, because a v2 KDF
  may choose a different count per row and so a v1 row's count has to be recoverable FROM THE ROW.
  Read it out of here; do not hardcode one.
- `kdf_version` is which KDF generation produced the row; **1 is PBKDF2-HMAC-SHA256**. Read it BEFORE
  `kdf_params`, to know whether you can derive from this row at all. It is a column and not a key
  inside the JSON because a version has to be readable WITHOUT parsing what it is a version of
  (0007 §11).
- `kdf_salt` is base64 of the per-user salt — 16 bytes (`internal/sync`'s `saltSize`). **It is not a
  secret, and returning it is this route's job.** A salt makes two users' keys differ and a rainbow
  table useless across users; it is not a credential, authenticates nothing, and an attacker holding
  `wrapped_key` already holds it — so withholding it would buy no security while costing the one
  property that makes the key derivable anywhere but the device that wrapped it (0007 §11). It is also
  NOT a pepper: nothing in lever's security rests on its secrecy, and a value treated as a secret gets
  rotated, which ORPHANS every wrapped key derived with the old one — under this schema, the corpus.
- `has_vault_key` reports whether a wrapped-key row exists at all.

**The wrapped key is NEVER returned, in any key and in any encoding, and the absence is the contract
rather than an omission.** `syncVaultGetResponse` has no field for it, `selectVaultKeySQL` does not
select the column, and `store.VaultKeyRow` — the collaborator's own return type — has no wrapped-key
field to carry, so the leak has to be added in three places to happen:
`TestVaultGetNeverReturnsTheWrappedKey` on the response, `TestVaultKeyRowHasNoWrappedKeyField` on the
type, `TestVaultKeyReadSelectsTheDerivationInputsAndNotTheWrappedKey` on the statement. A GET that
delivered the key would widen 0007 §8's trade silently.

**What the wrapped key is FOR, and the honest caveat.** It exists so a forgotten encryption password
does not destroy the corpus: it is Nextcloud's model, an optional recovery key held server-side, and
for lever the only answer that requires neither a printed artifact nor a support ticket, since lever
has no admin path, no second credential and no operator runbook. But:

> a wrapped recovery key held server-side is ciphertext the server cannot open but can deliver to a
> device that authenticates, so it is not a zero-knowledge claim lever gets to make in full.

0007 §8 and ADR 0007 record that as a trade and not as purity: the server holds something that unlocks
the user's corpus for anyone who can present a valid device credential. **What is not a guarantee**
carries it again, because a reader meeting it for the first time here should meet it as a limit.

**A miss is a 200, not a 404.** A user who has never stored a vault key answers
`{"kdf_params":"","kdf_version":0,"kdf_salt":"","has_vault_key":false}` — the flag false with the
derivation inputs ZEROED rather than carried over, so a miss cannot answer with a stale salt
(`TestVaultGetWithoutAKeyIsFalseNotNullFound`). A 404 would tell a caller something about the user's
enrollment state that a 200 with a `false` already says, and "no row yet" is the state a first write
arrives in rather than an error.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the four keys above | The row exists (`has_vault_key:true`) or it does not (`false`). ONE status for both, by the reasoning above. |
| **401 Unauthorized** | `{"error":"invalid token"}` | As above. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | An unowned device. |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | A driver failure or a cancelled context. The log line is type-only, which is what keeps a pgx error shape that echoed a bound parameter from putting recovery-key material in the journal. Never a 401. |
| **503 Service Unavailable** | the same one-cause message as section 6 | `Deps.Sync` is nil: no database. |

## 10. `GET /v1/sync/vault/key`

Delivers the authenticated device owner's password-wrapped vault key and its KDF inputs to a paired
native device. Unlike `GET /v1/sync/vault` in section 9, which is metadata-only and **never returns
the wrapped key**, this route deliberately returns the wrap. The owner is derived only from
`auth.DeviceFrom(r.Context()).UserID`; no query, body, or path parameter can name another owner.
`SyncService.VaultKeyBundle` calls the store's single atomic `ReadVaultKeyBundle` query, so the wrap,
`kdf_params`, `kdf_version`, and `kdf_salt` come from one row version rather than two reads that could
observe different versions during replacement.

**Request.** `Authorization: Bearer <token>` with either `lever:device` or `lever:sync`; no body and
no parameters. The route's scope declaration admits both existing device scopes. Possession of the
wrap does not reveal the random vault key without the encryption password, but it does permit offline
password guesses: that accepted risk is part of this device-token delivery contract.

**Response — exactly five keys on both hit and miss**, with no `omitempty`:

```json
{"wrapped_key":"base64…","kdf_params":"{\"iterations\":600000}","kdf_version":1,
 "kdf_salt":"base64…","has_vault_key":true}
```

`wrapped_key` and `kdf_salt` use standard padded base64; `kdf_params` and `kdf_version` are stored
verbatim. A miss is **200**, not 404, with `has_vault_key:false` and every other field zero-valued:

```json
{"wrapped_key":"","kdf_params":"","kdf_version":0,"kdf_salt":"","has_vault_key":false}
```

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the five keys above | The row exists, or the miss shape above when it does not. |
| **401 Unauthorized** | the middleware's fixed authentication error | No bearer token, wrong scheme, or invalid token. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | The authenticated device has no owner and its scope covers the route; answered by the handler. |
| **403 Forbidden** | `{"error":"insufficient scope"}` with `WWW-Authenticate: Bearer, error="insufficient_scope", scope="lever:device lever:sync"` | The token is valid but its scope is not one of the two admitted values; answered by the middleware before the handler runs. |
| **429 Too Many Requests** | the throttle's fixed error | The route's concurrency throttle refuses the request. |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | The bundle read failed. The log carries the error type only, never the response body or key material. |
| **503 Service Unavailable** | `{"error":"sync is unavailable: no database (LEVER_DATABASE_URL) is configured"}` when `Deps.Sync` is nil; otherwise the middleware's fixed `token lookup failed` or `route scope is not declared` | `Deps.Sync` is nil, the middleware cannot perform token lookup, or the route scope is not declared. |

**Every response from this route, including authentication, throttling, scope, and handler failures,
carries `Cache-Control: no-store`.** Two middleware layers enforce this:

1. **The group-level middleware** (`vaultKeyNoStoreMiddleware`) is mounted outermost on the route's own
   flat group, before the throttle and `requireDeviceToken`. It covers the handler's 200/500/503, the
   throttle's 429, and the auth middleware's 401/403/503 — every response that flows through the group
   chain. The handler does not rely on setting the header itself.
2. **The root-level path-scoped middleware** (`vaultKeyPathNoStoreMiddleware`) is mounted before every
   other middleware and sets `Cache-Control: no-store` whenever the request path is exactly
   `/v1/sync/vault/key`, regardless of method. This covers the wrong-method 405 and not-found 404 that
   chi answers at the mux level, BEFORE any route-group middleware runs. Without it, a POST to the path
   would answer 405 with no Cache-Control header, violating the absolute contract.

This is intentionally different from the `no-cache` policy on other routes: `no-store`
forbids retaining the response, while `no-cache` permits a stored copy to be revalidated. Sibling
sync routes do not inherit this middleware — `TestVaultKeyPathNoStoreOnWrongMethodAndFallback` pins
that a sibling route's 405 does NOT carry no-store.

## 11. `PUT /v1/sync/vault`

The write: store this user's wrapped recovery key with the three derivation inputs that make it
openable. **The owner is `devices.user_id` of the authenticating device**, resolved from the device's
own row and never from the body — a body field naming a user is ignored, as on the other five.

**Request.** `Authorization: Bearer <token>` and a JSON object bounded at **`maxSyncVaultBodyBytes` =
64 KiB** — this route's own bound, smaller than the push's, because a wrapped key is a small blob,
`kdf_params` is a small JSON object and a 16-byte salt base64's to 24 characters. 64 KiB is generous
against all three and still refuses the flood:

```json
{"wrapped_key":"1b2s3d4e5f6g7h8i9j0k1g==","kdf_params":"{\"iterations\":600000}",
 "kdf_salt":"1b2s3d4e5f6g7h8i9j0k1g==","kdf_version":1}
```

- `wrapped_key` is base64 of the sealed recovery key, **stored verbatim**. The server cannot open it,
  so there is nothing to validate beyond "it is base64 and it is not empty" — and a server that parsed
  it would be parsing a secret. The base64 is decoded before the store sees it.
- `kdf_params` is stored VERBATIM as a string and never parsed, for section 9's reason: the server
  cannot validate a KDF description it does not implement.
- `kdf_salt` is base64 and is **REQUIRED alongside the wrapped key** — the one validation this write
  gains from the derivation inputs. PBKDF2 answers a key for EVERY salt, so a wrap stored without its
  salt does not fail at write time: it succeeds, and the failure lands later, in a browser, on every
  device, as "wrong password" with no diagnostic anywhere. Refusing it here turns an unopenable row
  into a 400 the caller can act on (`TestVaultPutRequiresTheSalt`). The salt is **not length-checked**:
  a length rule is `internal/sync`'s (`saltSize`), the store may not import it, and this layer would
  then be enforcing a constant it cannot see.
- `kdf_version` is **optional**, and absent means **1** (`syncDefaultKDFVersion`). The field is a
  `*int16` precisely so "absent" and "explicit zero" are different facts: a plain `int16` would make an
  omitted field indistinguishable from `"kdf_version":0`, which is not a KDF version this tree has, so
  a client meaning v1 by omitting the field would have its intent rewritten into a row no client can
  derive from (`TestVaultPutDefaultsAnAbsentKDFVersionToOne`). An EXPLICIT `0` is refused, and so is
  anything above `maxSyncKDFVersion` = 32767, because the column is `smallint` and 40000 would
  otherwise reach PostgreSQL as a 22003 arithmetic error — a 500 and a log line for a typo in the
  caller's own body (`TestVaultPutRefusesAKDFVersionAboveTheColumn`). This is also what keeps a client
  written before the column existed working: it sends `wrapped_key` and `kdf_params`, gets a v1 row,
  and gets exactly what it meant to write.

A second JSON value after the first is refused, on `readSettingsObject`'s reasoning: a vault-key write
is ONE write.

**Response — `204 No Content`, no body**: the 204 in the sense section 2 documents, lever's content
type and no payload. There is nothing to echo, and echoing the stored key back would be the one thing
this route must never do.

| Status | Body | When |
| --- | --- | --- |
| **204 No Content** | *(empty)* | The row replaced — any existing row is overwritten whole. `TestVaultPutStoresTheDecodedKeyAndAnswers204` pins the decode and the 204. |
| **400 Bad Request** | `{"error":"the request body is not valid JSON in the shape this route accepts"}` | The body is absent, unparseable, not an object, or carries a second JSON value. |
| | `{"error":"a PUT to /v1/sync/vault requires a base64 wrapped_key"}` | `wrapped_key` is missing, empty, or not base64. |
| | `{"error":"a PUT to /v1/sync/vault requires a base64 kdf_salt"}` | `kdf_salt` is missing, empty, or not base64. Its own message rather than a second case of the one above, because the two failures are not the same fact for a caller: a bad `wrapped_key` means "your key could not be stored", a bad salt means "it could be stored and would then be unopenable". |
| | `{"error":"kdf_version must be an integer in the supported range"}` | `kdf_version` is present and outside `[1,32767]`, including an explicit `0`. The value is never echoed. |
| **401 Unauthorized** | `{"error":"invalid token"}` | As above. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | An unowned device. |
| **413 Payload Too Large** | `{"error":"the request body is too large"}` | The body crosses 64 KiB, recognised by `*http.MaxBytesError`. |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | A driver failure or a cancelled context. The wrapped key is named in neither the log nor the response. Never a 401. |
| **503 Service Unavailable** | the same one-cause message as section 6 | `Deps.Sync` is nil: no database. |

Every refusal is answered **before** `PutVaultKey` is reached, and the tests assert the collaborator
was never asked: a request refused at the boundary must not have written a row. The degrade order is
statement-for-statement `handlers_sync.go`'s — nil collaborator (503) → the defensive 401 → the
unowned 403 → parse and validate the CALLER'S OWN INPUT → the collaborator → fixed-message errors —
and the repetition between the two files is deliberate rather than an oversight to factor out: the
order IS the security property here, since a 503 arriving after a parse spends work a deployment
without a database should not spend.

The handlers' defensive 401 — `{"error":"a device token is required"}` — is unreachable through the
router on all eight routes, because `RequireDeviceToken` guarantees a device in the context on every
one. It earns its lines for `handlers_sync.go`'s stated reason: a handler that proceeded with a zero
`Device{}` would sync the EMPTY user id, a query that returns nothing, which would read as "you have
no records" for a caller whose corpus exists.

## 12. `POST /v1/sync/snapshots`

Creates (or replaces) the authenticated owner's **atomic corpus snapshot**: one consistent,
sealed-corpus view of every `sync_records` row visible to that owner, copied into snapshot storage
inside one PostgreSQL `REPEATABLE READ` transaction managed by pgx (`BeginTx` with
`pgx.TxOptions{IsoLevel: pgx.RepeatableRead}` — never hand-written SQL `BEGIN`). The first statement
reads `sync_record_versions.next_ver` for the owner in the same MVCC view as the copy; a missing row
means `base_version = 0` (the DDL default of 1 is **not** an allocated version — a user who has never
pushed has no row at all). Before the copy, an **unfiltered high-water assertion** reads the owner's
first row with `version > base_version` — without the copy's upper-bound filter — so a disagreement
between the MVCC view and the counter is seen and the transaction **aborts**, leaving the prior
snapshot intact. (The copy's own `version <= base_version` filter alone could never see such a row;
the assertion exists precisely so the required abort is reachable.) The copy then reads every visible
current row for that owner in the SAME MVCC view, ordered by `(version, record_id)`, assigning 1-based
ordinals, streaming each row into snapshot storage and folding SHA-256 incrementally — the whole corpus
is never buffered in memory. If any visible row has `version > base_version` the transaction **aborts**
rather than silently omitting it. Creating a new snapshot **replaces** the previous one: the prior
snapshot's records and its metadata row are deleted in the same short transaction, so a reader holding
an old snapshot id answers 404 afterwards. The commit happens **before** the HTTP response is written —
no transaction or pool connection remains open while a response is being written.

**The snapshot contains `sync_records` only, NEVER `sync_vault_keys`.** The server has no vault key
and must not decrypt anything; the payloads are the client's sealed blobs, moved opaque. A
client-side cursor-0 replay is explicitly rejected — this route pair is the server-side answer to it.

**Request.** `Authorization: Bearer <token>` with either `lever:device` or `lever:sync`; **no body is
read** — the owner comes from `auth.DeviceFrom(r.Context())` and nowhere else, so a body field named
`user_id` or `snapshot_id` changes nothing.

**Response `200`.** Exactly four keys:

```json
{
  "snapshot_id": "<32 hex chars, server-generated opaque>",
  "base_version": 7,
  "record_count": 2,
  "digest": "<64 hex chars, SHA-256 over the canonical stream>"
}
```

`base_version` is the counter value from the snapshot's consistent view — the top of the last
allocated version block, or 0 when no sequence row exists. After a complete Replace the desktop
advances its cursor to `base_version` only if the stored cursor is less than or equal to it; if the
stored cursor is greater, Replace fails with `lever_cursor_ahead` before any local mutation.

**The digest** is defined identically in Go and Rust. For each record in ordinal order, concatenate:
`u32be(len(record_id)) || record_id UTF-8 || u64be(len(payload)) || raw payload bytes || i64be(version)
|| u32be(len(canonical_timestamp)) || canonical_timestamp UTF-8`. SHA-256 over that stream is the
snapshot digest, hex encoded. The server emits `updated_at` (on the page route, section 13) as UTC
RFC3339 with **exactly six fractional digits and a `Z` suffix** — the canonical form the digest is
defined over — and the client hashes the exact timestamp string it receives on the page, so no lossy
timestamp parser is involved in digest validation. The payload is stored as raw bytes and
base64-encoded only at the JSON boundary; the timestamp is stored as `timestamptz` and rendered only
at the JSON boundary too.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the four-key metadata above | the snapshot was sealed and committed |
| **401 Unauthorized** | `{"error":"missing bearer token"}` | no bearer token (the middleware's gate) |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | the device is authenticated but has NO OWNER |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | a driver failure or a cancelled context. **Never a 401** — a store outage must not blame the device. The log line carries the error's TYPE and not its text, because a pgx error can carry a bound parameter and on this route that parameter is sealed corpus ciphertext |
| **503 Service Unavailable** | `{"error":"sync is unavailable: no database (LEVER_DATABASE_URL) is configured"}` | `Deps.Sync` is nil, answered as the handler's FIRST statement, before any input is read |

**`Cache-Control: no-store`** is set on every response this route can produce, including the arms the
throttle and the auth middleware answer before the handler runs — the snapshot carries sealed corpus
ciphertext, and no shared cache may retain it. The middleware is mounted outermost on the route's own
flat group (`no-store → throttle → device auth → handler`), and the path-scoped root backstop
(`snapshotPathNoStoreMiddleware`) covers the wrong-method 405 and fallback 404 answers chi resolves at
the mux level.

## 13. `GET /v1/sync/snapshots/{id}/records`

Returns **one bounded keyset page** of a snapshot: the metadata every page carries plus the records
at ordinals strictly greater than `after_ordinal`, ordered by ordinal. The page is read from the
snapshot storage the creation route copied — it is NOT a live query against `sync_records`, so a
push committed after snapshot creation cannot tear the page sequence underneath a reading client.

**Request.** `Authorization: Bearer <token>` with either `lever:device` or `lever:sync`. The snapshot
id comes from the `{id}` path parameter; `after_ordinal` is an optional query parameter — **absent
means 0** (the beginning). A value that is not an integer, that is negative, or that is **present but
empty** (`?after_ordinal=`) is a 400: a negative cursor would page from the beginning silently, the same
class of client-arithmetic bug `clampSyncCursor` prevents on the pull, and a present-but-empty parameter
is the same slip in another spelling — the client sent the cursor with no value, which is a bad cursor,
not the absent case. Only a parameter the request does not carry at all defaults to 0. There is no
upper clamp — any non-negative integer is a valid exclusive cursor, and past the end it answers the
terminal empty page.

**Pagination is keyset, never a skip-n read**: filtering is strictly `ordinal > after_ordinal`,
ordered by ordinal, with one row of over-fetch to determine `has_more`. Each page is bounded by a row
limit (**256**) and a payload-byte limit (**8 MiB**), with the byte bound applied in Go over the rows
actually returned. **The over-fetch row is a signal, not a record**: the query asks for 257 rows and
the page returns at most 256 — when the 257th row is fetched the page stops with `has_more=true` and
`next_ordinal` at the last returned row, so the 257th row is never returned and `has_more` can never be
false with records remaining. As with the existing pull, a single record larger than the byte limit is
still returned so progress is guaranteed. `next_ordinal` is the **last ordinal actually returned**, never
past it, and is used as the next page's exclusive `after_ordinal` cursor. A terminal empty page returns
the input cursor and `has_more=false`; a nonterminal page returns at least one record and advances the
cursor. Metadata and records are read in **one REPEATABLE READ transaction** — one consistent MVCC view
for both statements, committed before the response is written — so a snapshot replaced mid-read cannot
tear the page: a page that started before the replacement either returns the old snapshot's metadata
and records consistently or answers 404, never a mixture.

**Response `200`.** Exactly seven keys:

```json
{
  "snapshot_id": "<echoes the path's id>",
  "base_version": 7,
  "record_count": 2,
  "digest": "<identical on every page>",
  "records": [
    {"ordinal": 1, "record_id": "r1", "payload": "<base64 of the whole sealed blob, nonce included>",
     "version": 3, "updated_at": "2026-12-14T09:30:00.123456Z"}
  ],
  "next_ordinal": 1,
  "has_more": false
}
```

`records` is an **array, never null** — a terminal empty page answers `"records":[]`. Each record
carries exactly five keys; `payload` is base64 of the whole stored blob (nonce included, 0007 section
10) and `updated_at` is the canonical UTC RFC3339 rendering with exactly six fractional digits and a
`Z` suffix — the exact string the digest is defined over. The metadata keys are **identical on every
page**, so a client can tell a complete, authentic read from a torn one by recomputing the digest over
the accumulated records and comparing it with `digest` and `record_count`.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the seven-key page above | one bounded page was read |
| **400 Bad Request** | `{"error":"after_ordinal must be a non-negative integer"}` | the cursor is not an integer, is negative, or is present but empty; the value is never echoed |
| **401 Unauthorized** | `{"error":"missing bearer token"}` | no bearer token |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync records"}` | the device is authenticated but has NO OWNER |
| **404 Not Found** | `{"error":"the sync snapshot was not found"}` | the snapshot id is **unknown, belongs to another owner, or was replaced** — ONE answer for all three, so the route cannot enumerate another tenant's snapshots. A replaced snapshot mid-download means the desktop discards its staging and retries only by creating a fresh snapshot, always before any local mutation |
| **500 Internal Server Error** | `{"error":"the sync records could not be read or written"}` | a driver failure or a cancelled context. **Never a 401, never a 404** — a store outage must not read as "snapshot not found". The log line carries the error's TYPE and not its text |
| **503 Service Unavailable** | `{"error":"sync is unavailable: no database (LEVER_DATABASE_URL) is configured"}` | `Deps.Sync` is nil, answered as the handler's FIRST statement |

**`Cache-Control: no-store`** on every response, on the same reasoning as section 12 — including the
wrong-method 405 and fallback 404 answers covered by the path-scoped root backstop.

## 14. `POST /v1/notifications`

A paired device tells its owning human that a session has a question or finished. **The body carries
one key and the recipient is never in it**: the address is the owner's own OIDC email of record,
resolved from `devices.user_id` of the authenticating device's row in SQL, so the route is
self-scoped by construction exactly as sections 4 to 10 are — and a device cannot choose who is
notified, nor write a word of the message, under lever's own `From:`.

**Request.** `Authorization: Bearer <token>` and a JSON object with exactly one key. Unknown keys are
REFUSED rather than ignored (`dec.DisallowUnknownFields()`), so a `to`, a `subject`, a `body` or a
`session_id` is a **400** and not a hint:

```json
{"kind":"question"}
```

- `kind` is one of the two values lever emits — `question` (a session is blocked waiting for a human
  answer) or `finished` (a session completed its work). It is validated against the same
  `notify.Kind.Valid` the notifier itself checks, so a kind that passes here cannot fail the
  notifier's own validation.
- The body is bounded at **512 bytes** (`maxNotificationBodyBytes`), a constant beside the handler
  rather than a `LEVER_` variable, on `maxSettingsBytes`' stated ground: nothing branches on the
  number. The real payload is 20 bytes; the headroom is indentation and a client that sends extra
  whitespace.
- There is **no `to`**, and its absence is the anti-spoofing boundary rather than a trimming. A
  device-supplied recipient and body under lever's own `From:` is phishing relay by construction, and
  `wireMessage`'s B-encoding and quoted-printable are *transport* safety rather than anti-spoofing.

**What lever sends, and WHEN it composes it.** The subject and body are chosen by a `switch` over
`kind` returning **two fixed literal pairs** — no `fmt`, no template and no interpolation anywhere on
the path — so the device's input reaches neither field. `question` sends `"Archimedes: a session needs
your answer"` and `finished` sends `"Archimedes: a session finished"`, each with one line of body.
There is no prose composition helper in this tree and that is deliberate.

**THE PROSE IS COMPOSED ON THE SYNCHRONOUS PATH ONLY, and that is a consequence of the queue rather
than a limitation.** A queued row carries a `kind` and NO MESSAGE — 0009's section 2 forbids a
subject and a body column, because prose is lever's and a body column would be a place for a device's
words to be stored on the way to being sent under lever's own `From:`. So the worker composes the
prose at DELIVERY from the same two literals.

**WHERE THE WORDING IS ACTUALLY PINNED, and the previous version of this paragraph named the wrong
file.** It claimed "the byte-exact prose assertions live in
`internal/server/notifications_queue_test.go`'s synchronous-fallback case", and they are not
byte-exact: that case compares the composed `Message` against `notify.Prose{}.Prose(kind)` — the
VALUE UNDER TEST — so rewording both literals in `internal/notify` and leaving that comparison
untouched keeps the suite green. What that case proves is the WIRING (the route composes through
`notify.Prose` and hands the pair to the notifier, on the one arm that sends inside the request);
what it cannot prove is the WORDING.

The wording is pinned in `internal/notify/prose_test.go`, which spells the four literals out and
compares them against what `Prose` returns, so a rewording fails in the package that owns the
strings. Both files are kept and neither is redundant: one pins the composition, the other pins the
content.

**The recipient lookup, and why a miss is a 204.** `store.PG.NotifyAddress` runs
`SELECT email FROM users WHERE id = $1 AND email_verified AND email IS NOT NULL`. Two predicates and
each has its own job: `AND email_verified` is the DELIVERY GATE (a delivery decision, never a login
decision — a login refusal would leak which humans have verified addresses through a timing-and-count
side channel), and `AND email IS NOT NULL` is what makes the scan safe, because both columns are
independently nullable and a row with `email_verified = true` and `email = NULL` would otherwise hand
a NULL to a target that cannot hold one. A miss — no email value, an unverified one, no such user, or
a lookup that answers `found == true` with an empty address — is **ONE answer on purpose**, and it is
the enumeration defence `RevokeOwnedDevice` makes for a different reason.

| Status | Body | When |
| --- | --- | --- |
| **202 Accepted** | `null` (exactly four bytes) | **THE ROW WAS QUEUED FOR BACKGROUND DELIVERY, and "enqueued, not yet sent" moved OUT of the 204 and INTO here.** The address was resolved, the miss did not happen, and `store.PG.EnqueueNotification` wrote one row to `notification_queue` keyed on the OWNER — never on an address, which is resolved at DELIVERY instead. RFC 9110 §15.3.3 reserves 202 for work that has not completed, and that is precisely what this is: lever holds the intent and a worker tries delivery up to the attempt cap before parking it. **THE ATTEMPT CAP MEANS PROVIDER SENDS, NOT CLAIMS (ADR 0018)** — the queue tracks `attempts` (claim/fence), `send_attempts` (provider budget), and `infra_attempts` (pre-send infrastructure) as three separate counters, and only `send_attempts` is compared against the cap. A credential resolver or store outage reschedules the row with infrastructure backoff and never parks it. **202 IS QUEUED ACCEPTANCE, NOT A DELIVERY RESULT** — later failures appear in the row's queue state, `last_error_class` and dead letters, never in a later HTTP response. **THE BODY IS `null` AND THAT IS A DECISION RATHER THAN AN ACCIDENT** — `respondJSON` marshals for every status except 204 and 304, so a 202 through it carries four bytes; there is no representation worth returning (no id is exposed and the row is internal), and inventing a body shape for the tree's FIRST 202 would be a new API contract in a card whose subject is delivery. A card that wants an id or a status endpoint adds that endpoint. **THE NOTIFIER IS NOT CALLED ON THIS PATH** — a notification both queued and sent would be delivered twice, and at-least-once does not licence a duplicate on the happy path. `TestNotificationWithAQueueAnswers202WithANullBodyAndNeverSends` pins all three: the status, the `null` body, and `len(enqueued) == 1` with `len(sent) == 0`. |
| **204 No Content** | *(empty, with lever's content type)* | **NOTHING WAS QUEUED**, by one of two routes and the two are indistinguishable on purpose: **(a) the owner has NO DELIVERABLE ADDRESS** — the notifier was never called, nothing was queued and nothing was sent; **(b) `Deps.NotificationQueue` is nil**, so the route fell back to the synchronous send it made before the queue landed and that send was accepted (RFC 5321 §6.1's handoff, not a delivery guarantee). **WHICH STATUS A CLIENT GETS IS ITSELF INFORMATION, and the only reading that stays true on both paths is "204 means nothing was queued"** — a queue must not turn "unaddressable" into a distinguishable answer, or a dead-letter row leaks which humans have no address. A miss is not a client error, distinguishing the four causes would reveal which humans have unverified addresses, and a 503 would make every default authentik deployment look broken. `TestRecipientMissAnswers204AndNeverCallsTheNotifier` and `TestNotificationWithAQueueStillAnswers204OnAMiss` pin (a) with a recording notifier and a recording queue whose whole purpose is `len(sent) == 0` AND `len(enqueued) == 0`. **(a) has FOUR causes, not three: no email value, an unverified one, no such user, or a lookup that answers `found == true` with an EMPTY address** — the fourth is what the `AND email IS NOT NULL` predicate makes unreachable in `store.PG` today, but the handler does not rely on that WHERE clause: `submitNotification` refuses an empty `to` itself and answers the same 204 on BOTH paths, with the notifier uncalled and the queue never written. **An empty `To` is never handed to the notifier to "let it fail" — the guard is the handler's own first statements, not a collaborator's contract**: relying on `Message.Validate` to reject it would answer 500 for a perfectly normal state, because a future implementation, or a test double, can answer found-with-no-address exactly as `store.PG`'s contract permits. |
| **400 Bad Request** | `{"error":"the request body must be a JSON object with \"kind\""}` | The body is absent, unparseable, not an object, carries a second JSON value, carries an UNKNOWN KEY (including `to`), or carries a `kind` that is missing, empty or not one of lever's two. ONE message for all of them, on the tree's stated rule — the client gets the fact, never the parse error's text — and on this route the collapse does real work: an unknown key IS a version skew, and naming the accepted keys would document lever's schema in an error body. |
| **401 Unauthorized** | `{"error":"invalid token"}` | Missing, malformed, unknown or revoked credential — answered by the middleware before this handler runs. The handler's own defensive 401 (`{"error":"a device token is required"}`) is unreachable through the router and is kept anyway, for `handlers_devices.go`'s stated reason. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot notify anyone"}` | The device is authenticated and correctly scoped but has NO OWNER, so there is no human to notify. 403 and not a 204-with-no-send, because "nothing to do" and "you cannot do this" are different facts for a device whose whole purpose is to notify; the empty owner id is never handed to the lookup. |
| **413 Payload Too Large** | `{"error":"the notification is too large"}` | The body crosses 512 bytes, recognised by `*http.MaxBytesError`. **The 413 carries a JSON body**, which is why `http.MaxBytesReader` is handed a NIL response writer: the writer argument ties the bound to the connection by asking it to CLOSE on overflow, and a closed connection would make this body undeliverable. The tree's two precedents disagree — `handlePairingClaim` passes its writer and answers 400 — and this route takes the SYNC precedent, because a body over the bound is a distinct client fact and folding it into a 400 hides a version skew behind a syntax error. |
| **500 Internal Server Error** | `{"error":"the notification could not be sent"}` | The ADDRESS LOOKUP failed — a driver failure or a cancelled context. **Never a 401** (which would blame the device for our outage) and **never a 502** (which asserts the notifier was reached and errored, and here nothing was ever composed). The log line carries the error's TYPE and not its text, because a driver error wraps the user id and a transport error can carry a relay host. |
| **502 Bad Gateway** | one of TWO fixed messages, and which one is the fact | **The same status now carries TWO different failures, and the bodies keep them apart.** **(a) THE SEND FAILED** — the notifier was configured, `Send` returned an error. A channel may already have accepted the message at/after DATA, so a client retry may duplicate: `{"error":"the notification could not be delivered: the configured notification channel returned an error"}`. **(b) THE ENQUEUE FAILED** — `Deps.NotificationQueue` was wired, `EnqueueNotification` returned an error, **nothing was queued and nothing was sent**: `{"error":"the notification could not be queued: the queue returned an error"}`. Two constants rather than one reuse, because a body telling an operator their CHANNEL failed when the DATABASE did is the misleading answer, and the journal says so too — `notifications: send failed` and `notifications: enqueue failed` are two messages for the same reason. In the enqueue case a retry is safe, and the body carries no internal error text and no address; the log line carries the error's TYPE and none of its text, through the same `errLogNotifyFailed`. The synchronous send arm creates no queue row and the enqueue arm writes nothing, so neither 502 creates queue state. `TestNotificationWithAFailingQueueIs502` pins (b) and the two-constant split. 502 was a NEW status in this API before the queue — `grep -rn StatusBadGateway` returned zero hits tree-wide then — and **it was used on exactly this one pair of routes when that sentence was written. It is no longer the only one: `POST /v1/control/commands` answers it too, for a different fact, and **the API-wide rule that holds it is the paragraph near the top of this file** rather than this row.** |
| **503 Service Unavailable** | `{"error":"notifications are unavailable: no database is configured"}` | No database, so no owner's address can be resolved — by two paths: `Deps.NotifierAddress` is nil, answered as the handler's FIRST statement; or the lookup itself answers `store.ErrDisabled`, branched on in the handler's error mapping following `handlers_devices.go`'s `auth.ErrStoreUnavailable` precedent. The same deployment fact by two paths, reported by the same constant. **There is NO "no notifier" 503**: `server.New` defaults `Deps.Notifier` to `notify.Log` and `Server.Notifier()` is documented never-nil, so a deployment with no SMTP logs the notification rather than failing it — which is `README.md`'s boot property and the reason this route answers 204 rather than 503 when `LEVER_SMTP_HOST` is unset. The middleware's own 503s (no verifier, or an undeclared route scope) are separate and never reach the handler. |

**No per-user quota and no `(device, kind)` cooldown — and the queue makes the missing budget WORSE
rather than better.** The group's `ThrottleBacklog` concurrency bound is the only bound this route
ships; a quota is the tree's first with no sweeper and no operator surface, and both are filed as
backlog cards.

`ThrottleBacklog(256, 128, 5s)` is a CONCURRENCY bound, and `docs/research/notifications-v1-delivery-and-contract.md`
already prices it as "nothing about how many emails one device sends over an hour". **With a queue,
one device can fill the queue and starve every other human's notifications, and the backlog now
SURVIVES A RESTART** — which is strictly worse than the pre-queue shape, where a burst died with the
request. The per-device enqueue budget is named here rather than discovered later, and it stays a
backlog card: this card's subject is delivery, and a budget nobody configured must not be invented in
the same commit that made the absence costly.

**`202` IS NOW ANSWERED, and the sentence that said otherwise was right for the tree it described.**
RFC 9110 §15.3.3 reserves 202 for work that has NOT completed, and an acceptance lever could not
honour was what `ErrNotConfigured`'s own doc called out — that argument was about a SEND INSIDE A
REQUEST, and the send is no longer inside the request. `docs/research/notifications-v1-delivery-and-contract.md:216`
pre-authorised the change in as many words as "202 becomes correct the day a queue lands", and
`docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md` is the record of it.

**QUEUE RECOVERY ACCOUNTING (ADR 0018).** The queue separates three counters that the original
single-counter design could not: `attempts` is the claim/fence counter (incremented on every claim,
including expired-lease reclamation, and used by every outcome statement's
`status='sending' AND attempts=$n` fence); `send_attempts` is the provider-send budget (incremented
only by the fenced `MarkSendAttempted` authorization immediately before a provider send, and the only
value compared against the cap); and `infra_attempts` is the pre-send infrastructure count (incremented
by `RescheduleInfrastructure` on confirmed pre-send address/resolver/lease/send-authorization errors).
Migration 0014 adds `send_attempts` and `infra_attempts` as `integer NOT NULL DEFAULT 0`.
A confirmed pre-send infrastructure failure reschedules the row to `pending` with full-jitter
infrastructure backoff and the fixed class `infrastructure` — there is no infrastructure cap and no
infrastructure dead-letter class, and the worker does not pause for it. The reschedule clears
`locked_until`, which ends the lease; `not_before` controls when the row becomes claimable again.
Infrastructure-only rows are
not covered by the 14-day terminal purge (only terminal `sent`/`dead` rows are purged), and no new
operator route or manual replay is introduced. A process crash between a successful send
authorization and the provider send conservatively consumes one send attempt — the unavoidable
at-least-once window. Existing rows start both new counters at zero (migration 0014), which can
grant a fresh provider budget and can duplicate a prior ambiguous send, consistent with the
at-least-once contract. The combined deployment + per-user fan-out and its any-success semantics are
unchanged, and no deployment-only fallback is added on resolver error: a resolver error still
prevents the combined fan-out from running.

## 15. `POST /v1/notifications/test`

The operator probe: one message to an address the REQUEST names, sent synchronously, so it needs no
provisioned human and no verified `users` row. **Its body differs from section 14's on purpose, and
that is the split rather than an inconsistency** — an operator checking a transport is entitled to
name an address, and merging the two routes would either let a device pick its own recipient or make
the probe untestable without a `users` row.

**IT IS NOT AN SMTP CHECK, and the sentence that said it was is the correction this section makes.**
The probe submits to the deployment's whole notifier, and since the fan-out landed that notifier is
a `*notify.Fanout` over EVERY configured channel (`cmd/lever`'s `buildNotifier` returns one whenever
at least one credential is set). The `to` in the body is handed to `Message.To` and then DISCARDED
by every channel except email — a Discord webhook addresses a CHANNEL, not a person, and neither
Slack nor Pushover takes a lever-resolved recipient. So a 204 from this route can be Discord's 204,
Slack's `"ok"` or Pushover's `{status:1}`, and none of them is evidence about lever's SMTP relay.
What the probe proves is that the deployment's channel set answers at all; on a deployment with no
channel configured it exercises the log notifier, which is the boots-with-nothing-configured property
rather than a transport check. **To check SMTP specifically, configure nothing but
`LEVER_SMTP_HOST`/`LEVER_SMTP_FROM`** so that email is the only channel in the fan-out, and read the
204 as an SMTP verdict. The route does not report WHICH channel it exercised, because the notifier it
submits to is one `notify.Notifier` value and naming its internals would put lever's channel
configuration in an HTTP response.

**Request.** `Authorization: Bearer <token>` and a JSON object with exactly two keys, both required,
under the same 512-byte bound and the same `DisallowUnknownFields`:

```json
{"kind":"question","to":"operator@example.com"}
```

The subject and body are lever's fixed pairs, exactly as on the real route — the probe is not a way to
send arbitrary mail, and it is not an open relay: it sits behind `RequireDeviceToken` like every other
leaf, and an empty `to` is a **400** rather than a submit, because forwarding an empty `To` would be
refused by `Message.Validate` and answered as a 500 for what is plainly a malformed request.

| Status | Body | When |
| --- | --- | --- |
| **204 No Content** | *(empty, with lever's content type)* | The message was submitted to the configured notifier, which accepted it. **There is no miss arm here** — the probe has no owner to resolve, so it never consults the address lookup and cannot answer section 14's second 204. |
| **400 Bad Request** | `{"error":"the request body must be a JSON object with \"kind\""}` | The body is absent, unparseable, not an object, carries trailing data or an unknown key, carries a missing/invalid `kind`, or carries an EMPTY or absent `to`. One message for all of them, as on the real route. |
| **401 Unauthorized** | `{"error":"invalid token"}` | As on every protected route. |
| **413 Payload Too Large** | `{"error":"the notification is too large"}` | Over the bound, with a deliverable JSON body, by the same nil-w rule. |
| **502 Bad Gateway** | the same fixed message as section 14 | The configured notifier returned an error after the synchronous send arm was attempted; this is the probe's only 502 body because it has no enqueue arm. There is no durable queue retry: the probe writes no queue row and creates no queue state. The configured notifier may perform its own synchronous retry (the email channel is wrapped in `notify.Retry`), and a channel may already have accepted the message at/after DATA, so a client retry may duplicate. |
| **503 Service Unavailable** | the middleware's, not the handler's | No verifier, or an undeclared route scope. **The handler has no 503 of its own**, because it needs no collaborator beyond the notifier — which is exactly why the probe works on a deployment whose address lookup is nil. |

**No 403, no 500 and no 202, and all three absences are the same fact.** The probe never reads a
device's owner and never touches the store, so the two statuses that exist only to describe "the owner
is missing" (403) and "the lookup failed" (500) cannot arise here — and **the queue's 202 cannot arise
either, because the probe has no owner to queue**: it takes its address from the body, and
`notification_queue.user_id` is `NOT NULL` with a foreign key to `users`, so a probe row could not be
written even if the route tried. The corollary is that the probe is the one notification path that is
NOT durable: it does not survive a restart, it has no durable queue retry, and a 502 from it means
nothing was queued either. The configured notifier may nevertheless perform a synchronous retry
before the handler answers (the email channel is wrapped in `notify.Retry`). The probe KEEPS 204 and
KEEPS sending synchronously, on purpose: probing is an operator asking "does this work *now*", which
is the opposite of what a queue means.
That is why row 15 of the table at the top of this file lists SIX statuses and row 14 lists NINE — the
ninth being the 202 the real route gained when the queue landed, and the one this route will never
have.

## The Control surface: seven routes, one bounded connection

The seven routes below are what a **Control session** is made of — `CONTEXT.md`'s five new entries
(**Controller**, **Target**, **Control session**, **Presence lease**, **Decision**) are the
vocabulary they are written in, and
`docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md` (**ADR 0012**)
is the record of every decision this section reports rather than derives. Three properties hold on
all seven and are stated once here rather than seven times:

- **Every one is behind a device token and requires `{auth.ScopeDevice}`**, like every other
  non-sync protected leaf. The control surface got no scope of its own **by decision rather than by
  omission**, and note which half of that is load-bearing: a control scope is **issuable now** —
  ADR 0014 gave a minted pairing code a `scope`, and nothing restricts the value — yet it is still
  not **declared**, because declaring it would 403 every device in existence, none of which holds it.
  ADR 0012 records that a control scope is an ADDITIVE entry when its owner decides to reopen it, and
  that decision is still ahead of us.
- **Every one is registered FLAT.** `routeControl` in `internal/server/routes.go` mounts no
  `r.Route("/v1/control")` wrapper, for **the flat-path rule** above: `routeScopes`' key is what
  `chi.Walk` reports, and a nested form would report a trailing-slash pattern that is not a key, so
  every leaf would answer 503 while holding a perfectly valid token.
- **A **Control session** is bounded in time by construction.** There is no queued-command table
  behind these routes and none may be added as a convenience: the capability ladder is available
  *only while connected*, so authority **expires with the connection** rather than being revoked from
  a store. What that costs is stated in section 22 rather than smoothed over.

**Four authority rules bind the whole surface**, and they are constraints on the WIRE VOCABULARY
rather than on any one handler — a vocabulary that shipped without them could not acquire them later
without a breaking change. They are quoted here because the sections below lean on all four:

| Rule | What it says | Where it is enforced |
| --- | --- | --- |
| **R1** | A Controller sends **decisions, never policy**. The vocabulary contains **no** operation that writes a rule, edits Beyond-boundary policy, changes a Trusted Space flag or alters an allowlist. Not "restricted" — **absent**. | `control_wire.go`: the answer is a closed two-member enum with no `option_id`, and `TestControlVocabularyHasNoPolicyWriteField` walks every exported field in the package by reflection and fails on one named `OptionID`, `Policy`, `Rule` or `Allowlist`. |
| **R2** | **A dropped connection is a deny.** ACP v2's normative rule: an error response is not approval, and neither is a connection that ends before the Client answers. | Nothing in the tree may look like a pending answer; the ledger is a record and not a spool, and a stream that ends writes a fixed `revoked` frame rather than promising a retry. |
| **R3** | **Only a human session may answer a Permission prompt.** A device token proves a machine, not a person: `auth.Device` is exactly `{ID, Name, Scope, UserID}` and carries nothing about who holds it. | Section 22: `POST /v1/control/decisions` answers **403** on this side, and the route that accepts is `POST /control/decisions` on the website, behind `RequireHumanSession` — **not under `/v1`, and therefore not in this file's scope**. |
| **R4** | **At-most-once, keyed, never auto-retried.** Every command carries a client-issued id the stream echoes. Ordering across the two connections is lever's to guarantee, and **a Controller must not infer ordering from arrival** — a command POST and the event stream are separate TCP connections. | `internal/store/store_control.go` and `0010_control_commands.sql`: the key is recorded BEFORE the dispatch, so a crash between the two leaves a row with an `accepted_at` and no `delivered_at` — the **unknown** state, visible rather than re-runnable. |

**The delivery guarantee is the OPPOSITE of the notification queue's, and the two status codes are
where a reader meets the difference.** Section 14's queued route answers `202` for "queued, with
bounded delivery attempts and a duplicate window on a worker crash" (ADR 0009). Section 15's probe
never answers `202`: it sends synchronously and has no durable queue retry. These control routes
answer `202` for "recorded, and nothing will deliver it" (R4), and the reason the two cannot share a
semantics is ADR 0009's own: the producer→queue leg *can* be idempotent while the worker→channel leg
*cannot*, because none of the three notification channels offers an idempotency key — **and a control
channel cannot tolerate a duplicate at all, because a duplicated command is not a duplicate
notification.** An unacknowledged command is therefore **UNKNOWN, not failed**, and no status in this
section ever means "it ran".

---

## 16. `GET /v1/control/stream`

The **Target's** outbound half of a control session: one server-sent event stream, and the only
streaming code in this tree. **This route is opened by the device that will be DRIVEN**, which is the
one place in the table where the authenticated device is a **Target** rather than a **Controller** —
and the owner still comes from `auth.DeviceFrom(r.Context())` and never from a path, a query parameter or a
body field, so the stream is scoped by construction exactly as sections 2 to 13 are.

**Request.** No body and no parameters. `Authorization: Bearer <token>` is the whole request. The
response is `text/event-stream` with `Cache-Control: no-cache`, `Connection: keep-alive` and
`X-Accel-Buffering: no` (nginx buffers by default and would flatten the stream into one write at the
end), and **every frame is followed by a `Flush`**. The four headers and the flush ARE the stream
rather than decoration, and `TestControlStreamSetsTheSSEHeadersAndFlushes` pins them.

**The event vocabulary is CLOSED AT FIVE NAMES** and a sixth is a protocol change rather than an
addition, because a Controller that does not know a name has to guess whether it is an instruction:

| `event:` | Payload | Written when |
| --- | --- | --- |
| *(a comment, `: control stream open`)* | — | Once, at open. An SSE COMMENT and not an event, so the opening line does not add a sixth name to the vocabulary. |
| `command` | `CommandEnvelope` — `{"id","verb","target_id","controller_id"}` plus an optional `"decision"` | A recorded command reached this Target's stream (section 20's step (5)). The optional `decision` field carries the human's validated `{allow, reject}` answer when the command is an answer to a Permission prompt; it is omitted when empty, so a plain command carries exactly the four fields it always did. |
| `revoked` | `RevokedBody` — `{"message":"the control session was closed: the target was revoked or could not be re-checked"}` | Exactly once, immediately BEFORE the stream closes. **The order is the rule**: R2 makes a connection that ends before the Client answer a deny, and a Controller that cannot tell "revoked" from "the network blinked" has to guess. The body names WHICH check did not pass in NEITHER case, because revoked and uncheckable are one answer and naming the cause would tell a Controller when lever's database was down. |
| `lease` | — | **Declared in the vocabulary and NOT written by any code in this tree today.** The presence notice carries no body — `GET /v1/control/targets` is the relist primitive and is where leases are read — but no handler writes the frame. A Controller must not wait for it. |
| `event` | — | Declared, likewise unwritten: the generic lever-side state change. Its body would be a fixed id rather than a payload, for the never-store rule's reason. |
| `decision-request` | `DecisionEnvelope` — `{"command_id","target_id"}` | Declared, likewise unwritten. **The REQUEST would ride the stream and the ANSWER would never come back on it** — R3 puts the answer on the website (section 22). |

**Only `command` and `revoked` are written today**, and that is worth stating in a contract file
rather than leaving a reader to discover it from a `grep`: `handlers_control_stream.go`'s two
`writeSSE` call sites are the whole of it, and `TestControlEventNamesAreTheClosedSet` pins the five
NAMES while saying nothing about which ones are written.

**The frames carry ids and vocabulary members, and nothing else.** `CommandEnvelope`'s fields
are a key, a verb, two ids and — when the command is an answer — one validated decision from the
closed pair `{allow, reject}`; `DecisionEnvelope`'s two are ids. **There is no prompt text, no tool argument,
no tool result and no raw error text on this stream, and that is not a truncation**: ADR 0012's
never-store rule forbids the ledger from holding them, and a stream that carried one would be the one
channel in the tree that could refute lever's "the server holds ciphertext" posture. A human reads
the prompt where the session is running; lever carries the fact that one is waiting. The decision
answer itself rides the stream as `CommandEnvelope.Decision` — validated against the closed pair at
the relay before the row is built, never persisted to the ledger (metadata-only audit), and never a
free-text or an option id.

**Two bounds end the stream, and NEITHER IS A LISTENER CLOSING.**

- **A re-check every 30 s carries the AUTHORITY.** `ControlDeps.Auth.RecheckTarget` re-reads the
  device row by id (`SELECT id, name FROM devices WHERE id = $1 AND revoked_at IS NULL AND user_id =
  $2`) on a timer, and **all three arms of a miss close the stream** — revoked, unowned, or a re-check
  that could not be performed at all. Fail-closed is the only direction: a database stall must not
  extend every session's authority for as long as the stall lasted. The interval is
  `LEVER_CONTROL_RECHECK_INTERVAL` (**30 s** by default; the loader refuses zero, because whoever
  typed zero meant *never re-check*, and that is the one value this feature must not accept
  silently). **Revocation of a held stream is therefore BOUNDED, NOT IMMEDIATE** — within one
  re-check interval, worst case 30 s plus the cost of one point query — and ADR 0012 is the record of
  that window and of the three mechanisms it rejected (`LISTEN`/`NOTIFY`, a beat sent by the party
  whose authority was withdrawn, and a global epoch column). Do not re-derive it: cite it.
- **A per-write deadline the handler extends before every write.** `http.Server`'s `WriteTimeout` is
  an absolute deadline armed once, when the request headers are read, and there is no per-handler
  form of it — so the intuitive hazard is backwards: **a quiet stream is never cut and never learns
  it is dead**, which is worse than being cut. `http.NewResponseController(w).SetWriteDeadline` is
  called before every single write, 30 s ahead (measured: 30 beats over 9 s under a 1 s server
  `WriteTimeout` complete with no write error). The server's 90 s stays as the backstop for a handler
  that forgets to extend.

**What does NOT end it, measured rather than assumed:** `http.Server.Shutdown` does not. With a real
listener and a 1 s drain budget, `Shutdown` returned `context deadline exceeded`, the client's
connection stayed open and the handler's context was never cancelled — `Shutdown` closes listeners and
idle connections, and a connection with an in-flight response is left to its own timeout. So a
control session cannot rely on shutdown to end it, and `cmd/lever`'s shutdown log line reports the
open-stream count precisely because that count is the only observable signal that a drain expired.

**A stream holds no database connection for its life** — the re-check starts and ends inside one tick
— which is what makes it affordable against `MaxConns = 10` while still occupying one
`ThrottleBacklog` slot for as long as it is open. `TestControlStreamIsNotGzippedForAClientThatAsksForIt`
pins the other measured fact a reader will otherwise worry about: the tree registers
`chimw.Compress(5, "application/json")` for every request, and a `text/event-stream` response is never
gzipped, so events written 200 ms apart land 200 ms apart.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | `text/event-stream`, flushed frames | The stream opened. `TestControlStreamSetsTheSSEHeadersAndFlushes` pins the headers, the flush and the opening comment. |
| **401 Unauthorized** | the middleware's | Missing, malformed, unknown or revoked credential — answered before the handler runs, as on every protected route. The handler's own defensive 401 (`{"error":"a device token is required"}`) is unreachable through the router and is kept because a zero `Device{}` would open a stream scoped to the empty user id. |
| **403 Forbidden** | `{"error":"this device has no owner, so it can hold no control session"}` | An authenticated device with NO OWNER. 403 and not 404, on section 4's stated ground. **All THREE degrade arms — the 503, the 401 and this 403 — answer before a single byte is written**, because a stream that has started cannot be answered with a status any more: after `WriteHeader` the only remaining verb is close. |
| **405 Method Not Allowed** | the router's `{"error":"method not allowed for this route"}` | A `POST` to this path, which `routeControl` does not register. **It is the router's answer and not this handler's** — no test in this tree pins it, because the handler never sees the other method — and it is listed here so the table does not read as though the router's own answers were outside this file. |
| **503 Service Unavailable** | `{"error":"control sessions are unavailable: no database is configured"}` | TWO causes and ONE message: `Deps.Control` is not ready (`Auth`, `Store` or `Presence` nil — `cmd/lever` returns a ZERO set when there is no database), **or** `Deps.Control.Streams` is nil. The second is checked by this handler ALONE and is a different fact from the first: a wiring that supplies the three collaborators but no registry has a surface that cannot count what it is holding, and ADR 0012's shutdown measurement makes that count the only observable signal that a drain expired. `TestControlStreamAnswers503WithoutADatabase` pins it. |

**There is no 400, no 403 from the handler's own collaborators, no 409, no 429 and no 500 on this
route beyond the arms above.** It takes no input to be wrong about, it records nothing, and the
re-check's failure arm is a `revoked` frame rather than a status — the status was spent on the `200`
before the first event was written.

---

## 17. `POST /v1/control/beat`

A Target says "I am here, and here is what my disappearance means". This is the **write** behind the
**Presence lease**, and the lease is the whole of what this route touches: no table, no row, one map
entry in `internal/presence`. **The lease is keyed on the AUTHENTICATED device and the body carries no
device id at all** — `controlBeatRequest` declares no such field and `DisallowUnknownFields` makes one
a **400**, so the writer rule is held by the body's shape rather than by a branch a future edit could
delete. A beat that could name another device would make the writer anyone, which is the
`tailscale#3297` failure `internal/presence`'s header exists to refuse.

**Request.** `Authorization: Bearer <token>` and a JSON object with one required key and two
optional keys:

```json
{"will":"offline","lan_addrs":["192.168.1.10:8080","[fe80::1]:8080"],"tls_spki_pin_sha256":"sha256:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
```

- `will` is one of THREE fixed words — `offline` ("this Target is merely away"), `busy` ("it is here
  and it is not free"), `shutdown` ("it is going away and will not be back"). **The closure is the
  point**: a free-text will pushes the interpretation onto whoever reads the lease, which is exactly
  the guessing the will exists to avoid. `busy` is the one a Controller most needs before it offers a
  prompt, because "here and occupied" is a different fact from "not here".
- `lan_addrs` is **OPTIONAL** — at most 8 entries, each at most 64 bytes, each a valid `host:port`
  whose port is decimal and in `1..65535`, and whose host is an RFC1918 IPv4 address, an IPv6 link-local address in
  `fe80::/10`, or an IPv6 ULA in `fd00::/8`. Public addresses, loopback-only addresses, IPv4 link-local (`169.254/16`),
  a missing or non-numeric port, and out-of-range ports such as `0` and `65536` are refused with **400**. The hints are
  the Target's own declaration for a LAN-direct data path (ADR 0012's wire-hints addendum); the LAN tier is an optimisation
  that may silently not happen, so a lease without hints reads exactly like one whose Target declared none. The hints are
  returned by `GET /v1/control/targets` as `lan_addrs` on each target.
- `tls_spki_pin_sha256` is **OPTIONAL** and is the Target's versioned TLS
  SubjectPublicKeyInfo pin. The exact wire format is `sha256:v1:` followed by
  **43 unpadded base64url characters** encoding a **32-byte SHA-256 digest**.
  The algorithm and version are part of the prefix; a new algorithm or encoding
  requires a new prefix. `null`, another version, padded or non-canonical
  base64, and values with the wrong decoded size are refused with **400**. The
  pin is a public-key digest, **never a device bearer token**. In production a
  pin may be written or returned only when `LEVER_BASE_URL` is HTTPS **and** the
  request reached lever over an authenticated HTTPS channel: direct TLS, or
  `X-Forwarded-Proto: https` from a peer in `LEVER_TRUSTED_PROXIES`. A spoofed
  forwarding header is not trusted. In production, a pin-bearing target is refused with **400** on
  an unauthenticated relist rather than disclosed; old no-pin targets remain readable. Old clients
  that omit the field remain accepted; **absence does not authorize a Controller to fall back to
  plaintext**. A TLS-capable Controller must enforce the pin during the handshake and refuse a
  missing or mismatched pin.
- The body is bounded at **`maxControlBodyBytes` = 512**, one bound for every control route rather
  than one per route. An oversized `tls_spki_pin_sha256` value is a field validation error and
  answers **400** instead of the shared body-limit **413**; other over-limit control bodies keep
  the existing **413** behavior. 512 is `maxNotificationBodyBytes`' number: the largest body on this surface
  is a command's at roughly 150 bytes with generous indentation. **It is deliberately small enough
  that a body carrying a PROMPT would not fit**, which is the never-store rule enforced at the wire
  rather than only argued in a comment.
- There is **no `device_id`**, **no `name`** (the lease takes `auth.Device.Name`, which the
  middleware resolved from the device's own row) and **no `ttl`** (a Target dictating its own expiry
  could lengthen its lease by claiming to be more alive than it is). Each absence is a decision.

**Response — two keys**, and the first is the point of the route:

```json
{"expires_at":"2026-12-14T09:30:45Z","will":"offline"}
```

`expires_at` is when the lease stops being evidence, so the Target schedules its next beat inside the
window instead of guessing one; `will` is echoed so a Target can check the lease says what it meant to
say rather than assuming the write landed.

**THE LEASE IS A CLAIM ABOUT THE FUTURE AND NOT A RECORD OF THE PAST**, and that is the property this
file's **Presence lease** entry states and `internal/presence`'s header argues for. **Reachable means
"there is recent evidence", NEVER "proof of absence"**: a Target whose process died is
indistinguishable from one whose battery ran out until the lease expires, and that is not a defect to
engineer away. The window is bounded and stated rather than hoped for — **45 s** by default
(`LEVER_PRESENCE_TTL`, MQTT's 1.5× the 30 s beat, so one missed beat survives and the second still
evicts inside it) — and **that key is live**: the value is read off `ControlDeps.PresenceTTL`, which
`cmd/lever` fills from configuration, so the `expires_at` this route answers is computed from the TTL
an operator set. The 30 s beat interval itself has **no configuration key and must not gain one**,
because lever only ever sees the TTL and the beat is a client-side contract.

**The registry holds no `connected` field and writes no timestamp of the last beat**, so nothing on
this surface can be read as one: a `connected` boolean breaks the first time a client disappears
without disconnecting, and a database stamp does the same for the same reason. There is no table here
either — expired leases are dropped by `presence.Registry.Sweep`, whose goroutine `cmd/lever` owns and
joins at the period `LEVER_PRESENCE_SWEEP_INTERVAL` sets (15 s by default), because a sweeper started
in `internal/server` would outlive the registry it swept.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | `{"expires_at":…,"will":…}` | The lease was written or refreshed. The degrade order is the tree's and it is STATEMENT ORDERED: nil control surface (503), the defensive 401, the self check, then the will, then the body — so a caller cannot make lever parse a payload it is going to refuse. `TestControlBeatCreatesALeaseAndReturnsAnExpiry` pins the write and the expiry. |
| **400 Bad Request** | `{"error":"the beat must carry a \"will\" of \"offline\", \"busy\" or \"shutdown\""}` | `will` is absent, empty, or outside the three members. The vocabulary is named IN the message on purpose: a client sending a fourth word needs to know it is outside a closed set, and "the will is required" alone would read as though any string were welcome. |
| **400 Bad Request** | `{"error":"\"tls_spki_pin_sha256\" must be \"sha256:v1:\" followed by 43 unpadded base64url characters encoding a 32-byte SHA-256 digest"}` | The pin is present but malformed, has the wrong algorithm/version/encoding, or has the wrong decoded size. An oversized pin is also a 400; the ordinary shared body bound still answers 413 for other over-limit control bodies. |
| | `{"error":"TLS pin distribution requires an authenticated HTTPS Lever base URL in production"}` | A production beat tries to write a pin over plaintext HTTP or through an untrusted forwarding assertion. No lease is written. |
| | `{"error":"the request body must be a JSON object of known fields"}` | The body is absent, unparseable, not an object, carries trailing data or an UNKNOWN KEY — including a `device_id`. ONE message for all of them, on the tree's stated rule for malformed JSON bodies. |
| **401 Unauthorized** | the middleware's, or `{"error":"a device token is required"}` from the handler's defensive arm | As elsewhere; the handler's arm is unreachable through the router and is kept because a zero `Device{}` would write a lease for the empty device id. |
| **413 Payload Too Large** | `{"error":"the control request is too large"}` | The body crosses 512 bytes **and is not an oversized pin**: an oversized pin is instead a field validation 400 above. On the notifications' stated ground that a body over the bound is a distinct client fact — and the 413 carries a body, which is why `http.MaxBytesReader` is handed a NIL response writer: the writer argument would ask the connection to CLOSE on overflow, and a closed connection would make that body undeliverable. |
| **500 Internal Server Error** | `{"error":"the control request could not be completed"}` | `presence.Registry.Beat` failed. Its only real error is the REQUEST CONTEXT's, checked before the map is touched, so every arm is a cancelled client — but it is still not swallowed, because **a beat that failed to land has NO lease behind it** and answering 200 would be a claim the registry cannot support. The log line carries the error's TYPE and none of its text. |
| **503 Service Unavailable** | `{"error":"control is unavailable: no control surface is configured"}` | `Deps.Control` is not ready, answered as the handler's FIRST statement so a deployment with no database spends no work on parsing. ONE constant shared with every other control route in sections 17 to 21, because it is ONE deployment fact reported wherever it arises. |

There is no 403 here: the beat writes the CALLER'S OWN lease and there is no owner to check.
`TestControlBeatForAnotherUsersDeviceDoesNotCreateALease` is the pin that a body cannot redirect it.

---

## 18. `POST /v1/control/release`

The goodbye: this device says its lease should go away now rather than at the expiry. **It takes no
body at all**, and that is the rule rather than a simplification — the only party who may end a lease
on instruction is the party holding it, so there is nothing here to forge.

**Request.** `Authorization: Bearer <token>` and nothing else. No body, no parameters.

**Response.** **204 No Content** with an empty body and lever's content type, in the sense section 2
documents.

| Status | Body | When |
| --- | --- | --- |
| **204 No Content** | *(empty, with lever's content type)* | The lease is gone. **An unknown or already-expired device is ALSO a 204**, and `presence.Registry.Release` documents that a goodbye for a lease that already expired "succeeded in every way that matters". **There is deliberately no 404 arm to write**: one would let a caller learn whether a device had recently beaten, which is the enumeration defence `RevokeOwnedDevice` makes for a different reason. `TestControlReleaseForAnUnknownDeviceIsStillA204` pins it. |
| **401 Unauthorized** | the middleware's, or the handler's defensive `{"error":"a device token is required"}` | As elsewhere. |
| **500 Internal Server Error** | `{"error":"the control request could not be completed"}` | The registry refused the release — in practice a cancelled context. Never a 401. |
| **503 Service Unavailable** | `{"error":"control is unavailable: no control surface is configured"}` | `Deps.Control` is not ready, as the handler's first statement. |

**A release does NOT close the caller's stream**, and the two are different bounds: this route drops a
**Presence lease**, while a held stream is closed by the re-check (section 16) or by the client going
away. A device that wants its stream gone closes it.

---

## 19. `GET /v1/control/targets`

**The RELIST primitive**, and the reason it exists outlives the amendment that made it necessary.
ADR 0006's Decision 10 argued against a push channel from a fact every surveyed system confirms: one
that HAS a push channel also has a poll or relist fallback, because the channel's history is bounded
(etcd compaction; Kubernetes' `410 Gone` forcing a relist). **ADR 0012 amended the first sentence —
lever now has `/v1/control/stream` — and carried the other three forward**, so **the stream is
ADDITIVE over this route and NEVER a replacement for it**. A client that reconnects, that missed
events, or that simply wants the whole list reads this. ADR 0006 Decision 10's own argument survives
the amendment; cite `docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md`
rather than re-deriving it.

**The owner comes from the context and from nothing else.** There is no `user_id` query parameter, no
path parameter and no ownership check to write, because `presence.Registry.Live` filters by owner in
the registry itself — the same self-scoping construction the device self-management routes take, and
the reason this route cannot enumerate another household's devices even by asking.

**Request.** No body. `Authorization: Bearer <token>`, plus one optional query parameter:

| Parameter | Absent means | Accepted | Out of range |
| --- | --- | --- | --- |
| `limit` | **100** | any positive integer | ABOVE 1,000 is CLAMPED DOWN; **zero and negative are REFUSED**, not clamped |

The asymmetry is the decision and not an oversight: asking for too much is harmless and refusing it
would fail a working client, while there is no reading of "give me −5 leases" the caller would
recognise as the one it meant. An absent parameter is the default rather than an error, on
`syncQueryParam`'s stated ground — a relist whose simplest form is a 400 would be a relist nobody
scripts.

**Response — three keys**, and **an envelope rather than a bare array**:

```json
{"targets":[{"id":"…","name":"my other laptop","expires_at":"2026-12-14T09:31:00Z","will":"busy","lan_addrs":["192.168.1.10:8080"],"tls_spki_pin_sha256":"sha256:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}],
 "limit":100,"truncated":false}
```

- `targets` is sorted by name, because `presence.Registry.Live` sorts and the order is therefore
  stable between reads rather than shuffled by Go's randomised map iteration.
- `expires_at` is when this lease stops being evidence, and `name` is the device name **as `internal/presence` COPIED IT AT THE LAST BEAT** — the registry stores a copy rather than looking the
  row up, because the website's devices page has no store of its own, so a rename shows at the next
  beat and that lag is the stated price of the page having no database.
- `tls_spki_pin_sha256` is present when the Target published a pin at its last
  beat and is omitted for old leases. It uses the same versioned format as the
  beat. In production, a relist received over an unauthenticated channel answers
  **400** when any visible target carries a pin; no pin is disclosed, and old
  no-pin targets remain readable. This is a distribution safeguard, not
  authorization for plaintext fallback.
- **`truncated` is why this is an envelope and not a list.** A bare array would answer a truncated
  list as though it were complete, which is the one failure a relist exists to avoid: a client that
  read `[]` or a short list as "nothing is live" would drop a Target that is merely past the page.
  `limit` echoes the bound it was cut at. **The read is a +1 read** — one more than the caller may
  see — so `truncated` is a fact the query answered rather than a guess from a full page, exactly as
  section 8's manifest cap is; the extra lease is never emitted.

**"Live" means "recent evidence", and a Target missing from this list is not one lever has proved
gone.** It is one with no evidence in the last lease window — 45 s by default, or whatever
`LEVER_PRESENCE_TTL` sets. A client that read absence as death would be guessing, which is what the
lease exists to avoid — and note what this route therefore does NOT
report: no connected flag, no timestamp of the last beat, and no claim about the Target's state
beyond the **will** it declared while it was still reachable.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the three keys above | The caller's own live leases. `{"targets":[],"limit":100,"truncated":false}` for an owner with none, and that is a successful answer rather than a 404. `TestControlTargetsReturnsOnlyLiveLeasesOwnedByTheCaller` and `TestControlTargetsIsTheRelistAndTheStreamIsAdditiveOverIt` pin both. |
| **400 Bad Request** | `{"error":"the \"limit\" query parameter must be a positive integer"}` | `limit` is present and is not an integer, is zero, or is negative. Its own message rather than the malformed-body one, because the query is not a body and a client that has to fix its request needs to know which part was wrong. The offending value is never echoed. |
| **401 Unauthorized** | the middleware's | As elsewhere. |
| **500 Internal Server Error** | `{"error":"the control request could not be completed"}` | The registry read failed — in practice a cancelled context, `Live`'s only real error. Never a 401. |
| **503 Service Unavailable** | `{"error":"control is unavailable: no control surface is configured"}` | `Deps.Control` is not ready, as the handler's first statement. |

There is no 403 and no 404 on this route: it lists the CALLER'S OWN leases, so there is nothing to be
forbidden about and nothing to be missing.

---

## 20. `POST /v1/control/commands`

One keyed command to one live Target, **recorded before it is dispatched**. This is the Controller's
only write into a control session, and its six steps are the substance of the route rather than its
plumbing:

| Step | What it does | Why the order matters |
| --- | --- | --- |
| degrade | nil control surface (503), the defensive 401, an unowned device (403), then the body | A body is not read before the device is known, so a caller cannot make lever parse a payload it is going to refuse. |
| **(0)** | the per-CONTROLLER outstanding bound | **Before the record.** A bound that gated after step (4) would refuse the dispatch and LEAVE THE ROW BEHIND, which is the backlog this bound exists to stop, one step later. |
| **(1)** | `ControlAuthorizer.OwnsTarget` | Before anything is recorded, and it answers NO for every failure — an error, a nil authorizer, all of them. **Fail closed is the only direction**: an authorizer that could not be asked is an authorizer that did not say yes. |
| **(2)** | the Target holds a live **Presence lease** | **Before the rate limiter, and a miss is a 409 rather than a queue entry.** lever has no queue, so accepting a command for a Target that is not reading its stream would create a row promising something nothing will do. |
| **(3)** | `ControlDeps.Rate.Allow` — **Allow and NEVER Wait** | `Wait` would block a request goroutine against the very resource being protected. A nil `Rate` skips the step entirely: a budget nobody configured must not invent one. |
| **(4)** | `ControlStore.RecordCommand` — **THE KEY GOES IN FIRST** | **This is the at-most-once guarantee (R4).** A crash between (4) and (5) leaves a row with an `accepted_at` and no `delivered_at` — the UNKNOWN state, visible rather than silently re-runnable. Reversing the two would mean a crash after the write leaves a command that RAN and was never recorded. `TestControlCommandRecordsTheKeyBeforeTheStreamWrite` pins it. |
| **(5)** | write the frame to the Target's stream | `false` with no error and `false` with an error are DIFFERENT answers, and `controlStreamRegistry.SendCommand` tells them apart: no stream registered for that Target is the **202**, while a stream that exists and is not reading (`default:` on its buffered channel) is an **error**, which the handler renders as **502**. A second stream for the same Target is tried before either. |
| **(6)** | stamp `delivered_at` with the CALLER'S clock | A stamp failure is a ledger failure about a fact that already happened, so it is a 500 whose body says **do not retry**. |

**Request.** `Authorization: Bearer <token>` and a JSON object with exactly three keys, under the same
512-byte bound and the same `DisallowUnknownFields`:

```json
{"command_id":"cmd-7f3a","target_id":"9c1b…","verb":"prompt"}
```

- `command_id` is the **Controller's own idempotency key**, generated BEFORE the POST and **stable
  across a retry of the same command**. That stability is the feature rather than a convention: it is
  what makes a retry safe rather than a second execution.
- `target_id` is the device being driven. It is checked against the authenticated owner in step (1)
  and **never** used to reach a store directly.
- `verb` is one of FIVE closed members — `prompt`, `decision`, `start`, `stop`, `status` — and an
  open-ended verb string is refused with **400 and its own message**, because a client sending `run`
  or `exec` needs to be told it is outside a closed set rather than sent to re-read its JSON. **The
  vocabulary IS the security boundary (R1)**: a relay that would forward any string it is given
  forwards whatever the caller's shell does with it, and a closed set is the only form of "lever
  relays control messages, not bytes" a handler can enforce. A sixth member is a board decision, not
  a line added to a switch.
- **There is no payload field and none may be added.** The three above are two ids and a vocabulary
  member. **The `prompt` VERB is not a contradiction**: it says "ask the human something", and the
  question itself is composed ON THE TARGET under the TARGET's own authority — which is the whole of
  ADR 0012's "evaluation stays on the Target". A body field for it would put plaintext prompts in a
  request log beside a ledger designed not to be able to hold one.
- There is **no `user_id` and no `controller_id`**: both come from the authenticated device's context,
  so the route is self-scoped by construction and there is no ownership field to forge.

**Response — five keys, and it reports what is KNOWN rather than what happened:**

```json
{"command_id":"cmd-7f3a","verb":"prompt","accepted_at":"2026-12-14T09:30:00Z",
 "delivered_at":"2026-12-14T09:30:00Z","result_code":""}
```

**The two stamps are the audit trail's whole content and they are different facts.** `accepted_at` is
when lever took the key; `delivered_at` is when the Target's stream took the command, or `null` when it
did not — which INCLUDES the case where no stream was open, and the two are indistinguishable on
purpose. `result_code` is a normalised outcome code from a fixed vocabulary and is never free text, and
it is empty until something is known. `0010_control_commands.sql` has **no `status` column and no
CHECK**, deliberately: there is no worker to crash, so there is no state to recover, and an
unacknowledged command is not a state — it is the absence of one.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the five keys above | Recorded AND written to the Target's stream, with `delivered_at` stamped. **A 200 is NOT evidence the command RAN** — it is evidence lever handed it over, and `result_code` is where an outcome would appear. |
| **202 Accepted** | the five keys above, with `delivered_at` `null` | **No stream was open for that Target** — or every stream it had was full, in which case the answer is the 502 below rather than this one. The command is RECORDED and this is the unknown state made visible: 202 rather than 204 because lever accepted the work and has not done it, which is the case RFC 9110 §15.3.3 reserves 202 for — and the same reading the notification queue's 202 took, for a different reason (R4 above). `TestControlCommandWithNoStreamIsA202AndTheKeyStaysRecorded` pins it. |
| **400 Bad Request** | `{"error":"the command must be a JSON object with \"command_id\", \"target_id\" and \"verb\""}` | The body is absent, unparseable, not an object, carries trailing data or an unknown key, or carries an empty `command_id` or `target_id`. ONE message for all of them, on the tree's stated rule for malformed command bodies. |
| | `{"error":"the \"verb\" must be one of \"prompt\", \"decision\", \"start\", \"stop\" or \"status\""}` | The verb is outside the five. Its own message because the body is WELL-FORMED and within the bound, so the malformed one would be FALSE. `TestControlCommandRefusesAVerbOutsideTheClosedSet` pins it. |
| **401 Unauthorized** | the middleware's, or the handler's defensive `{"error":"a device token is required"}` | As elsewhere; the handler's arm is unreachable through the router. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot command anything"}` | An authenticated device with NO OWNER. It is NOT a defensive-only arm: a device row with a null `user_id` authenticates fine, and a command from it would otherwise be recorded with an empty owner — a row no ledger read can return, and one whose foreign key would have to be nullable to be written at all. |
| **404 Not Found** | `{"error":"no such target for this device"}` | **ONE answer for "not yours" and "not found"**, and the collapse is the enumeration defence: telling them apart would let a Controller probe which device ids are paired, which is a leak about other households. 404 and not 403, because the honest claim is "there is nothing here for you" and a 403 would assert the resource exists. `TestControlCommandToAnotherUsersTargetIsTheSameAnswerAsAMissingOne` pins it. |
| **409 Conflict** | `{"error":"the target is not live: no recent beat, so nothing would deliver the command"}` | Step (2)'s miss. **A 409 and NOT a queue entry** — see the step table — and not the 404 above, because the Target IS the caller's, so this is a STATE rather than a lookup, and a Controller retrying after a beat is the normal recovery. `TestControlCommandToANonLiveTargetIsA409AndNotAQueueEntry` pins it. |
| | `{"error":"that command id is already recorded with different content"}` | The same key with DIFFERENT content. **This is the card's central rule**: collapsing a conflict into "accepted" would let a Controller replay someone else's verb under a key it already holds, and the retry that was supposed to be safe becomes a second execution nobody approved. A repeat of the same key with IDENTICAL content returns the ORIGINAL row and is not a conflict — `TestControlCommandRepeatsTheSameKeyOnceAndRecordsItOnce` and `TestControlCommandRepeatsTheSameKeyWithADifferentVerbIsRefused` pin both halves. |
| **413 Payload Too Large** | `{"error":"the control request is too large"}` | Over 512 bytes, with a deliverable body, by the nil-w rule sections 17 and 20 give. |
| **429 Too Many Requests** | `{"error":"too many commands: the controller's rate budget is spent"}` plus a whole-second `Retry-After`, rounded up, and **omitted entirely** when the wait would exceed 600 s or is zero | Step (3)'s refusal. **The header is set BEFORE `respondError` and the order is not negotiable**: `respondJSON` writes `Content-Type` and then calls `WriteHeader`, so a header set after that is DROPPED — a 429 with no `Retry-After` is the easy mistake to ship, and a test reading only the status code does not notice. `TestControlCommandOverRateIsA429CarryingRetryAfter` reads the header off the response and asserts the ledger holds no row, because step (3) refuses BEFORE step (4) records. |
| **429 Too Many Requests** | `{"error":"too many commands are recorded but not delivered: the target's stream is not keeping up"}` with **NO `Retry-After`** | Step (0)'s refusal: **32** commands recorded-but-not-delivered for ONE controller. Its own message and no wait header, because the two refusals ask for different things — this one says "finish what you have started" and the one above says "come back". **A token bucket bounds RATE and not OUTSTANDING COMMANDS**, so this is a second bound rather than a restatement of the first, and the count is per CONTROLLER rather than per Target: a Target that stops reading must not be able to stop its owner's other Controllers, and one Controller must not be able to fill another's backlog. **It is not an outbox** — nothing here retries, queues or replays. |
| **500 Internal Server Error** | `{"error":"the command could not be recorded"}` | Step (4) or (6) failed for a reason that is neither a conflict nor a disabled store: a driver failure, a cancelled context, a foreign-key violation. **Nothing was recorded and nothing was sent** in the (4) case. |
| | `{"error":"the command was delivered but its delivery could not be recorded; do not retry it"}` | Step (6)'s arm, and **it is the one message on this surface that tells the caller something may have RUN**. A stamp that did not land is not a delivery that did not happen, so the body must not invite a retry of an irreversible command — and it is a 500 and never a 409, which would invite a second execution. |
| **502 Bad Gateway** | `{"error":"the command was recorded but could not be delivered to the target"}` | Step (5)'s failure arm: **the command IS recorded** and the write to a stream that EXISTED could not be made — which today means the Target's stream queue is full and it is not reading. The body says so, because a caller that read this as "nothing happened" would retry a key the ledger already holds. **502 and not 202**, and not 500, because the collaborator that failed is the one this package reached out to. `TestControlCommandToAnUnreadableStreamIsA502AndNotA202` pins it. |
| **503 Service Unavailable** | `{"error":"control is unavailable: no control surface is configured"}` | TWO paths and ONE constant: `Deps.Control` is not ready (the handler's first statement), or `RecordCommand` answered `store.ErrDisabled` — a collaborator that is wired but poolless. The same deployment fact reached twice, reported by the same message. |

**What this route does NOT do, and each absence is settled rather than omitted:** no retry, no queue
and no auto-replay of an undelivered command (R4); no decision round trip — `decision` is a VERB a
Controller may send, and the route that carries a human's answer is section 22's; no per-route
deadline, for section 20's reason; and no stream registry of its own, because step (5) reaches the one
registry `Deps.Control.Streams` already is and that registry holds STREAMS ONLY — its count is
`cmd/lever`'s shutdown number and it exposes no command counter, because the outstanding bound above
is this handler's own.

---

## 21. `GET /v1/control/commands/recent`

The audit read: the caller's ledger, newest first, **metadata only**. It is the read half of section
20's write and it returns exactly the five keys section 20 documents, per row, under an envelope:

```json
{"commands":[{"command_id":"cmd-7f3a","verb":"prompt","accepted_at":"2026-12-14T09:30:00Z",
              "delivered_at":null,"result_code":""}],
 "limit":100}
```

**Metadata only is the never-store rule read from the READ side** rather than a trimming: the ledger
has no column that could hold a prompt, a tool argument or command output, so there is nothing to
redact and nothing to leak. A future card that wants the outcome DETAIL adds it to the `result_code`
vocabulary, not to a payload column. **The cost of the rule is stated rather than hidden**, and a
reader is entitled to it: a trail that cannot say what was approved cannot answer "did the attacker
get to run `rm -rf`?". ADR 0012 accepts that trade, because the alternative is a log as sensitive as
the transcript and lever's whole E2EE posture does not survive a plaintext command log.

**The owner comes from the context**, so this route is self-scoped by construction and the ledger's own
`user_id` predicate is the second bound rather than the first. `test_id` is never a parameter and
there is no filter, no cursor and no query parameter beyond `limit`, whose three rules are section
17's with its own ceiling: absent means **100**, over **500** is CLAMPED DOWN, and zero or negative is
REFUSED.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the two keys above | The caller's rows. `{"commands":[],"limit":100}` for an owner with none is a successful answer and not a 404. `TestControlRecentCommandsReturnsMetadataAndOnlyTheCallersOwn` pins the shape and the scoping. |
| **400 Bad Request** | `{"error":"the \"limit\" query parameter must be a positive integer"}` | As section 19, with this route's own ceiling. |
| **401 Unauthorized** | the middleware's | As elsewhere. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot command anything"}` | An unowned device, as on section 20 — the same constant, because it is the same fact. |
| **500 Internal Server Error** | `{"error":"the command could not be recorded"}` | The ledger read failed. The message is section 20's rather than a new one, because it is one constant per failure fact on this surface; the log subject differs (`control: command ledger failed`). |
| **503 Service Unavailable** | `{"error":"control is unavailable: no control surface is configured"}` | Two paths, as section 20: the surface is not ready, or the ledger answered `store.ErrDisabled`. |

**There is no retention policy, no sweeper and no purge on this table.** The only removal the schema
does on its own is the cascade when the human, the Target or the Controller row is deleted — all
three `REFERENCES … ON DELETE CASCADE`, because a command is a fact about that triple and any one of
the three going away makes the row unresolvable. A retention card owns whatever bounds the table's
growth, and it is a filed follow-up rather than an oversight of this route.

---

## 22. `POST /v1/control/decisions` — the refusal, and the route that is NOT here

**This route answers 403 on the device-token side, always, with or without a database.** It is a
handler and not an absence, and the reason is R3: **only a human session may answer a Permission
prompt.** A device token proves a machine, not a person — `auth.Device` is exactly
`{ID, Name, Scope, UserID}` and carries nothing about who is holding it, and the desktop has no
notion of who answered either — so lever's only signal is **which middleware authenticated the
request**.

**Request.** `Authorization: Bearer <token>`. **The body is not read at all**, which is why this is
the one control leaf whose behaviour is identical in a no-database deployment: R3 is a fact about
principals rather than about collaborators, so the nil-collaborator 503 arm does not apply to it and
must not be copied into it. The handler's receiver is unused for the same reason — a handler that
reached for `s.deps` here would be claiming a fact about collaborators this route does not have.

| Status | Body | When |
| --- | --- | --- |
| **403 Forbidden** | `{"error":"a control decision must be answered by a human session on the website"}` | ALWAYS. The message names the alternative in WORDS rather than in a path, because naming the path would be a leak of another router's shape — and the two routes are one rename apart (below). |
| **401 Unauthorized** | the middleware's | A request with no credential never reaches this handler: `requireDeviceToken` answers first, like every leaf in the group. |
| **503 Service Unavailable** | the middleware's, not the handler's | No verifier, or an undeclared route scope. **The handler has no 503 of its own**, by the reasoning above. |

**It is a 403 and NOT a 405, a 404 or a 501.** 405 would be a lie — the method IS supported, by a
different principal. 404 would say the route does not exist, which is the confusion this handler
exists to remove. And 501 cannot come back: `handlers_seams.go` records that the tree's last 501 is
gone and none may be reintroduced without a reason that file can name, and "a human must answer" is
not that reason. The 403 carries **no `WWW-Authenticate` header**, unlike the middleware's own
`insufficient_scope` 403, and that is not an oversight to "fix": there is no scope that would help
here, because no value of `lever:device` makes a machine into a person, so advertising one would be
advertising a retry that cannot work.

### The route that accepts is `POST /control/decisions`, and it is deliberately outside this file

**This file's scope sentence reads "all under `/v1`" — quoted from the line above rather than from
anywhere else — so the route that ACCEPTS a Decision cannot join
the table above without making that sentence false.** It is named here rather than dropped, which is
the precedent this file already sets for `POST /v1/pairing/code` and `POST /mint` above: a route
lever serves that is not part of this contract, named so no one reads the omission as an oversight.

- **What it is:** `POST /control/decisions` in `internal/web`, behind `RequireHumanSession` AND
  `CrossOriginMiddleware`, mounted at `/` by the composition root. It accepts
  `{"target_id":…,"request_id":…,"decision":…}` where `decision` is exactly `allow` or `reject` —
  the same closed two-member enum as `control_wire.go`, spelled byte for byte, because an adapter in
  `cmd/lever` turns the value into a `server.Decision` and a typo there would be a decision that
  never arrives.
- **Why it is not in this table:** it is not under `/v1`, it is not authenticated by a device token,
  it is not covered by `routeScopes`, and it answers with `internal/web`'s HTML error page rather
  than lever's one JSON error shape. Four properties this file's scope sentence excludes, and the
  first of them alone is enough — the sentence says "all under `/v1`" and this route is not.
- **Its own contract, stated only far enough to be findable:** `200` when the answer was relayed;
  `409` when the Target had no open stream — **"your answer was not delivered: the device is not
  listening, so answer again"**, because under R2 a dropped connection is a DENY and a human must not
  be left watching a page that implies the question is still open (a `202` here would be a lie: it is
  the status this API gives a device Controller that asked to be told "accepted, unknown", and a
  browser must not be handed an unknown about its own judgement); `502` when lever's own relay failed;
  `400` for a body outside the shape or the enum; `413` over 512 bytes; and `401` for a request with
  no human session. **A non-browser Controller cannot satisfy the Origin / `Sec-Fetch-Site` check and
  MUST NOT be able to** — the defence's whole subject is "this came from a page a human is looking
  at", and no bypass is registered for this route.
- **The two paths are one rename apart, and the failure is SILENT.** chi does NOT panic when two
  groups register the same method on the same pattern — MEASURED, the second silently wins. So if a
  future card "tidies" the website route to `/v1/control/decisions`, **this 403 arm disappears with
  no error and no test failure**, and a device Controller would reach the human-only route. Both
  packages carry the warning from their own side, and two guards make the edit loud: the website's
  path is written out as a literal rather than derived, and `TestControlDecisionIsNotAPathUnderV1`
  asserts the registered website route is present and does not begin with `/v1`. **Do not "fix" the
  two paths into one.**
- **What the answer does NOT change.** A Controller sends *decisions*, never policy (R1): there is no
  operation anywhere in this surface that writes a rule, edits Beyond-boundary policy, changes a
  Trusted Space flag or alters an allowlist. `request_id` is a KEY and not a lookup — nothing in the
  website's package verifies that the prompt exists — and no field of the request can carry what the
  Target would have asked about.

## The version as the whole concurrency story

There is no merge, no field-level write, no idempotency key and no last-writer-wins:

- **The validator is the document's version, and it is the only one.** HTTP has a header for a
  document validator and none for a field validator, which is why every surveyed system offering
  per-key writes offers no token at all.
- **This whole story is `/v1/settings`'s.** The six total-sync routes do NOT share it: a sync push
  has no validator, no CAS and no 412, because N records are stored under an allocated version block
  and a re-push simply replaces the row it names. Sections 6 to 11 are a different concurrency model
  on a different table, and reading this section as covering them is the mistake to avoid.
- **The seven control routes do NOT share it either, and they answer the question with a KEY rather
  than a validator.** A command carries a client-issued `command_id` and a retry of the same key with
  the same content returns the recorded row (section 20), so the idempotency question on that surface
  is answered by the caller's own key and not by a version. **The last bullet below is about
  `/v1/settings` alone and must not be read as covering the control surface**: "no idempotency key"
  is true of the settings document and false of `POST /v1/control/commands`, which has one by design.
- **A stale push is refused and nothing is written.** Zero rows affected is the LOSS SIGNAL, not an
  error: PostgreSQL re-evaluates the WHERE clause against the newest committed tuple version
  (EvalPlanQual), so two concurrent writes of one version cannot both succeed. No SERIALIZABLE, no
  `FOR SHARE`, no `SKIP LOCKED` (it would take a different row) and no `FOR UPDATE` (a row lock held
  across the client's typing).
- **Zero rows has two causes and the version the caller named decides which**: `0` is a first push and
  falls through to the create-if-absent INSERT; anything else is a stale write and answers 412. A row
  that moved and a row that never existed get ONE answer, because telling them apart would let a
  caller probe which users have settings.
- **Retrying is safe and needs no key.** A 412 costs nothing but a re-read; the document is small and
  the intended value is observable, so RFC 9110 §13.2.2's "already succeeded" question resolves by a
  client `GET` rather than by a Stripe-style `Idempotency-Key` resting on an Internet-Draft.

## What is not a guarantee

**Everything in the four bullets below is about `/v1/settings` and the total-sync routes**: the
section's own bullets are the settings document's limits, `### Not a guarantee: total sync (sections
6 to 13)` is the corpus's, and `### Not a guarantee: the Control surface (sections 16 to 22)` is the
control surface's. Read a bullet as covering only the surface it names.

- **lever does not understand the document.** It does not parse it, does not know its keys, and cannot
  tell a machine-local value from any other. A client that pushes a path, a socket or a display name
  has pushed it, and lever has done nothing wrong. The synced/machine-local boundary is a CLIENT
  contract (`CONTEXT.md`'s **Machine-local settings** entry); ADR 0006 is the record.
- **`If-Match` survives whatever sits in front of lever.** ADR 0004 puts a reverse proxy in front and
  never terminates TLS itself, so whether an intermediary can weaken a strong ETag on a given
  deployment is the operator's topology question, not a property of this contract.
- **At rest is not the same as end to end.** A storage-layer leak yields ciphertext; anything that
  reads the lever PROCESS — its memory, its environment (whoever can become the `lever` user or root
  reads it through `/proc/<pid>/environ` or `ps eww`, whatever the file's mode), its logs after a bug
  — yields the plaintext. The verbatim guarantee,
  and the OWASP citation for the limit, are in ADR 0006 and in `internal/settings/settings.go`; the
  corrected `systemctl show` mechanism is in ADR 0010.
- **Nothing here is schema for a key.** No status, no key set and no header in this file depends on a
  key the document contains, so adding a key to a client's document is not an API change.

### Not a guarantee: total sync (sections 6 to 13)

- **There is no search, and its absence is a decision.** ADR 0007 rejects server-side search under
  end-to-end encryption for v1, on Proton's measured verdict — *"servers would need to serve a lot of
  messages to all the users that search their inboxes at the same time, making the total workload
  prohibitive very quickly."* The two shipped answers to that hole, as ADR 0007 names them, are **a
  client-side index at Proton** and **no search at all at Atuin**. lever takes the second and answers
  none: there is no search route, no filter or query parameter on any of the six `/v1/sync` routes
  (the pull reads exactly two, `cursor` and `limit_bytes`), and `GET /v1/sync/manifest` lists metadata
  rather than letting a client ask a question of it. Search is a CLIENT feature over the corpus it has
  pulled, because under E2EE the only party that can read the payloads is the one holding the key.
- **Deletion is a tombstone INSIDE the encrypted payload, and it is a CLIENT-SIDE convention.** Per
  Firefox's `_createTombstone(id)`, a delete travels as a record whose payload says it is deleted —
  which is what lets other clients learn about the delete on their next poll. **It is a convention on
  a payload-agnostic server, not a protocol feature**: lever has no delete verb, no `deleted` column
  and no `kind` column (0007 §9), so it neither knows about tombstones nor can act on one. A delete
  lever could see would be a delete lever could run, and an indexable client-visible marker would be a
  marker the operator could query over — the exact leak E2EE exists to prevent. A client that wants
  records removed must push the tombstone and rely on every other device honouring it.
- **The wrapped vault key is not a zero-knowledge claim in full.** See section 9: a wrapped recovery
  key held server-side is ciphertext the server cannot open but can deliver to a device that
  authenticates, so it is not a zero-knowledge claim lever gets to make in full. The server holds
  something that unlocks the user's corpus for anyone who can present a valid device credential, and
  that is a deliberate trade bought against a forgotten encryption password destroying the corpus —
  recorded in 0007 §8 and ADR 0007, not sold as purity.
- **The encryption password's floor is a typo guard, not an entropy claim, and the round count is a
  delay rather than a defence.** `minPasswordRunes` is 8 RUNES (`internal/sync`), and it refuses the
  shortest string nobody meant to type — it supplies no entropy the password was missing, so a
  password manager's output is the answer the contract is pointing at. The measured count of 600 000
  rounds multiplies an offline guesser's work LINEARLY and nothing else: against the worst case this
  tree permits (eight lowercase runes, a 2.09 × 10^11 keyspace) and a cluster assumed at 10^11
  rounds/second it is about a fortnight of cluster time, which is the story's ending and not its
  plot. **Neither figure is enforced on any route** — no `/v1/sync` route reads a password, so
  neither the floor nor the count is a server-side check here; both are properties of the client's
  derivation, and `kdf_params` carries the count per row so a future one can differ without a
  migration. The two measurements, the phone estimate labelled as an estimate, and the honest limit
  of the choice (PBKDF2 was chosen inside a dependency constraint, not on its merits) are in ADR
  0007's measurement subsection.
- **Storage is bounded by CURRENT state and is not self-cleaning.** A re-push overwrites the row, so
  what the table holds is the corpus as it is now rather than every version ever pushed — but that bound
  is not a reclaim. The overwrite leaves dead tuples behind; plain `VACUUM` turns them into free space
  INSIDE THE SAME FILE and returns nothing to the operating system except a conditional truncation of
  the tail, and only a rewrite shrinks the file — which nothing in this contract schedules. **So the
  file grows to a steady state above the live-data floor and nothing in lever reclaims it**,
  and the bytes are overwhelmingly in the TOAST table — the sealed `payload` crosses the 2,032-byte
  TOAST crossover — which `pg_stat_user_tables` cannot see at all, because it excludes `^pg_toast`.
  There is no GC, no retention sweep and no per-user quota anywhere in this contract, so a long-lived
  corpus grows a hole no status code in this file reports. It is a filed follow-up card (**#38**) and
  not an oversight of these six routes; what that card's first half has shipped is **a log line, not
  a metric**: one line per `LEVER_STORAGE_STAT_INTERVAL` over the three sizes split so TOAST is
  visible, with a `tripwire` key against autovacuum's OWN trigger (`50 + 0.2 × reltuples`) labelled
  **local policy** rather than a community standard. It is not a bloat detector, it gates nothing, and
  nothing in lever reads its output; an operator who reads one goes to
  `docs/runbooks/sync-records-storage.md`.

  ⚠ **The record's `tripwire` key is an INT WITH THREE STATES, and it is not a flag.** `1` means
  `dead_tup` is ABOVE the trigger, `0` means it is BELOW, and **`-1` means UNKNOWN** — because
  `pg_class.reltuples` is the sentinel `-1` until the first ANALYZE, so on a table nobody has
  analyzed there is no denominator and the arithmetic was never run (`deadTupleTripwire`,
  `cmd/lever/sweeper_storage.go:302-312`; emitted on the line at `:235`). **`tripwire_reason`**
  (`:240`) carries the same fact in words, on the same line: the derivation when one was available,
  and on the sentinel path `reltuples is -1: no ANALYZE has run, so there is no denominator`.
  `-1` is neither "fine" nor "bad"; it is "not computable". The failure a bool spelling hides is
  concrete: searching a JSON log for a boolean `tripwire` value finds NOTHING on **any** table —
  including a badly bloated one, whose value is the number `1` — so the search that looks for the
  alarm is the one search that cannot find it. A reader who greps for the boolean form gets an empty
  result and reads it as "no table is over the trigger", which on a bloated table is the opposite of
  the truth.
- **The scope these six routes require accepts a device holding `lever:device` OR `lever:sync`.**
  Every `/v1/sync` leaf requires `{auth.ScopeDevice, auth.ScopeSync}` (`internal/server/scope_resolver.go`'s
  four keys, one per pattern, because the table is keyed on the chi pattern and one key covers every
  verb on it), and `ScopeSet.Covers` is exact set membership over the requirement compared against the
  **one** scope string a `Device` carries — so either value passes the scope gate on all eight handlers.
  The second value is real: `auth.ScopeSync` is the vocabulary's second member and a minted pairing code
  can carry it, which is what card #39 shipped (`docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md`,
  **ADR 0014**). **No route was narrowed**, and the reason is that `Device.Scope` holds one string: a
  `{auth.ScopeSync}`-only requirement would 403 every device minted today.

  `go run ./internal/cmd/mintpair -scope lever:sync` is the only way outside a Go test to produce that
  scope, and the resulting device is intentionally OWNERLESS: after a claim, the sync handlers answer
  403 for a missing owner. The flag therefore proves route-scope admission only; it does not provision
  an owned sync identity. Assigning an owner to non-default CLI mints, and providing a supported
  retirement path for ownerless credentials, require a product decision and are not changed here.
  ADR 0014 records the remaining single-value limitation under "What this decision does NOT close"
  alongside the two-change follow-up (a list-valued `devices.scope` plus a splitting `Covers`) that
  would make the cumulative state real.
- **`GET`/`PUT /v1/settings` is UNCHANGED, and total sync did not migrate it.** Sections 4 and 5
  describe exactly what they described before this feature landed: same two routes, same three-key GET,
  same two-key PUT, same `ETag`/`If-Match` CAS, same 256 KiB bound. Total sync adds tables BESIDE
  `user_settings` (`sync_records`, `sync_record_versions`, `sync_vault_keys`) rather than migrating it
  — 0007 §12 is "additive only: no ALTER to any existing table, no DROP, no renaming of what exists"
  — so a reader must not conclude the two are one feature, that the settings document is a sync
  record, or that a settings version is a sync version. They are separate documents, separate version
  spaces and separate tables, and one can change without the other.
- **The sync record, manifest, and vault routes answer no 404; the metadata GET is key-free, the vault PUT stores a wrap, and the
  key-delivery route deliberately returns that wrap with `no-store`.** "You have nothing yet" is a 200 with an empty
  page, an empty manifest array or `has_vault_key:false`, never a failure status; and no route here
  reads a master key, which is why their 503 names one cause and not the two the settings 503 names.
  The ONE exception is the snapshot page route (section 13), which answers 404 for an unknown, foreign,
  or replaced snapshot id — that 404 is the replaced-snapshot signal a client must honour.
- **Two bounds exist on these routes and neither is a quota, because there is still no per-user
  limit.** A push carries at most 4 MiB of body AND at most 4,096 records — the second is the one that
  bounds the statements inside one transaction, and crossing it is a **400, not a 413** — while a
  manifest carries at most 5,000 metadata rows and answers `truncated` when the corpus ran past them
  (sections 6 and 8, each with the bound's own derivation and its own test). They bound ONE REQUEST and
  ONE READ, so they are not a ceiling on a corpus: nothing here caps how much a user may store in
  total, which is the storage bullet's subject. A client must not read `total_size` as the size of the
  whole corpus when `truncated` is true, and must not read a 400 on a push as "your body was too big" —
  the byte bound answers 413 for that.
- **TLS on the DATABASE leg: lever guarantees no TLS of its own, and `prod` now refuses a leg it
  cannot verify — but total sync made the plaintext half of that guarantee load-bearing.** These
  six routes move ciphertext, so what crosses that pool is unreadable to anyone holding it — but the
  ciphertext is not nothing, and a record's metadata (its id, its version, its size, when it moved)
  is plaintext in that pool, and so is `users.email`, which is plaintext at rest AND in transit.
  `internal/store` passes `LEVER_DATABASE_URL` straight to `pgxpool.ParseConfig`, so lever sets no
  `sslmode`, enforces none and defaults none — the posture is whatever the operator's URL says. What
  changed is that the posture is now **checked**: under `LEVER_ENV=prod`, `checkDatabaseTLS`
  (`internal/config/config_dbtls.go`, wired into `config_load.go`'s tail beside the prod-exposure
  guard) refuses a boot whose `LEVER_DATABASE_URL` names no posture lever can verify. The accepted
  postures are `verify-ca` and `verify-full`; `disable`, `allow`, `prefer` and `require` are refused,
  and so is an *absent* `sslmode`, because absent is not plaintext — it is pgx's `prefer`, unverified
  TLS **with a plaintext fallback** (`pgconn/config.go:937-940`, `:1092-1094`). The decision, the
  three limits and the CA story are ADR **0013**
  (`docs/decisions/0013-database-leg-tls-and-the-prod-refusal.md`); the three ways out are
  [`docs/deployment.md`](deployment.md) §3, which is the operator's page. The examples in this tree
  state the shape rather than one
  number: **every example that *states* `sslmode` states `disable`**, and the operator-facing ones
  that state nothing (`.env.example`, `Makefile`, `README.md`) are dev/CI values labelled as such —
  absent means `prefer`, which is weaker than `disable`. ADR 0006 named this as a property of
  the whole database leg rather than of settings sync, and total sync does not close it — it makes
  the plaintext half worse to leave open. See ADR 0007's "Two corrections to the design".

### Not a guarantee: the Control surface (sections 16 to 22)

- **Nothing in this file is evidence that a Target RAN anything.** Every status on sections 16 to 21
  is a statement about lever's own half: a `200` means the frame reached the Target's stream, a `202`
  means it was recorded and no stream was open to take it, and a `409` means the Target held no live
  lease at all — which is a weaker fact than "not reading", because a Target can hold a live lease and
  still have a full stream queue.
  **An unacknowledged command is UNKNOWN, not failed** (R4), and `result_code` is empty until
  something reports an outcome — which nothing in this tree does today. A Controller that reads a `200`
  as "it worked" is reading the wire for a fact the wire does not carry.
- **Revocation of a HELD stream is BOUNDED, not immediate.** A device revoked while a control session
  is open keeps that session until the next re-check tick — **up to one re-check interval, 30 s by
  default, worst case plus the cost of one point query** — while a revocation takes effect
  **immediately on every ordinary request**, because verification is a fresh read with no positive
  cache anywhere in the tree. ADR 0012 is the record, it amends ADR 0002's wording rather than
  contradicting it, and the three mechanisms that would have made the bound zero are rejected there
  with their citations. Do not read `401` as a promise about held connections.
- **Presence is evidence, and absence proves nothing.** A Target missing from
  `GET /v1/control/targets` is one with no evidence in the last lease window — 45 s by default, or
  whatever `LEVER_PRESENCE_TTL` sets — not one lever has proved gone; its process may have died, its
  network may have gone, or its battery may have run out, and the three
  are indistinguishable by design. **Reachable means "there is recent evidence", never "proof of
  absence"** — `CONTEXT.md`'s **Presence lease** entry is the definition and `internal/presence`'s
  header is the argument. Nothing on this surface reports a connected flag or a timestamp of the last
  beat, and neither may be added without re-deriving that decision.
- **The stream's five event names are a vocabulary and three of them are unwritten today.** Only
  `command` and `revoked` are written by any code in this tree (section 16), so a Controller that
  waits for `lease`, `event` or `decision-request` is waiting for a frame nothing sends. They are
  declared because **a vocabulary cannot be widened later for free**, and the count of five is the
  count ADR 0012 records rather than a claim about traffic.
- **The control command limiter is wired by the composition root.** `cmd/lever`'s `buildApp` builds
  one limiter from `LEVER_CONTROL_COMMAND_BURST` and `LEVER_CONTROL_COMMAND_WINDOW`, passes it to
  `buildControlDeps` for `ControlDeps.Rate`, and stores the same value for `run()` to hand to the
  background sweeper. The default pair is burst 10 over a one-minute window; a non-positive burst
  disables the limiter for a hand-built `Config`, while `config.Load` refuses a negative burst and
  a non-positive window. Step (3)'s 429-with-`Retry-After` row in section 20's table is therefore a
  live production path, not only a handler-level test arm. Step (0)'s separate bound of 32
  recorded-but-undelivered commands per controller remains a package constant.
- **A dropped connection is a deny, and the cost of that rule is on the Controller.** lever departs
  from the durable-first precedent on purpose and says so: **a Controller whose connection blinks
  after answering has answered NOTHING and must answer again**, because R4 makes a command
  at-most-once and lever will not silently replay an answer on the Controller's behalf. The `revoked`
  frame exists so the Controller can tell that happened; it is not a promise of retry.
- **The audit trail cannot say what was approved, and that trade is stated rather than hidden.** The
  ledger holds ids, ordering, provenance, a verb from a closed vocabulary and a normalised outcome
  code, and it holds no prompt text, no tool argument and no command output — so it cannot answer
  "did the attacker get to run `rm -rf`?". ADR 0012 accepts the cost, because the alternative is a log
  as sensitive as the transcript and lever's E2EE posture does not survive a plaintext command log.
  There is **no retention policy and no sweeper** on `control_commands` either, so the table grows
  until its cascade fires.
- **The capability ladder is available only while connected, and that is the design rather than a
  limitation to work around.** There is no queued-command table behind these routes, no scheduling,
  and no way to leave work for a Target that is not reading — a command to a Target with no recent
  beat is a **409**, and the recovery is a beat and a retry rather than a spool. Authority expires
  with the connection rather than being revoked from a store.

## Where each fact is proved

| Fact | Proof |
| --- | --- |
| The claim status taxonomy and its four store sentinels | `internal/server/handlers_pairing.go`, `internal/server/handlers_pairing_test.go` |
| The claim attempt budget and its 429 | `internal/server/claim_budget.go`, `internal/server/claim_budget_test.go` |
| The device routes' five-key body and the absent keys | `internal/server/handlers_devices.go`, `TestCurrentDeviceCarriesExactlyFiveKeys` |
| The 204 with no body | `internal/server/respond.go` (the 204 arm), `cmd/lever/devices_test.go` end to end |
| The settings key sets, headers and the conditional GET | `internal/server/handlers_settings.go`, `internal/server/handlers_settings_test.go` |
| 428 / 400 / 413 request validation | `internal/server/settings_put_validation_test.go` |
| Canonicalisation before the seal | `internal/server/settings_service.go`, `internal/server/settings_canonical_test.go`, `cmd/lever/settings_e2e_test.go` |
| The flat registration and the trailing-slash 404 | `internal/server/routes.go` (`routeSettings`), `internal/server/settings_routing_test.go` |
| The one scope key covering both verbs — the KEY half is what this row proves, and `TestEveryProtectedRouteHasADeclaredScope` does pin the key; the VALUE half is ADR 0014's, and `TestResolverResolvesEachProtectedRoute` is what pins the value (`/v1/settings` asserts `{auth.ScopeDevice}`) | `internal/server/scope_resolver.go` (`routeScopes`), `TestEveryProtectedRouteHasADeclaredScope` (the key), `TestResolverResolvesEachProtectedRoute` (the value), `docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md` |
| The 403 for an unowned device | `internal/server/handlers_settings.go`, `internal/server/settings_failure_test.go` |
| Tenant isolation | `TestSettingsIsScopedToTheAuthenticatedDevice`, `TestSettingsDevicesOfDifferentUsersReachTheStoreAsDifferentOwners` |
| The leak sweep over all sixteen cases and the ten statuses they answer | `internal/server/settings_log_test.go` |
| The document's shape and the version's meaning | `internal/store/migrations/0006_settings_sync.sql`, `internal/store/store_settings.go` |
| The design, its rejected options and its two corrections | `docs/decisions/0006-settings-sync.md` |
| **The eight sync routes' handlers, their degrade order and their fixed messages** | `internal/server/handlers_sync.go`, `internal/server/handlers_sync_vault.go`, `internal/server/handlers_sync_vault_key.go`, `internal/server/handlers_sync_snapshots.go`, `internal/server/sync_service.go` (the `SyncStore` seam, and the absence of a cipher field in it) |
| The sync group's flat registration, its own throttle, the key-delivery and snapshot groups' `no-store → throttle → device auth → handler` order, and the root-level path-scoped no-store backstops | `internal/server/routes.go` (`routeSync`, `buildRouter`), `internal/server/handlers_sync_vault_key.go` (`vaultKeyNoStoreMiddleware`, `vaultKeyPathNoStoreMiddleware`), `internal/server/handlers_sync_snapshots.go` (`snapshotNoStoreMiddleware`, `snapshotPathNoStoreMiddleware`), `internal/server/scope_resolver.go` |
| The six `/v1/sync*` scope keys, that each names a TWO-MEMBER set, and that no route was narrowed | `internal/server/scope_resolver.go` (`routeScopes`' six entries), `internal/server/scope_resolver_test.go` (`TestResolverResolvesEachProtectedRoute` — **the test that asserts a VALUE**: all six `POST`/`GET`/`PUT` sync rows against `auth.ScopeSet{auth.ScopeDevice, auth.ScopeSync}`. ⚠️ `TestEveryProtectedRouteHasADeclaredScope`'s pinned route list proves PRESENCE only — that a key exists — so it is not proof of a value and is not cited for one), `internal/server/scope_widening_test.go` (`TestASyncOnlyDeviceIsAdmittedByEverySyncRoute` and `TestASyncOnlyDeviceIsRefusedByANonSyncRoute` — the admitted/refused pair, which is what "widened and not narrowed" means observably), `internal/auth/service.go` (`MintPairingCode`'s THREE parameters after `ctx`, with `scope` last), `internal/auth/scope.go` (`ScopeSync`), `internal/store/migrations/0011_pairing_code_scope.sql`, `docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md` |
| The push's 4 MiB bound, its 413 and its 400 taxonomy | `TestPushOversizedBodyIs413`, `TestPushRejectsAMalformedBody`, `TestPushReturnsTheAllocatedVersions` |
| The push's 4,096-record bound, that crossing it is a **400 and not a 413**, and that exactly 4,096 is accepted | `TestPushWithMoreRecordsThanTheBoundIs400`, `internal/server/handlers_sync.go` (`maxSyncRecordsPerPush`, the statement-count reason it exists) |
| The pull's two clamp ranges — the cursor `[0, 8388608]` and the byte bound `[1, 8388608]` — and that an out-of-range value is clamped rather than refused | `TestPullClampsAnOverLargeCursor`, `TestPullClampsAnOverLargeLimitBytes`, `internal/server/sync_pull_clamps.go` (the two floors and why they differ) |
| The cursor's floor is `0` and not `1`, so a client that pre-clamps to `1` cannot hide the record at version 1 | `TestPullCursorFloorIsNotTheLimitBytesFloor` (both floors asserted separately in one request), `TestSyncAllocationStartsAtVersionOne` (a first push allocates version 1) |
| The pull's 400 for a non-integer parameter, and that the value is never echoed | `TestPullRefusesANonIntegerCursor` |
| `next_cursor` is the last version RETURNED, never past the page | `TestPullTruncatesAtTheByteBound` |
| `next_cursor` on a ZERO-record page is the cursor the caller was given, so an echoing client never rewinds to 0 and re-pulls its corpus | `TestKeysetPullOrdersStrictlyIncreasingVersions` (the past-the-end pull, against a real server) |
| The pull is keyset and the word "offset" appears nowhere in the store | `TestSyncPullIsKeysetAndNeverOffset`, `pullSyncRecordsSQL` |
| The manifest selects no payload column, on both sides | `TestSyncManifestSelectsNoPayloadColumn` (the statement), `TestManifestNeverCarriesThePayload` (the response type) |
| The manifest's 5,000-row cap, and that `truncated` is answered by a one-row over-read rather than guessed from a full page | `TestSyncManifestIsBoundedAtTheDocumentedCap` (the cap, the over-read and the derivation), `TestManifestReportsTruncation` (the key in both directions) |
| `total_size` is the sum of the records CARRIED and not of the corpus | `internal/server/handlers_sync.go` (`syncManifestResponse.TotalSize`), `internal/server/sync_manifest_test.go`'s header |
| The 503 for a nil collaborator on all eight routes, before any body is read | `TestNilSyncCollaboratorIs503` |
| The PBKDF2 round count is MEASURED rather than picked, and the constant cannot drift from the record | `internal/sync/vault.go` (`PBKDF2Iterations`, `DeriveWithDefault`), `BenchmarkDeriveVaultKey` (the cost table), `TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount`, and ADR 0007's "The PBKDF2 cost parameter is measured" |
| The 401 gate ahead of the handler on the sync routes | `TestUnauthenticatedRequestCannotPush`, `TestSyncRoutesAreMountedAndAnswer401WithoutACredential` |
| A store failure after authentication is 500 and never 401 | `TestStoreFailureIs500AndNever401` |
| The owner comes from the device's row and not from a body field | `TestAPushingDeviceCannotNameAnotherUsersRecords` |
| The vault GET's four-key body and that the wrapped key never appears | `TestVaultGetNeverReturnsTheWrappedKey`, `TestVaultKeyRowHasNoWrappedKeyField`, `TestVaultKeyReadSelectsTheDerivationInputsAndNotTheWrappedKey` |
| The vault-key delivery route's exact five-key hit/miss bodies, owner derivation, and `no-store` on every response | `internal/server/handlers_sync_vault_key.go`, `internal/server/handlers_sync_vault_key_test.go` (`TestGetVaultKeyDeliversTheBundle`, `TestGetVaultKeyMissIs200Not404`, `TestVaultKeyNoStoreOnEveryMiddlewareArm`, `TestVaultKeyThrottler429CarriesNoStoreScratch` — scratch router, labelled as such, `TestVaultKeyProductionChainCoversMiddlewareArms` — production router proves the middleware order, `TestVaultKeyPathNoStoreOnWrongMethodAndFallback` — production router proves the path-level contract on wrong-method 405) |
| The atomic wrapped-key/KDF bundle read | `internal/store/store_sync_vault.go` (`VaultKeyBundle`, `selectVaultKeyBundleSQL`, `ReadVaultKeyBundle`), `internal/server/sync_service.go` (`SyncService.VaultKeyBundle`) |
| The vault GET's miss is 200 with the inputs zeroed, not a 404 | `TestVaultGetWithoutAKeyIsFalseNotNullFound` |
| The vault PUT's 204, its decoded key and verbatim `kdf_params` | `TestVaultPutStoresTheDecodedKeyAndAnswers204` |
| The vault PUT requires the salt, and refuses a `kdf_version` outside `[1,32767]` | `TestVaultPutRequiresTheSalt`, `TestVaultPutDefaultsAnAbsentKDFVersionToOne`, `TestVaultPutRefusesAKDFVersionAboveTheColumn`, `TestVaultPutRejectsAMalformedKey` |
| The salt is never named in an error | `TestVaultKeySaltIsNeverNamedInAnError` |
| The blob layout `nonce(12) ‖ ciphertext ‖ tag(16)` and the PBKDF2 derivation | `internal/sync/vault.go`, `TestSealOpenRoundTrip`, `TestDeriveVaultKeyIsDeterministicForOneSalt`, `TestNothingPlaintextReachesTheLogs` |
| The records schema: the monotonic-not-contiguous version rule, the allocating upsert, and no `kind`/`nonce` columns | `internal/store/migrations/0007_total_sync.sql` §2, §3, §4, §9, §10; `TestSyncAllocationIsAnUpsert`, `TestSyncUpsertRecordTakesTheVersionFromTheAllocation`, `TestSyncStatementsOwnTheirUser`, `TestSyncNoStatementLocks` |
| The sync statements reject a disconnected store and keep their shapes | `TestSyncMethodsRejectADisconnectedStore`, `TestSyncMethodShapesArePinned`, `TestVaultKeyMethodsRejectADisconnectedStore`, `TestVaultKeyMethodShapesArePinned` |
| The end-to-end push/pull round trip, and the routes being MOUNTED at all | `cmd/lever/sync_e2e_test.go` (`//go:build integration`; `TestSyncPushPullRoundTripEndToEnd`, `TestSyncRoutesAreMountedAndAnswer401WithoutACredential`) |
| The design, its rejected options, and the two verdicts this file quotes (the byte bound's reason, and server-side search under E2EE) | `docs/research/total-sync-design.md`, `docs/decisions/0007-total-sync-e2ee.md` |
| The two notification routes' status taxonomy, and that the device's input reaches neither the subject nor the body | `internal/server/handlers_notifications.go`, `internal/server/handlers_notifications_test.go` (`TestNotificationSendsExactlyOneMessageOnTheSynchronousPath`, `TestNotificationBodyErrorsAre400WithOneMessage`, `TestNotificationDeviceInputReachesNeitherTheSubjectNorTheBody`) — the probe's own contract moved out of that file into `notifications_probe_test.go` in the split, the two failure arms into `notifications_failure_test.go`, the COMPOSITION into `notifications_queue_test.go`'s synchronous-fallback case when the queue landed, because a queued row carries a KIND and no message, and the WORDING into `internal/notify/prose_test.go`, which is the only test that spells the two fixed pairs out as literals — the server-side case compares against `notify.Prose{}.Prose(kind)` and so cannot catch a rewording |
| **A recipient MISS answers 204 and the notifier is NEVER called** | `TestRecipientMissAnswers204AndNeverCallsTheNotifier`, over the recording double in `internal/server/notifications_fake_test.go` |
| **A queue turns the acceptance into a 202 with a `null` body, and the notifier is NOT called on that path** | `TestNotificationWithAQueueAnswers202WithANullBodyAndNeverSends`, `TestNotificationWithAQueueStillAnswers204OnAMiss`, `TestNotificationWithNoQueueFallsBackToTheSynchronousSendAnd204`, `TestNotificationWithAFailingQueueIs502` and `TestTheProbeKeeps204AndKeepsSendingSynchronously` (`internal/server/notifications_queue_test.go`), over the `fakeQueueEnqueuer` double in `notifications_fake_test.go` |
| The queue's schema, its store methods and the claim's `FOR UPDATE SKIP LOCKED` shape | `internal/store/migrations/0009_notification_queue.sql`, `internal/store/migrations/0014_notification_queue_recovery_attempts.sql`, `docs/decisions/0018-notification-queue-recovery-accounting.md`, `internal/store/store_notify_queue.go` (the claim, the requeue, the lease refresh, the send authorization and the infrastructure reschedule) and `store_notify_queue_rows.go` (the row, the enqueue, complete, park, purge), `TestReadNotificationQueueMigration` and `TestNotificationQueueMigrationIsDiscovered` (`internal/store/migrations/migrations_queue_test.go`), `TestClaimNotificationsSQLIsACTEWithSkipLockedOverBothWorkableArms` and `TestOnlyTheClaimCarriesSkipLocked` (`internal/store/store_notify_queue_test.go`), the recovery and logging proofs in `internal/notify/queue_infrastructure_test.go` and `queue_loop_test.go`, and the row-level claims in `store_notify_queue_integration_test.go` and `store_notify_queue_retry_test.go` (`//go:build integration`) — the latter being the end-to-end retry proof: a row is claimed, rescheduled, and claimed a SECOND time at `attempts = 2` |
| The delivery guarantee flipping from zero-duplicates to at-least-once, and the two `CONTEXT.md` properties it amends | `docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md`, which quotes `internal/notify/retry.go`'s owner decision verbatim before reversing it, and `docs/decisions/0008-users-email-and-the-oidc-email-scope.md`'s `## Addendum` |
| The 413 carries a body, which is what a nil-w `MaxBytesReader` buys | `TestNotificationOverTheBoundIs413WithABody` (`handlers_notifications_test.go`), `TestNotificationProbeOverTheBoundIs413` (`notifications_probe_test.go`, which mirrors the bound rather than re-argues it) |
| 502 means "the configured notifier errored", and the body leaks neither the transport's text nor the address | `TestNotificationTransportFailureIs502` (`notifications_failure_test.go`) |
| A store failure behind the lookup is 500 and never 502 | `TestNotificationStoreFailureIs500AndNever502` (`notifications_failure_test.go`, which also owns the 503 arm for `store.ErrDisabled`) |
| No address reaches the journal on either route, and the failure log carries a TYPE rather than text | `internal/server/notifications_log_test.go` (`errLogNotifyFailed` is the boundary) |
| The recipient lookup's two predicates, and why `AND email_verified` alone is not enough | `internal/store/store_users.go` (`notifyAddressSQL`), `TestNotifyAddressSQLShape`, and `TestNotifyAddressGatesOnVerificationAndOnANullValue` (`//go:build integration`) |
| The two routes are registered behind `RequireDeviceToken` with `{auth.ScopeDevice}` and nothing narrower | `internal/server/scope_resolver.go`, `TestResolverResolvesEachProtectedRoute`, `TestEveryProtectedRouteHasADeclaredScope` |
| The tree's last 501 is gone | `grep -rn StatusNotImplemented --include='*.go' . \| grep -v _test.go` returns nothing; the record is `internal/server/handlers_seams.go` |
| The routes are MOUNTED in the real composition root and answer **401** without a credential (they prove MOUNTED and the 401, and NOT the notifier) | `cmd/lever/notifications_e2e_test.go` (`//go:build integration`; `TestNotificationRoutesAreMountedAndAnswer401WithoutACredential`) |
| The recipient chain end to end over real rows, and that the notifier in that run IS the LOG notifier (no SMTP host is injected) | `cmd/lever/notifications_e2e_test.go` (`//go:build integration`; `TestNotificationsEndToEndThroughTheCompositionRoot`) |
| With no Postgres and no SMTP the server BOOTS, the DEFAULT notifier is the log one and accepts a send rather than reporting `ErrNotConfigured` | `cmd/lever/notifications_e2e_test.go` (`//go:build integration`; `TestNotificationWithNoDatabaseAndNoSMTPAnswersThroughTheLogNotifier`) — the PROBE, `POST /v1/notifications/test`, is the route that answers through the log notifier on that deployment; the real `POST /v1/notifications` answers **503** there, because `Deps.NotifierAddress` is nil |

**The three `cmd/lever/sync_e2e_test.go` tests are gated behind a build tag and are NOT part of a
plain run.** That file carries `//go:build integration`, so its push/pull round trip, its vault round
trip and its "the routes are MOUNTED" test only run under `go test -tags integration ./cmd/lever/`
with `LEVER_DATABASE_URL` set, and they skip otherwise. Every other proof named in this table runs
under the plain `go test ./...`.

**The three `cmd/lever/notifications_e2e_test.go` proofs are gated behind the same tag, and none of
them says more than it proves.** That file carries `//go:build integration`, so the recipient round
trip and the mounted-and-401 proof need `LEVER_DATABASE_URL` and skip without it; the boot property
needs none, but it lives in that file because `buildApp` is what decides both the store and the
notifier and only the composition root can be asked. Every other proof named in this table runs
under the plain `go test ./...`.

**And what each of the three asserts is worth naming, because the boot property is the one a reader
over-reads.** `TestNotificationsEndToEndThroughTheCompositionRoot` proves the recipient chain end to
end (a claimed device token through `buildApp` to a notifier, with a verified owner's row answering 204
and an unverified owner's answering 204 with nothing submitted — the status is not the assertion, the
resolved recipient is).
`TestNotificationRoutesAreMountedAndAnswer401WithoutACredential` proves the two routes are MOUNTED and
answer 401 without a credential — it asserts nothing about the notifier. And
`TestNotificationWithNoDatabaseAndNoSMTPAnswersThroughTheLogNotifier` proves the no-Postgres/no-SMTP
**boot** property: `buildApp` returns over a disconnected store, `Deps.Notifier` and `Server.Notifier()`
are non-nil, and `app.notifier.Send` succeeds and is not `ErrNotConfigured`. **It does NOT prove the
real route answers through the log notifier, and in that exact deployment it cannot**: the same test
asserts `Deps.NotifierAddress` IS NIL, and a nil address collaborator makes `POST /v1/notifications`
answer **503** as its first statement (section 14's own 503 row). What answers through the log notifier
there is the PROBE — `POST /v1/notifications/test`, whose handler needs no collaborator beyond the
notifier, which is section 15's "the handler has no 503 of its own". Everything else about
these two routes — every status in sections 14 and 15, the fixed prose, the miss's `len(sent) == 0`,
the 413's deliverable body, the 502 and the leak sweep — is proved in the plain run by
`internal/server/handlers_notifications_test.go` (the success and client-error halves),
`notifications_failure_test.go` (the 500/502/503 arms), `notifications_probe_test.go` (the operator
probe's contract), `notifications_log_test.go` and
`notifications_fake_test.go`, because a status taxonomy does not need a database to be tested and a
fake notifier records what a log notifier cannot. The three gated tests are the WIRING proofs, not the
contract proofs.

**And the control surface's proofs are the plain run's, with one exception worth naming.** Every
status, header and message in sections 16 to 21 is proved in `internal/server`'s own tests —
`handlers_control_stream_test.go`, `handlers_control_presence_test.go`,
`handlers_control_commands_test.go`, `control_commands_bound_test.go` and `control_wire_test.go` —
over the doubles in `control_fake_test.go` and `control_harness_test.go`, and none of them needs a
database. The two exceptions are the ledger's own SQL, which is integration-gated
(`internal/store/migrations/0010_control_commands_integration_test.go`), and the website's answer
route, which is proved in `internal/web/handlers_control_decisions_test.go` and is **not** part of
this file's contract (section 22). `TestControlCommandOverRateIsA429CarryingRetryAfter` reads
`Retry-After` off `rec.Result().Header` rather than off the recorder's code, which is the mistake
`respondRetryAfter`'s doc exists to prevent. The production composition root also builds and shares
that limiter through `ControlDeps.Rate` and the background sweeper; this handler test proves the
route's refusal arm, while `cmd/lever`'s wiring tests prove the shared-limiter construction.

| The seven control routes' registrations and their flat patterns, and the seven current scope values | `internal/server/routes.go` (`routeControl`), `internal/server/scope_resolver.go` (`routeScopes` — the source for the current values, which remain `{auth.ScopeDevice}` and are NOT widened by ADR 0014), `internal/server/scope_resolver_test.go` (`TestEveryProtectedRouteHasADeclaredScope`'s pinned list — **twenty-one** method+path rows, the claim route being unauthenticated — for PRESENCE, and `TestUndeclaredRouteScopeTableHasNoWebEntries`) |
| **The closed event vocabulary (five names) and that only `command` and `revoked` are written** | `internal/server/control_wire.go`, `TestControlEventNamesAreTheClosedSet`, and the two `writeSSE` call sites in `internal/server/handlers_control_stream.go` |
| **The command verbs (five) and the decision enum (two, with no `option_id`)** | `internal/server/control_wire.go` (`validCommandVerbs`, `Decision`, `DecisionAllow`, `DecisionReject`), `TestDecisionEnumHasExactlyTwoMembers`, `TestCommandVerbVocabularyIsTheFiveTheLedgerNames`, and `TestControlVocabularyHasNoPolicyWriteField` — R1 as an executable rule |
| The stream's four headers, its flush, and that it is never gzipped | `TestControlStreamSetsTheSSEHeadersAndFlushes`, `TestControlStreamIsNotGzippedForAClientThatAsksForIt`, `writeStreamHeaders` |
| **Revocation of a held stream is bounded within one re-check interval, and an un-performable re-check closes it too** | `docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md` (Decision 2 and the fail-closed rule), `ControlDeps.Auth.RecheckTarget`, `TestControlStreamClosesWhenTheTargetIsRevoked`, `TestControlStreamClosesWhenTheRecheckCannotBePerformed` |
| **`Shutdown` does NOT end a held stream, measured rather than assumed** | `docs/decisions/0012-…md`'s shutdown measurement, recorded in `handlers_control_stream.go`'s header ("It does not rely on shutdown") |
| **The per-write deadline extension, and why `WriteTimeout` is an absolute deadline armed once** | `controlWriteDeadline`, `extendWriteDeadline`, and the measurement in `handlers_control_stream.go`'s header (30 beats over 9 s under a 1 s server `WriteTimeout`) |
| **The key is recorded BEFORE the stream write, which is R4's whole mechanism** | `TestControlCommandRecordsTheKeyBeforeTheStreamWrite`, `internal/store/store_control.go` (`RecordCommand`), `internal/store/migrations/0010_control_commands.sql` §2 |
| **A command to a non-live Target is a 409 and not a queue entry** | `TestControlCommandToANonLiveTargetIsA409AndNotAQueueEntry`, step (2) of `handleControlCommand` |
| "Not yours" and "not found" are ONE answer | `TestControlCommandToAnotherUsersTargetIsTheSameAnswerAsAMissingOne`, `controlNotYoursMessage` |
| Same key with identical content is a replay; same key with different content is a **409** | `TestControlCommandRepeatsTheSameKeyOnceAndRecordsItOnce`, `TestControlCommandRepeatsTheSameKeyWithADifferentVerbIsRefused`, `store.ErrCommandConflict` |
| The 429 carries `Retry-After` read off the RESPONSE, and the ledger holds no row | `TestControlCommandOverRateIsA429CarryingRetryAfter` (`rec.Result().Header`), `respondRetryAfter`'s own doc; `cmd/lever` builds the production limiter from `LEVER_CONTROL_COMMAND_BURST` and `LEVER_CONTROL_COMMAND_WINDOW` and shares it with the sweeper |
| No stream open is a **202** with the key still recorded; a failed write is a **502** and not a 202 | `TestControlCommandWithNoStreamIsA202AndTheKeyStaysRecorded`, `TestControlCommandToAnUnreadableStreamIsA502AndNotA202` |
| The outstanding-command bound is 32 per CONTROLLER and is not an outbox | `internal/server/control_commands_bound.go`, `TestControlCommandBoundRefusesAnUnacknowledgedBacklog`, `TestControlCommandIsSafeUnderConcurrentDispatch` |
| A body that could carry a payload is refused | `TestControlCommandRefusesABodyThatCouldCarryAPayload`, `maxControlBodyBytes` = 512, `decodeControlBody`'s `DisallowUnknownFields` |
| The lease's writer rule: no device id in the body, and the beat cannot be re-pointed | `controlBeatRequest`, `TestControlBeatForAnotherUsersDeviceDoesNotCreateALease`, `TestControlBeatStoresTheWillVerbatimAndRefusesAnythingElse` |
| The Last Will's closed three-member vocabulary, and that a fourth word is refused | `controlWillIsVocabulary`, `TestControlBeatStoresTheWillVerbatimAndRefusesAnythingElse`, `TestControlBeatRefusesABodyWithNoWill` |
| The relist is the primitive and the stream is ADDITIVE over it, never a replacement | `TestControlTargetsIsTheRelistAndTheStreamIsAdditiveOverIt`, ADR 0006 Decision 10 as amended by ADR 0012 Decision 1 |
| The relist's `truncated` comes from a +1 read, and its `limit` clamps down but refuses a non-positive value | `controlTargetsLimit`, `TestControlTargetsRefusesANonPositiveLimit`, `TestControlTargetsReturnsOnlyLiveLeasesOwnedByTheCaller` |
| The audit read is metadata only and scoped to the caller's own owner | `TestControlRecentCommandsReturnsMetadataAndOnlyTheCallersOwn`, `handleControlRecentCommands` |
| The lease registry is a stdlib-only leaf with no `connected` field and no `last_seen_at` write | `internal/presence/presence.go`'s header, `internal/presence/memory.go`, `TestPresenceIsReachableOnlyWhileTheExpiryIsInTheFuture` (`internal/web`) |
| **`POST /v1/control/decisions` answers 403 on the device-token side, with and without a database** | `internal/server/handlers_control_decisions_denied.go`, `TestControlDecisionsIsForbiddenForADeviceToken` |
| **The route that ACCEPTS is `POST /control/decisions`, behind `RequireHumanSession`, and it is NOT under `/v1`** | `internal/web/routes.go` (`controlDecisionPath`), `internal/web/handlers_control_decisions.go`, `TestControlDecisionIsNotAPathUnderV1`, `TestControlDecisionUndeliveredIsAConflictAndNotAnApproval`, `TestControlDecisionRelayFailureIsABadGateway` |
| **The two paths are one rename apart and the shadow is silent** | both handlers' headers, `TestControlDecisionIsNotAPathUnderV1`, and `internal/web/render_test.go`'s route-count pin — chi does not panic on a duplicate method+pattern (MEASURED) |
| The five config keys and where each one lands | `internal/config/config_load.go`, `cmd/lever/presence_control_deps.go` (`buildControlDeps`), `README.md`'s variable table |
| **The lease TTL is the CONFIGURED one and not a constant** | `ControlDeps.controlPresenceTTL`, `TestControlBeatUsesTheConfiguredPresenceTTL` (a 5 m value reaches the registry), `TestControlBeatWithNoConfiguredPresenceTTLUsesFortyFiveSeconds` (an unset one is the documented 45 s), `TestBuildControlDepsIsZeroWithoutADatabase` (`cmd/lever`, the field is filled from config) |
| **The registry ticks at `LEVER_PRESENCE_SWEEP_INTERVAL`, and the package derives no period of its own** | `cmd/lever`'s `runPresenceSweepLoop`, `TestRunPresenceSweepLoopSweepsAtTheConfiguredInterval`, `internal/presence/deleted_sweeper.go` (what was removed and why) |
