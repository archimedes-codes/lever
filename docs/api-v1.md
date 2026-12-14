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
`TestCurrentDeviceCarriesExactlyThreeKeys` is the idiom, decoding a response into
`map[string]json.RawMessage` rather than a struct, because **a struct cannot notice a key it has no
field for**. Its settings siblings are `TestSettingsGetCarriesExactlyThreeKeys` and
`TestSettingsPutCarriesExactlyTwoKeys`.

**Scope.** Twelve method+path pairs across seven paths, all under `/v1`:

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
| 11 | `POST /v1/notifications` | device token | 202, 204, 400, 401, 403, 413, 500, 502, 503 |
| 12 | `POST /v1/notifications/test` | device token | 204, 400, 401, 413, 502, 503 |

Rows 6 to 10 are **total sync** (ADR 0007): the records move SEALED CIPHERTEXT lever never opens, so
these five routes are the only ones in this file that hold no key, hold no cipher and answer no 404.
A nil `Deps.Sync` is the only 503 cause among them — no database, and no master key, because there is
nothing to have a master key for.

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
file that promises twelve routes and tabulates ten, so sections 11 and 12 below carry them with the
same per-route status tables every other row has. `POST /v1/notifications/test` is a SEPARATE ROW
from `POST /v1/notifications` and not a footnote on it: the two take different request bodies, and
the probe's answers are missing two statuses the real route can produce (403 and 500, both of which
exist only because the real route resolves an owner).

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

**`502 Bad Gateway` is the API's only answer for "the configured notifier returned an error", and it
appears on exactly one pair of routes.** It is a NEW member of this API's status set: before the
notifications card `grep -rn StatusBadGateway` returned zero hits across Go and Markdown, and it does
not contradict the rule above, because 502 *is* distinguished by status alone. What it means is narrow
and worth stating, because a 502 is easy to over-read: the notification channel was configured, `Send`
returned an error, **nothing was sent**, and a retry is therefore safe. It never means "our database
is down" (that is 500) and never means "your credential is fine but lever is broken" (that is 503).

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

**One scope covers every protected route, including all five `/v1/sync` leaves.** The requirement
table in `internal/server/scope_resolver.go` carries an entry for every one of the three
`/v1/sync*` patterns — `/v1/sync/records`, `/v1/sync/manifest`, `/v1/sync/vault` — and every entry,
including those three, is exactly **`{auth.ScopeDevice}`**. That is the same scope every other `/v1`
route carries, and it is the honest state rather than a shortcut: **a narrower scope cannot be
issued**, because the mint path has no way to express one — `PairingService.MintPairingCode` takes
`(ctx, userID, deviceName)` and no scope parameter, and `store_pairing.go` hard-codes
`defaultDeviceScope` (`"lever:device"`) into the INSERT, with 0005 pinning the column
`DEFAULT 'lever:device'`. So declaring a `lever:sync` (or `devices:read`, or `notifications:write`)
requirement on any route would **403 every device in existence** — a live lockout that the
middleware's own tests cannot see, because those hand back a scope. Do not "finish the job" by
splitting the table into narrower values: widening the CLAIM (a scope parameter on `MintPairingCode`
and a column on the pairing-codes table) is what puts anything but `lever:device` into a
`Device.Scope` for the table to name, and that is a filed follow-up card. Until it lands the table has
exactly one value to offer. There is **no `lever:sync` scope anywhere in this tree** — not in the
enum, not in the table, not in a migration — and a document or client that names one is describing
something that does not exist.

**The five sync routes are the fourth protected group.** `routeSync` in `internal/server/routes.go`
mounts `ThrottleBacklog` and `requireDeviceToken` on its own `r.Group`, so it has its own 256-in-flight
/ 128-deep / 5 s concurrency throttle and **no** per-address attempt budget (the budget exists for
`POST /v1/pairing/claim`, the one route an unauthenticated client can reach). Its five leaves are
registered FLAT, for the reason **the flat-path rule** above gives: a nested `r.Route("/v1/sync")`
would make `chi.Walk` report `"/v1/sync/records/"`, which is not a `routeScopes` key, and the leaf
would answer 503 to every caller. Five handlers need three keys and that is the pattern-keyed table's
documented semantics, not an oversight — `POST` and `GET /v1/sync/records` share one key, and `GET`
and `PUT /v1/sync/vault` share one, exactly as the two `/v1/settings` verbs do.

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
construction — nothing to authorise, no ownership check, no 403 to emit.

**Request.** No body and no parameters. `Authorization: Bearer <token>` is the whole request.

**Response — exactly three keys**, asserted by `TestCurrentDeviceCarriesExactlyThreeKeys`, which also
asserts `revoked_at` and `id` are ABSENT by name:

```json
{"name":"my laptop","created_at":"2026-12-14T01:52:00Z","last_used_at":"2026-12-14T02:10:31Z"}
```

`last_used_at` is `null` when the device has never been seen since lever started recording it, and it
is a **visibility** signal only — a client must not read it as an enforcement deadline, because
nothing in lever retires a device for an old value. `revoked_at` is absent by decision rather than by
oversight: a device that reached this route is authenticated and therefore not revoked, so the field
could only ever be `null`, and a field that cannot carry information is worse than no field.

| Status | Body | When |
| --- | --- | --- |
| **200 OK** | the three keys above | The caller's own row. |
| **401 Unauthorized** | `{"error":"invalid token"}` | The credential is missing, malformed, unknown, or belongs to a revoked device. The message is fixed: a revoked token and a never-minted one are the same answer, and the 401 path's header is pinned unchanged by `TestUnauthorizedHeaderIsUnchangedByScope` (a bare `WWW-Authenticate: Bearer`, no attributes). |
| **500 Internal Server Error** | `{"error":"the device could not be read"}` | A driver failure or a cancelled context. Never a 401. |
| **503 Service Unavailable** | `{"error":"device management is unavailable: no database is configured"}` | No database, so `Deps.Devices` is nil. |

A 403 is NOT in this table and cannot be reached: the route is self-scoped, and the only 403 a device
token can get on any route is the middleware's `insufficient_scope`, which has no traffic because
every device holds `lever:device` and every route requires exactly that.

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
| **403 Forbidden** | `{"error":"the device has no user, so it cannot sync settings"}` | The device is authenticated and correctly scoped but has NO OWNER, so there is no document to read. This is the first 403 any handler in the tree emits (the middleware's `insufficient_scope` 403 has no traffic), it is constructed deliberately in tests, and the empty user id is never handed to the store — which is what keeps the 404 arm below from meaning two different things. |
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
| **503 Service Unavailable** | `{"error":"sync is unavailable: no database (LEVER_DATABASE_URL) is configured"}` | `Deps.Sync` is nil. **ONE cause, not two**: unlike the settings 503 this names no master key, because these routes hold ciphertext and need no key to name. Answered as the handler's FIRST statement, before any body is read, so a deployment with no database spends no work on parsing — `TestNilSyncCollaboratorIs503` drives all five routes. |

**There is no 404 on any of the five sync routes**, and no 412 or 428: a push creates, a pull answers
an empty page, the manifest answers an empty array and the vault GET answers `has_vault_key:false`, so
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

## 10. `PUT /v1/sync/vault`

The write: store this user's wrapped recovery key with the three derivation inputs that make it
openable. **The owner is `devices.user_id` of the authenticating device**, resolved from the device's
own row and never from the body — a body field naming a user is ignored, as on the other four.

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
router on all five routes, because `RequireDeviceToken` guarantees a device in the context on every
one. It earns its lines for `handlers_sync.go`'s stated reason: a handler that proceeded with a zero
`Device{}` would sync the EMPTY user id, a query that returns nothing, which would read as "you have
no records" for a caller whose corpus exists.

## 11. `POST /v1/notifications`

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
| **202 Accepted** | `null` (exactly four bytes) | **THE ROW WAS QUEUED FOR BACKGROUND DELIVERY, and "enqueued, not yet sent" moved OUT of the 204 and INTO here.** The address was resolved, the miss did not happen, and `store.PG.EnqueueNotification` wrote one row to `notification_queue` keyed on the OWNER — never on an address, which is resolved at DELIVERY instead. RFC 9110 §15.3.3 reserves 202 for work that has not completed, and that is precisely what this is: lever holds the intent and a worker sends it. **THE BODY IS `null` AND THAT IS A DECISION RATHER THAN AN ACCIDENT** — `respondJSON` marshals for every status except 204 and 304, so a 202 through it carries four bytes; there is no representation worth returning (no id is exposed and the row is internal), and inventing a body shape for the tree's FIRST 202 would be a new API contract in a card whose subject is delivery. A card that wants an id or a status endpoint adds that endpoint. **THE NOTIFIER IS NOT CALLED ON THIS PATH** — a notification both queued and sent would be delivered twice, and at-least-once does not licence a duplicate on the happy path. `TestNotificationWithAQueueAnswers202WithANullBodyAndNeverSends` pins all three: the status, the `null` body, and `len(enqueued) == 1` with `len(sent) == 0`. |
| **204 No Content** | *(empty, with lever's content type)* | **NOTHING WAS QUEUED**, by one of two routes and the two are indistinguishable on purpose: **(a) the owner has NO DELIVERABLE ADDRESS** — the notifier was never called, nothing was queued and nothing was sent; **(b) `Deps.NotificationQueue` is nil**, so the route fell back to the synchronous send it made before the queue landed and that send was accepted (RFC 5321 §6.1's handoff, not a delivery guarantee). **WHICH STATUS A CLIENT GETS IS ITSELF INFORMATION, and the only reading that stays true on both paths is "204 means nothing was queued"** — a queue must not turn "unaddressable" into a distinguishable answer, or a dead-letter row leaks which humans have no address. A miss is not a client error, distinguishing the four causes would reveal which humans have unverified addresses, and a 503 would make every default authentik deployment look broken. `TestRecipientMissAnswers204AndNeverCallsTheNotifier` and `TestNotificationWithAQueueStillAnswers204OnAMiss` pin (a) with a recording notifier and a recording queue whose whole purpose is `len(sent) == 0` AND `len(enqueued) == 0`. **(a) has FOUR causes, not three: no email value, an unverified one, no such user, or a lookup that answers `found == true` with an EMPTY address** — the fourth is what the `AND email IS NOT NULL` predicate makes unreachable in `store.PG` today, but the handler does not rely on that WHERE clause: `submitNotification` refuses an empty `to` itself and answers the same 204 on BOTH paths, with the notifier uncalled and the queue never written. **An empty `To` is never handed to the notifier to "let it fail" — the guard is the handler's own first statements, not a collaborator's contract**: relying on `Message.Validate` to reject it would answer 500 for a perfectly normal state, because a future implementation, or a test double, can answer found-with-no-address exactly as `store.PG`'s contract permits. |
| **400 Bad Request** | `{"error":"the request body must be a JSON object with \"kind\""}` | The body is absent, unparseable, not an object, carries a second JSON value, carries an UNKNOWN KEY (including `to`), or carries a `kind` that is missing, empty or not one of lever's two. ONE message for all of them, on the tree's stated rule — the client gets the fact, never the parse error's text — and on this route the collapse does real work: an unknown key IS a version skew, and naming the accepted keys would document lever's schema in an error body. |
| **401 Unauthorized** | `{"error":"invalid token"}` | Missing, malformed, unknown or revoked credential — answered by the middleware before this handler runs. The handler's own defensive 401 (`{"error":"a device token is required"}`) is unreachable through the router and is kept anyway, for `handlers_devices.go`'s stated reason. |
| **403 Forbidden** | `{"error":"the device has no user, so it cannot notify anyone"}` | The device is authenticated and correctly scoped but has NO OWNER, so there is no human to notify. 403 and not a 204-with-no-send, because "nothing to do" and "you cannot do this" are different facts for a device whose whole purpose is to notify; the empty owner id is never handed to the lookup. |
| **413 Payload Too Large** | `{"error":"the notification is too large"}` | The body crosses 512 bytes, recognised by `*http.MaxBytesError`. **The 413 carries a JSON body**, which is why `http.MaxBytesReader` is handed a NIL response writer: the writer argument ties the bound to the connection by asking it to CLOSE on overflow, and a closed connection would make this body undeliverable. The tree's two precedents disagree — `handlePairingClaim` passes its writer and answers 400 — and this route takes the SYNC precedent, because a body over the bound is a distinct client fact and folding it into a 400 hides a version skew behind a syntax error. |
| **500 Internal Server Error** | `{"error":"the notification could not be sent"}` | The ADDRESS LOOKUP failed — a driver failure or a cancelled context. **Never a 401** (which would blame the device for our outage) and **never a 502** (which asserts the notifier was reached and errored, and here nothing was ever composed). The log line carries the error's TYPE and not its text, because a driver error wraps the user id and a transport error can carry a relay host. |
| **502 Bad Gateway** | one of TWO fixed messages, and which one is the fact | **The same status now carries TWO different failures, and the bodies keep them apart.** **(a) THE SEND FAILED** — the notifier was configured, `Send` returned an error, nothing was sent and a retry is safe: `{"error":"the notification could not be delivered: the configured notification channel returned an error"}`. **(b) THE ENQUEUE FAILED** — `Deps.NotificationQueue` was wired, `EnqueueNotification` returned an error, **nothing was queued and nothing was sent**: `{"error":"the notification could not be queued: the queue returned an error"}`. Two constants rather than one reuse, because a body telling an operator their CHANNEL failed when the DATABASE did is the misleading answer, and the journal says so too — `notifications: send failed` and `notifications: enqueue failed` are two messages for the same reason. In both cases a retry is safe and the body carries no internal error text and no address; the log line carries the error's TYPE and none of its text, through the same `errLogNotifyFailed`. `TestNotificationWithAFailingQueueIs502` pins (b) and the two-constant split. 502 was a NEW status in this API before the queue — `grep -rn StatusBadGateway` returned zero hits tree-wide then — and it is used on exactly this one pair of routes. |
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

## 12. `POST /v1/notifications/test`

The operator probe: one message to an address the REQUEST names, sent synchronously, so it needs no
provisioned human and no verified `users` row. **Its body differs from section 11's on purpose, and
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
| **204 No Content** | *(empty, with lever's content type)* | The message was submitted to the configured notifier, which accepted it. **There is no miss arm here** — the probe has no owner to resolve, so it never consults the address lookup and cannot answer section 11's second 204. |
| **400 Bad Request** | `{"error":"the request body must be a JSON object with \"kind\""}` | The body is absent, unparseable, not an object, carries trailing data or an unknown key, carries a missing/invalid `kind`, or carries an EMPTY or absent `to`. One message for all of them, as on the real route. |
| **401 Unauthorized** | `{"error":"invalid token"}` | As on every protected route. |
| **413 Payload Too Large** | `{"error":"the notification is too large"}` | Over the bound, with a deliverable JSON body, by the same nil-w rule. |
| **502 Bad Gateway** | the same fixed message as section 11 | The notifier errored; nothing was sent and a retry is safe. |
| **503 Service Unavailable** | the middleware's, not the handler's | No verifier, or an undeclared route scope. **The handler has no 503 of its own**, because it needs no collaborator beyond the notifier — which is exactly why the probe works on a deployment whose address lookup is nil. |

**No 403, no 500 and no 202, and all three absences are the same fact.** The probe never reads a
device's owner and never touches the store, so the two statuses that exist only to describe "the owner
is missing" (403) and "the lookup failed" (500) cannot arise here — and **the queue's 202 cannot arise
either, because the probe has no owner to queue**: it takes its address from the body, and
`notification_queue.user_id` is `NOT NULL` with a foreign key to `users`, so a probe row could not be
written even if the route tried. The corollary is that the probe is the one notification path that is
NOT durable: it does not survive a restart, it is not retried, and a 502 from it means nothing was
queued either. The probe KEEPS 204 and KEEPS sending synchronously, on purpose:
probing is an operator asking "does this work *now*", which is the opposite of what a queue means.
That is why row 12 of the table at the top of this file lists SIX statuses and row 11 lists NINE — the
ninth being the 202 the real route gained when the queue landed, and the one this route will never
have.

## The version as the whole concurrency story

There is no merge, no field-level write, no idempotency key and no last-writer-wins:

- **The validator is the document's version, and it is the only one.** HTTP has a header for a
  document validator and none for a field validator, which is why every surveyed system offering
  per-key writes offers no token at all.
- **This whole story is `/v1/settings`'s.** The five total-sync routes do NOT share it: a sync push
  has no validator, no CAS and no 412, because N records are stored under an allocated version block
  and a re-push simply replaces the row it names. Sections 6 to 10 are a different concurrency model
  on a different table, and reading this section as covering them is the mistake to avoid.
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

### Not a guarantee: total sync (sections 6 to 10)

- **There is no search, and its absence is a decision.** ADR 0007 rejects server-side search under
  end-to-end encryption for v1, on Proton's measured verdict — *"servers would need to serve a lot of
  messages to all the users that search their inboxes at the same time, making the total workload
  prohibitive very quickly."* The two shipped answers to that hole, as ADR 0007 names them, are **a
  client-side index at Proton** and **no search at all at Atuin**. lever takes the second and answers
  none: there is no search route, no filter or query parameter on any of the five `/v1/sync` routes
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
  what the table holds is the corpus as it is now rather than every version ever pushed — but the
  overwrite leaves dead tuples behind and **`VACUUM FULL` reclaims nothing** (measured on PG 16.16:
  the heap returned to exactly its starting size after 20 rewrites of 1,000 rows). There is no GC, no
  retention sweep and no per-user quota anywhere in this contract, so a long-lived corpus grows a
  hole no status code in this file reports. It is a filed follow-up card (**#38**) and not an
  oversight of these five routes.
- **The scope these five routes require is the one every device already holds, and a narrower one
  does not exist.** Every `/v1/sync` leaf requires exactly `{auth.ScopeDevice}` (`lever:device`), for
  the reason the scope rule above gives: the mint path cannot express any other value —
  `PairingService.MintPairingCode` takes no scope parameter and `store_pairing.go` hard-codes
  `defaultDeviceScope` — so a `lever:sync` requirement would 403 every device in existence. A
  distinct device scope for total sync is a filed follow-up card (**#39**), and until it lands the
  requirement table has exactly one value to offer. **There is no `lever:sync` scope anywhere in this
  tree**, and a client that waits for one is waiting for something that does not exist.
- **`GET`/`PUT /v1/settings` is UNCHANGED, and total sync did not migrate it.** Sections 4 and 5
  describe exactly what they described before this feature landed: same two routes, same three-key GET,
  same two-key PUT, same `ETag`/`If-Match` CAS, same 256 KiB bound. Total sync adds tables BESIDE
  `user_settings` (`sync_records`, `sync_record_versions`, `sync_vault_keys`) rather than migrating it
  — 0007 §12 is "additive only: no ALTER to any existing table, no DROP, no renaming of what exists"
  — so a reader must not conclude the two are one feature, that the settings document is a sync
  record, or that a settings version is a sync version. They are separate documents, separate version
  spaces and separate tables, and one can change without the other.
- **The sync routes answer no 404 and hold no key.** "You have nothing yet" is a 200 with an empty
  page, an empty manifest array or `has_vault_key:false`, never a failure status; and no route here
  reads a master key, which is why their 503 names one cause and not the two the settings 503 names.
- **Two bounds exist on these routes and neither is a quota, because there is still no per-user
  limit.** A push carries at most 4 MiB of body AND at most 4,096 records — the second is the one that
  bounds the statements inside one transaction, and crossing it is a **400, not a 413** — while a
  manifest carries at most 5,000 metadata rows and answers `truncated` when the corpus ran past them
  (sections 6 and 8, each with the bound's own derivation and its own test). They bound ONE REQUEST and
  ONE READ, so they are not a ceiling on a corpus: nothing here caps how much a user may store in
  total, which is the storage bullet's subject. A client must not read `total_size` as the size of the
  whole corpus when `truncated` is true, and must not read a 400 on a push as "your body was too big" —
  the byte bound answers 413 for that.
- **TLS on the DATABASE leg is not lever's to guarantee, and total sync made that gap load-bearing.**
  These five routes move ciphertext, so what crosses that pool is unreadable to anyone holding it —
  but the ciphertext is not nothing, and a record's metadata (its id, its version, its size, when it
  moved) is plaintext in that pool. `internal/store` passes `LEVER_DATABASE_URL` straight to
  `pgxpool.ParseConfig`, `sslmode` is neither enforced nor defaulted, and every example URL in the
  tree uses `sslmode=disable`. That is card **#36**, and ADR 0006 named it as a property of the whole
  database leg rather than of settings sync; total sync does not close it, it makes it worse to leave
  open. See ADR 0007's "Two corrections to the design".

## Where each fact is proved

| Fact | Proof |
| --- | --- |
| The claim status taxonomy and its four store sentinels | `internal/server/handlers_pairing.go`, `internal/server/handlers_pairing_test.go` |
| The claim attempt budget and its 429 | `internal/server/claim_budget.go`, `internal/server/claim_budget_test.go` |
| The device routes' three-key body and the absent keys | `internal/server/handlers_devices.go`, `TestCurrentDeviceCarriesExactlyThreeKeys` |
| The 204 with no body | `internal/server/respond.go` (the 204 arm), `cmd/lever/devices_test.go` end to end |
| The settings key sets, headers and the conditional GET | `internal/server/handlers_settings.go`, `internal/server/handlers_settings_test.go` |
| 428 / 400 / 413 request validation | `internal/server/settings_put_validation_test.go` |
| Canonicalisation before the seal | `internal/server/settings_service.go`, `internal/server/settings_canonical_test.go`, `cmd/lever/settings_e2e_test.go` |
| The flat registration and the trailing-slash 404 | `internal/server/routes.go` (`routeSettings`), `internal/server/settings_routing_test.go` |
| The one scope key covering both verbs | `internal/server/scope_resolver.go` (`routeScopes`), `TestEveryProtectedRouteHasADeclaredScope` |
| The 403 for an unowned device | `internal/server/handlers_settings.go`, `internal/server/settings_failure_test.go` |
| Tenant isolation | `TestSettingsIsScopedToTheAuthenticatedDevice`, `TestSettingsDevicesOfDifferentUsersReachTheStoreAsDifferentOwners` |
| The leak sweep over all sixteen cases and the ten statuses they answer | `internal/server/settings_log_test.go` |
| The document's shape and the version's meaning | `internal/store/migrations/0006_settings_sync.sql`, `internal/store/store_settings.go` |
| The design, its rejected options and its two corrections | `docs/decisions/0006-settings-sync.md` |
| **The five sync routes' handlers, their degrade order and their fixed messages** | `internal/server/handlers_sync.go`, `internal/server/handlers_sync_vault.go`, `internal/server/sync_service.go` (the `SyncStore` seam, and the absence of a cipher field in it) |
| The sync group's flat registration and its own throttle | `internal/server/routes.go` (`routeSync`), `internal/server/scope_resolver.go` |
| The three `/v1/sync*` scope keys and the reason no narrower scope can be issued | `internal/server/scope_resolver.go` (`routeScopes`), `internal/server/scope_resolver_test.go` (the pinned route list carrying all five `POST`/`GET`/`PUT` sync rows), `internal/auth/service.go` (`MintPairingCode`'s three parameters), `internal/store/store_pairing.go` (`defaultDeviceScope`), `internal/store/migrations/0005_devices_scope.sql` |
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
| The 503 for a nil collaborator on all five routes, before any body is read | `TestNilSyncCollaboratorIs503` |
| The PBKDF2 round count is MEASURED rather than picked, and the constant cannot drift from the record | `internal/sync/vault.go` (`PBKDF2Iterations`, `DeriveWithDefault`), `BenchmarkDeriveVaultKey` (the cost table), `TestDeriveWithDefaultAgreesWithTheADRRecordedRoundCount`, and ADR 0007's "The PBKDF2 cost parameter is measured" |
| The 401 gate ahead of the handler on the sync routes | `TestUnauthenticatedRequestCannotPush`, `TestSyncRoutesAreMountedAndAnswer401WithoutACredential` |
| A store failure after authentication is 500 and never 401 | `TestStoreFailureIs500AndNever401` |
| The owner comes from the device's row and not from a body field | `TestAPushingDeviceCannotNameAnotherUsersRecords` |
| The vault GET's four-key body and that the wrapped key never appears | `TestVaultGetNeverReturnsTheWrappedKey`, `TestVaultKeyRowHasNoWrappedKeyField`, `TestVaultKeyReadSelectsTheDerivationInputsAndNotTheWrappedKey` |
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
| The queue's schema, its six store methods and the claim's `FOR UPDATE SKIP LOCKED` shape | `internal/store/migrations/0009_notification_queue.sql`, `internal/store/store_notify_queue.go` (the claim and the requeue) and `store_notify_queue_rows.go` (the row, the enqueue, complete, park, purge), `TestReadNotificationQueueMigration` and `TestNotificationQueueMigrationIsDiscovered` (`internal/store/migrations/migrations_queue_test.go`), `TestClaimNotificationsSQLIsACTEWithSkipLockedOverBothWorkableArms` and `TestOnlyTheClaimCarriesSkipLocked` (`internal/store/store_notify_queue_test.go`), and the row-level claims in `store_notify_queue_integration_test.go` and `store_notify_queue_retry_test.go` (`//go:build integration`) — the latter being the end-to-end retry proof: a row is claimed, rescheduled, and claimed a SECOND time at `attempts = 2` |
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
answer **503** as its first statement (section 11's own 503 row). What answers through the log notifier
there is the PROBE — `POST /v1/notifications/test`, whose handler needs no collaborator beyond the
notifier, which is section 12's "the handler has no 503 of its own". Everything else about
these two routes — every status in sections 11 and 12, the fixed prose, the miss's `len(sent) == 0`,
the 413's deliverable body, the 502 and the leak sweep — is proved in the plain run by
`internal/server/handlers_notifications_test.go` (the success and client-error halves),
`notifications_failure_test.go` (the 500/502/503 arms), `notifications_probe_test.go` (the operator
probe's contract), `notifications_log_test.go` and
`notifications_fake_test.go`, because a status taxonomy does not need a database to be tested and a
fake notifier records what a log notifier cannot. The three gated tests are the WIRING proofs, not the
contract proofs.
