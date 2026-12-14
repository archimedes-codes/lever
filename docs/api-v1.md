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

**Scope.** Five method+path pairs across four paths, all under `/v1`:

| # | Method and path | Auth | Answers |
| --- | --- | --- | --- |
| 1 | `POST /v1/pairing/claim` | none — the code IS the credential | 201, 400, 409, 410, 429, 500, 503 |
| 2 | `GET /v1/devices/current` | device token | 200, 401, 500, 503 |
| 3 | `DELETE /v1/devices/current` | device token | 204, 401, 500, 503 |
| 4 | `GET /v1/settings` | device token | 200, 304, 401, 403, 404, 500, 503 |
| 5 | `PUT /v1/settings` | device token | 200, 400, 401, 403, 412, 413, 428, 500, 503 |

Pairing's mint is NOT in this list, and the omission is deliberate: `POST /v1/pairing/code` was a 501
seam until the website card retired it. Its real handler is `POST /mint` in `internal/web`, behind
`RequireHumanSession`, and `POST /v1/pairing/code` now answers the router's JSON **404** — which
`ARCHITECTURE.md`'s "Seams left open on purpose" records. Also outside this file, and named so no one
reads the omission as an oversight: `POST /v1/notifications/test` is registered and answers 501 (503
behind authentication, until a verifier is wired); `GET /healthz`, `GET /readyz` and
`GET /v1/version` are the unauthenticated operational trio (`{"status":"ok"}`,
`{"ready":…,"store":"postgres"|"disabled"}`, `{"version":…,"commit":…}`); and everything outside
`/v1` and `/healthz` is the website, a different contract with cookie sessions.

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
because nothing branches on the number. It is 24x the measured ~2 kB TOAST crossover — a measurement
of synthetic data, not a requirement — and the bound exists so one device cannot make every other
device of that user read a multi-megabyte document.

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

## The version as the whole concurrency story

There is no merge, no field-level write, no idempotency key and no last-writer-wins:

- **The validator is the document's version, and it is the only one.** HTTP has a header for a
  document validator and none for a field validator, which is why every surveyed system offering
  per-key writes offers no token at all.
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
  reads the lever PROCESS — its memory, its environment (`systemctl show lever` prints
  `EnvironmentFile` contents), its logs after a bug — yields the plaintext. The verbatim guarantee,
  and the OWASP citation for the limit, are in ADR 0006 and in `internal/settings/settings.go`.
- **Nothing here is schema for a key.** No status, no key set and no header in this file depends on a
  key the document contains, so adding a key to a client's document is not an API change.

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
