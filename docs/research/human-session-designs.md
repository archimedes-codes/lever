# The human session: what it is, and what a library-free one costs

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

Angle research for the OIDC human front door. This report does not synthesise across
angles and does not decide anything; it records evidence with labels
(**verified fact** / **reasonable inference** / **speculation**) and names gaps.

Vocabulary discipline: lever's glossary bans "session" for the device token
(`CONTEXT.md:49` — Device token: "_Avoid_: access token, API key, session").
This report uses "session" only for the human browser state under discussion.

---

## 0. Local baseline (verified fact, repo paths)

- lever has Postgres (pgx pool) and a migration runner: `internal/store/store.go:148`,
  `internal/store/migrations/runner.go` (`Up` at :198, `applyOne` at :231).
  Three migrations exist: `0001_init.sql`, `0002_users_and_owner.sql`,
  `0003_devices_last_used_at.sql`.
- lever already verifies a per-request DB lookup for device tokens and rejected a
  positive-result cache in ADR 0002 (`docs/decisions/0002-device-token-lifetime-revocation-and-scope.md`,
  "A positive-result cache of verification" — rejected; "revocation is immediate").
  **Reasonable inference:** a session row re-checked per request inherits the same
  cost profile lever already accepted for devices — the marginal cost is a second
  table shape, not a new architectural dependency.
- The direct-dependency posture is conservative and documented in `go.mod` (the
  x/time comment: the import is justified because it buys synthetic-time tests a
  hand-rolled counter cannot). Whatever lever imports for cookies will be judged
  against that bar.

---

## 1. The three candidate designs, honestly costed

All three inherit the same normative obligations (Angle 2 quotes them) and the same
cookie attributes; they differ in where state lives, which determines revocation cost.

### 1a. Server-side session row in Postgres

- **State**: session id (random, opaque) in an HttpOnly cookie; everything else
  (user id, OIDC claims snapshot, timestamps) in a table. This is the shape the OWASP
  cheat sheet describes as canonical: "The meaning and business or application logic
  associated with the session ID must be stored on the server side, and specifically,
  in session objects or in a session management database or repository."
  — OWASP Session Management Cheat Sheet, §Session ID Content (verified fact, quoted).
- **Revocation cost**: delete/update the row; takes effect on next request because the
  verifier queries per request (the shape lever already runs for devices — verified
  fact for lever, reasonable inference for the analogue).
- **"Logout"**: server-side invalidation is mandatory, client-side deletion is
  decoration: "it is mandatory for the web application to take active actions when
  the session expires, or the user actively logs out" (§Session Expiration; verified
  fact, quoted). "deleting a cookie alone does not invalidate a stolen copy of the
  session ID" (§Expire and Max-Age; verified fact, quoted).
- **Multi-instance**: a shared Postgres is already shared state — no sticky sessions,
  no replication. (Verified fact that Postgres is shared; the inference is that this
  removes the classic multi-instance problem. Reasonable inference.)
- **Expiry story**: the cheat sheet makes expiration mandatory and gives numbers:
  idle and absolute timeouts; "it is mandatory to set expiration timeouts for every
  session"; idle 2–5 min high-value / 15–30 min low-risk; absolute 4–8 h for an
  office-worker app; NIST bounds per AAL (verified fact, quoted in §2).
- **Precedent at scale**: the IETF browser-apps BCP draft says server-side sessions
  are "only recommended in small-scale scenarios" due to scalability, requiring
  "sticky sessions" or "session replication" (draft-ietf-oauth-browser-based-apps
  §6.1.2.3 — verified fact, quoted). **Reasonable inference:** that warning is
  written for in-memory/sticky deployments; a shared DB row is the "session
  replication" it worries about, paid up front, and lever's scale is small.

### 1b. Signed/encrypted self-contained cookie (securecookie shape or hand-rolled HMAC)

- **State**: everything in the cookie. "Client-side sessions push all data to the
  browser in a signed, and optionally encrypted, object. This pattern absolves the
  server of keeping track of any session data, but severely limits control over
  active sessions and makes it difficult to handle session revocation." —
  draft-ietf-oauth-browser-based-apps-27 §6.1.2.3 (verified fact, quoted).
- **Revocation cost**: ASVS v5.0 V7.4.1 names the options: "Applications using
  self-contained tokens will need a solution such as maintaining a list of terminated
  tokens, disallowing tokens produced before a per-user date and time or rotating a
  per-user signing key" (verified fact, quoted). Every one of those reintroduces
  server state or global blast radius. Note the contradiction worth flagging: ASVS
  v5.0 V7.2.2 requires sessions use "either self-contained or reference tokens that
  are dynamically generated for session management, i.e. not using static API secrets
  and keys" — a self-contained *cookie* is legal, a static key is not.
- **"Logout"**: cannot invalidate the token; only clears the cookie. For a stolen
  copy, logout is a no-op until expiry. (Verified inference from the two quotes above;
  reasonable inference, near-tautological.)
- **Multi-instance**: free — no shared state needed. Key material must be identical
  across instances or decode fails (reasonable inference; securecookie's README
  documents the single-instance failure: "keys … are not automatically persisted.
  New keys will be created when the application is restarted, and previously issued
  cookies will not be able to be decoded" — verified fact, quoted).
- **Expiry story**: embedded timestamp must be checked server-side on every request;
  the browser-side Max-Age is advisory. oauth2_proxy's implementation shows the
  shape: the creation timestamp travels in the cookie value and `Validate` checks it
  against the expiry window (`pkg/encryption/utils.go:45-71`, incl. a +5-minute
  forward-slack for clock skew — verified fact, code).
- **Confidentiality**: the payload is signed by default; encryption is a separate,
  optional step. The BCP draft: cookie contents "SHOULD [be encrypted]" when they
  contain access tokens, because the cookie lands on disk ("…helps ensure the
  confidentiality of the tokens in case an attacker is able to read cookies from the
  hard drive") — and even encrypted, "it still allows the attacker to use the
  encrypted cookie in a session hijacking attack" (§6.1.3.2; verified fact, quoted).
  OWASP is blunt: "The session ID content (or value) must be meaningless to prevent
  information disclosure attacks" (cheat sheet §Session ID Content; verified fact).
- **Size**: payload + timestamp + signature must fit the ~4 KB cookie budget;
  oauth2_proxy self-limits at 4000 bytes (`pkg/sessions/cookie/session_store.go:22`
  `maxCookieLength = 4000`, checked at :156 — verified fact, code).

### 1c. Bearer token to lever's own API, mirroring the device-token shape

- **State**: hash-only storage in a table (lever's existing device pattern); cookie
  carries the opaque token. This is what coder/coder actually does (Angle 3) and
  what the BCP draft calls a cookie-wrapped bearer credential.
- **Revocation cost**: identical to device revoke — delete/stamp the row, effective
  immediately under per-request verification. This is the design where the *human
  session* reuses the machinery lever already built.
- **"Logout"**: delete the row + clear the cookie (coder does exactly this —
  `coderd/userauth.go` postLogout: "Signs you out by deleting the API key that
  authenticated the request and clearing the session cookie" — verified fact,
  quoted from the permalinks below).
- **Multi-instance**: shared DB, trivially fine (reasonable inference).
- **Expiry story**: the token carries `expires_at` in the table; the cookie can
  carry Max-Age as advisory. Expiry is per-row, not cryptographic, so idle vs
  absolute timeouts are a policy query, not a format constraint.
- **The hazard this design must own**: a bearer credential in a cookie is sent
  automatically by the browser on every request, so CSRF becomes live unless
  SameSite/CSRF-token defenses exist — the BCP draft requires "a proper CSRF
  defense" for cookie-based interactions (§6.1.3.3; verified fact) — and the token
  must never travel in a query string: RFC 6750 §2.3 "Clients using the URI Query
  Parameter method SHOULD also send a `Cache-Control: no-store` header" because of
  the logging/history disclosure (verified fact, quoted; the stronger
  "never in URLs" rule is OWASP ASVS v4.0 V3.1.1: "Verify the application never
  reveals session tokens in URL parameters" — verified fact). Note coder violates
  the *letter* of this for its CLI (`coder_session_token` query parameter exists,
  `coderd/httpmw/apikey.go:1018-1070`) — a real system choosing that trade for a
  non-browser client (verified fact, code; whether that's "regret" is not sourced).

**Honest cost summary** (reasonable inference from the cited quotes):

| | state | revocation | logout | multi-instance | expiry |
|---|---|---|---|---|---|
| Postgres row | DB | delete row, immediate | delete row + cookie | free (shared DB) | policy, must be enforced server-side |
| Signed cookie | browser | deny-list / cutoff date / key rotation — all reintroduce state | cookie-clear only | free, but keys must be shared | embedded ts, server-checked |
| Bearer + table | DB | delete row, immediate (existing device machinery) | delete row + cookie | free | per-row `expires_at` |

---

## 2. Normative guidance: what it actually says

Scope note first, because the task asks for it plainly: **the OWASP cheat sheet and
ASVS session chapters are scoped to user sessions (browser state), not to static
bearer API tokens.** lever's ADR 0002 already recorded this ("OWASP's
mandatory-expiration rule is scoped to *sessions*, not to a headless device
presenting a static credential"). The one place ASVS speaks to token-shaped sessions
is v4.0 V3.5 "Token-based Session Management", and its own framing — "Token-based
session management includes JWT, OAuth, SAML, and API keys. Of these, API keys are
known to be weak and should not be used in new code" — treats a *session* implemented
as a token, not a device credential.

### Mandatory expiration (cheat sheet, §Session Expiration — verified fact, quoted)

> "In order to minimize the time period an attacker can launch attacks over active
> sessions and hijack them, it is mandatory to set expiration timeouts for every
> session, establishing the amount of time a session will remain active."

> "The session expiration timeout values must be set accordingly with the purpose and
> nature of the web application, and balance security and usability…"

> "Common idle timeouts ranges are 2-5 minutes for high-value applications and 15-30
> minutes for low risk applications. … If the application is intended to be used by
> an office worker for a full day, an appropriate absolute timeout range could be
> between 4 and 8 hours."

### Idle vs absolute (cheat sheet §Automatic Session Expiration — verified fact, quoted)

> "All sessions should implement an idle or inactivity timeout. … Session timeout
> management and expiration must be enforced server-side. If the client is used to
> enforce the session timeout … an attacker could manipulate these to extend the
> session duration."

> "All sessions should implement an absolute timeout, regardless of session activity.
> This timeout defines the maximum amount of time a session can be active…"

NIST bounds the cheat sheet cites (verified fact, quoted from the cheat sheet's
own rendering of NIST SP 800-63B-4; ASVS v4.0 V3.3.2 tabulates the same as L1
"30 days", L2 "12 hours or 30 minutes of inactivity", L3 "12 hours or 15 minutes"):

> "AAL1: the overall reauthentication timeout SHOULD be no more than 30 days…
> AAL2: … no more than 24 hours, and the inactivity timeout SHOULD be no more than
> 1 hour. AAL3: … SHALL be no more than 12 hours, and the inactivity timeout SHOULD
> be no more than 15 minutes."

### Regeneration on privilege change (cheat sheet, §Renew the Session ID After Any
Privilege Level Change — verified fact, quoted)

> "The session ID must be renewed or regenerated by the web application after any
> privilege level change within the associated user session. … Common scenarios to
> consider include; password changes, permission changes, or switching from a regular
> user role to an administrator role…"

> "For all sensitive pages of the web application, any previous session IDs must be
> ignored, only the current session ID must be assigned to every new request received
> for the protected resource, and the old or previous session ID must be destroyed."

**Relevance to "a session that becomes a device owner"**: neither source mentions
this case (verified negative — I read both documents in full). The nearest anchors:
ASVS v5.0 V7.2.4 "Verify that the application generates a new session token on user
authentication, including reauthentication, and terminates the current session token"
and v4.0 V3.2.1 "Verify the application generates a new session token on user
authentication" — both about *authentication*, not ownership transfer (verified
fact). **Reasonable inference:** the regeneration rule's stated rationale (fixation
— an attacker-chosen pre-auth ID surviving into an authenticated state) transfers to
"anonymous browser session → authenticated session that can mint pairing codes" even
though the source text does not name that transition; treating a session that gains
device-ownership powers as a privilege change is an inference, not a citation.

### HttpOnly / Secure / SameSite (verified fact, quoted)

Cheat sheet:

> "`HttpOnly` cookie attribute instructs web browsers not to allow scripts … to
> access the cookies via the DOM document.cookie object. This session ID protection
> is mandatory to prevent session ID stealing through XSS attacks."

> "The `Secure` cookie attribute instructs web browsers to only send the cookie
> through an encrypted HTTPS … This session protection mechanism is mandatory…"

> "`SameSite=Strict` excludes cross-site requests, while `SameSite=Lax` permits
> top-level cross-site navigations that use safe HTTP methods. Treat `SameSite` as
> defense in depth against CSRF …, not as a replacement for a CSRF token. Session
> cookies must explicitly set `SameSite=Strict` (preferred) or `SameSite=Lax`. Never
> use `SameSite=None` without `Secure`…"

> "It is recommended to use a narrow or restricted scope for these two attributes…
> the `Domain` attribute should not be set (restricting the cookie just to the origin
> server)…" — plus the `__Host-` prefix recommendation: "the cookie must be set with
> `Secure`, must not have a `Domain` attribute, and must use `Path=/`. Prevents
> subdomain forgery…"

ASVS v4.0 (permalinks:
[4.0/en/0x12-V3-Session-management.md @ 887a658](https://github.com/OWASP/ASVS/blob/887a658212bcfa9eddeb6d195aa6bc30e61f9a46/4.0/en/0x12-V3-Session-management.md)):
V3.4.1 Secure ✓, V3.4.2 HttpOnly ✓, V3.4.3 SameSite ✓, V3.4.4 `__Host-` prefix ✓,
V3.4.5 precise Path ✓ — all L1/L2/L3. (Verified fact.)

**Where it is NOT scoped to bearer API tokens**: the cheat sheet's title and every
"MUST/mandatory" is on *sessions*; RFC 9700's recommendations about bearer tokens are
about OAuth tokens in general (sender-constrained tokens, refresh rotation —
verified fact from the RFC), and contain no session-lifetime rule (this matches
ADR 0002's finding). ASVS v5.0 V7.4.1's self-contained-token revocation menu applies
to *sessions implemented as tokens*, which is design 1b above, not lever's device
tokens. (Verified fact re: scoping of both documents; the application to lever is
inference.)

Source: [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
(fetched 2026-12; note the cheat sheet has drifted to reference ASVS 5.0 in places —
the task asked for ASVS v4, so both are cited and marked).

---

## 3. What real Go services that serve their own HTML do

### oauth2_proxy — SHA `b5f2ba9ef4e590d28caa256255647e1d438b49aa`

- **Shape**: self-contained signed (+AES-encrypted) cookie. Cookie value is
  `value|timestamp|signature` — "cookies are stored in a 3 part (value + timestamp +
  signature) to enforce that the values are as originally set. additionally, the
  'value' is encrypted so it's opaque to the browser" —
  [`pkg/encryption/utils.go:41-83`](https://github.com/oauth2-proxy/oauth2-proxy/blob/b5f2ba9ef4e590d28caa256255647e1d438b49aa/pkg/encryption/utils.go#L41-L83)
  (verified fact). Expiry is checked server-side from the embedded creation
  timestamp: `t.After(time.Now().Add(expiration*-1)) && t.Before(time.Now().Add(time.Minute*5))`
  (utils.go:63, same permalink — verified fact).
- **Lifetime**: default 168 h (one week):
  [`pkg/apis/options/cookie.go:38`](https://github.com/oauth2-proxy/oauth2-proxy/blob/b5f2ba9ef4e590d28caa256255647e1d438b49aa/pkg/apis/options/cookie.go#L38)
  `flagSet.Duration("cookie-expire", time.Duration(168)*time.Hour, ...)` (verified fact).
  Optional sliding refresh (`cookie-refresh`, default 0/disabled, cookie.go:39), which
  rotates via a numbered second cookie (`Clear` regex `^%s(_\d+)?$`,
  `pkg/sessions/cookie/session_store.go:71-97`).
- **Revocable server-side?** No, in cookie mode: "VerifyConnection always return
  no-error, as there's no connection in this store"
  ([session_store.go](https://github.com/oauth2-proxy/oauth2-proxy/blob/b5f2ba9ef4e590d28caa256255647e1d438b49aa/pkg/sessions/cookie/session_store.go))
  — verified fact. A Redis-backed store exists as an alternative
  (`pkg/sessions/redis`), i.e. the project itself offers both designs of Angle-1
  1a and 1b side by side (verified fact: both packages exist).
- **Hand-rolled or library?** Hand-rolled, not securecookie: the signature/HMAC and
  the timestamp logic are in-repo (`pkg/encryption`), with `hmac.Equal` used for the
  signature check (utils.go:133 — verified fact). It also enforces a 4000-byte
  self-limit (`maxCookieLength = 4000`, session_store.go:22, comment: "Most browsers'
  max is 4096 -- but we give ourselves some leeway" — verified fact).

### gitea — SHA `9cf23ed5696d6135289d5eed47f437ecd9b3d7c9`

- **Shape**: server-side reference session. Cookie carries a 16-char opaque id; the
  data lives in memory/file/redis/db backends.
  [`modules/session/session.go:105-108`](https://github.com/go-gitea/gitea/blob/9cf23ed5696d6135289d5eed47f437ecd9b3d7c9/modules/session/session.go#L105-L108):
  `newSessionID()` — "length=16 (db session's primary key is fixed size 16) … the
  entropy is about 36^16 > 80 bits" (verified fact, quoted comment). Cookie set at
  `modules/session/store.go:133` (`http.SetCookie(resp, newCookie(s.sid))`).
- **Attributes**: `HttpOnly: true` hardcoded; SameSite from config defaulting to Lax;
  name `gitea_session`
  ([`modules/session/session.go:125-135`](https://github.com/go-gitea/gitea/blob/9cf23ed5696d6135289d5eed47f437ecd9b3d7c9/modules/session/session.go#L125-L135),
  [`modules/setting/session.go:36-39`](https://github.com/go-gitea/gitea/blob/9cf23ed5696d6135289d5eed47f437ecd9b3d7c9/modules/setting/session.go#L36-L39)
  — verified fact).
- **Lifetime**: `SESSION_LIFE_TIME` default 86400 s (24 h), GC default 86400 s
  (setting/session.go:37-38, 65-66 — verified fact).
- **Revocable server-side?** Yes — `Destroy` deletes the backend row and sets
  `MaxAge=-1` (`modules/session/store.go:100-112`); there is a `Regenerate`
  ("moves the session data to a new session ID, so an ID known before sign-in is
  never authenticated" — store.go comment, verified fact, quoted) — i.e. gitea
  implements the OWASP privilege-change regeneration rule for sign-in (verified fact).
- **Hand-rolled or library?** The web session stack is hand-rolled now; the history
  is in-repo: `Copyright 2013 Beego Authors / Copyright 2014 The Macaron Authors`
  headers (session.go:1-2) show it was lifted from Macaron's session package, and
  `github.com/gorilla/sessions v1.4.0` survives in go.mod:51 only as the bridge for
  the gothic OAuth2 library (`services/auth/source/oauth2/store.go` wraps gitea's
  own session in a gorilla `sessions.Store` — verified fact). Separately, machine
  credentials get their own word: "auth token" (`services/auth/auth_token.go`:
  "Every device login creates a new auth token with an individual id and hash") —
  relevant to Angle 5.

### coder/coder — SHA `e4dcd234dafb5e9b1e93648be68798b22e340b43`

- **Shape**: the human browser session *is* an API-key row — design 1c. The cookie
  carries the raw secret; the DB stores only the SHA-256 hash.
  [`coderd/database/migrations/000001_base.up.sql:55-69`](https://github.com/coder/coder/blob/e4dcd234dafb5e9b1e93648be68798b22e340b43/coderd/database/migrations/000001_base.up.sql#L55-L69)
  `CREATE TABLE api_keys (... hashed_secret bytea ..., expires_at timestamp ...,
  login_type login_type ...)` (verified fact). Hashing:
  [`coderd/apikey/apikey.go:145-166`](https://github.com/coder/coder/blob/e4dcd234dafb5e9b1e93648be68798b22e340b43/coderd/apikey/apikey.go#L145-L166)
  `GenerateSecret` → `cryptorand.String` + `sha256.Sum256` (verified fact).
- **Cookie name / transport**: `coder_session_token`, in both a cookie and a query
  parameter
  ([`codersdk/client.go:35`](https://github.com/coder/coder/blob/e4dcd234dafb5e9b1e93648be68798b22e340b43/codersdk/client.go#L35)
  "SessionTokenCookie represents the name of the cookie **or query parameter** the
  API key is stored in") (verified fact; query-parameter use is in
  `coderd/httpmw/apikey.go:1018-1070`).
- **Lifetime**: default 24 h, auto-refreshing —
  [`docs/admin/users/sessions-tokens.md`](https://github.com/coder/coder/blob/e4dcd234dafb5e9b1e93648be68798b22e340b43/docs/admin/users/sessions-tokens.md)
  "By default, sessions last 24 hours and are automatically refreshed. You can
  configure `CODER_SESSION_DURATION`…"; the code path uses
  `DefaultLifetime: api.DeploymentValues.Sessions.DefaultDuration.Value()`
  (`coderd/userauth.go` loginWithPassword, ~:550 — verified fact).
- **Revocable server-side?** Yes — logout deletes the row: `postLogout`
  ("Signs you out by deleting the API key that authenticated the request and clearing
  the session cookie") sets `MaxAge: -1` cookie and calls
  `DeleteAPIKeyByID`
  ([`coderd/userauth.go:703-740`](https://github.com/coder/coder/blob/e4dcd234dafb5e9b1e93648be68798b22e340b43/coderd/userauth.go#L703-L740))
  (verified fact).
- **Hand-rolled or library?** Hand-rolled on the stdlib (`net/http` cookies +
  `crypto/sha256` + their own `cryptorand`); no securecookie anywhere in the code
  paths cited (verified fact from the files; a repo-wide grep for `crypto/cookie`
  found none — reasonable inference that it's fully hand-rolled, not proven for
  every corner).
- **Vocabulary note**: coder *deliberately* gives the two credential kinds different
  product words in one table family: the docs page is titled "API & session tokens"
  and the sections are "Short-Lived Tokens (Sessions)" vs "Long-Lived Tokens (API
  Tokens)" — same storage shape, different lifetimes and different names
  (verified fact, quoted above).

**Gap**: authentik's web layer was not examined (task listed it as optional
alternative; time budget went to three services). actual-budget's server and
smallstep/certificates were not examined at all. smallstep/certificates in particular
is a browser-serving Go service whose session shape is an open gap here.

---

## 4. The stdlib-only option, measured

Go's `net/http` has no signed-cookie primitive. A hand-rolled one must be correct on
all of the following; each row carries a source.

1. **Signature comparison / constant time.** A hand-rolled HMAC check must compare
   with `hmac.Equal`/`subtle.ConstantTimeCompare`, not `==`. Sources: oauth2_proxy
   uses `hmac.Equal` (`pkg/encryption/utils.go:133` — verified fact); coder uses
   `subtle.ConstantTimeCompare` in its key check
   (`coderd/apikey/apikey.go:157` — verified fact); OWASP cheat sheet recommends
   "constant-time comparison" for the verifier split (verified fact, quoted).
2. **Nonce/replay & timestamps.** A self-contained cookie with a long life is a
   replayable bearer secret; securecookie's own README says "It is still recommended
   that … HTTPS be used to prevent cookie replay attacks"
   ([gorilla/securecookie README](https://github.com/gorilla/securecookie)) —
   verified fact. oauth2_proxy embeds a creation timestamp and re-checks the expiry
   window server-side (utils.go:57-63 — verified fact). Without an embedded ts +
   server-side check, "expiry" is only a browser suggestion.
3. **Key rotation.** securecookie documents the failure plainly: `GenerateRandomKey`
   keys "are not automatically persisted. New keys will be created when the
   application is restarted, and previously issued cookies will not be able to be
   decoded" (README — verified fact, quoted). A hand-rolled design needs a key id /
   multi-key verify set, or every deploy logs everyone out. ASVS v5.0 V7.4.1 offers
   "rotating a per-user signing key" as a *revocation* mechanism, which only works
   if rotation is already designed (verified fact).
4. **Clock skew.** oauth2_proxy bakes in a 5-minute forward-slack on the embedded
   timestamp (`utils.go:63`, `time.Now().Add(time.Minute*5)` — verified fact). A
   hand-rolled check without slack rejects valid cookies on multi-host clock drift
   (reasonable inference; the slack's existence is the evidence the problem is real).
5. **Size limit / the 4093-byte boundary.** RFC 6265 §6.1 requires user agents to
   store "at least 4096 bytes per cookie (as measured by the sum of the length of
   the cookie's name, value, and attributes)"
   ([RFC 6265](https://www.rfc-editor.org/rfc/rfc6265) — verified fact, quoted).
   Browsers enforce differently (Chrome/Firefox 4096 name+value; the HTTPWG's own
   rfc6265bis material lists "Chrome: Max 4096 bytes for whole cookie string …
   Firefox: Max 4096 bytes for name + value, max 1024 bytes for path"; the 4093
   figure comes from the old 3-byte-per-cookie MS/IE overhead —
   [Stack Overflow, "What is the maximum size of a web browser's cookie"](https://stackoverflow.com/questions/640938)
   and the [IETF interim material](https://httpwg.org/wg-materials/interim-21-06/rfc-6265bis.pdf)
   — verified fact that these sources say it; the 4093 number itself is folklore
   with mixed provenance, flagged). Production evidence: oauth2_proxy self-limits at
   4000 "to give ourselves some leeway" (session_store.go:19-22 — verified fact).
   A signed+encrypted payload of user claims plus timestamp plus MAC plus cookie name
   plus attributes can approach this if the payload is careless (reasonable
   inference).
6. **SameSite=Lax vs the OIDC redirect.** This is the sharp edge for lever's feature:
   the OIDC callback is a cross-site top-level GET redirect, and `SameSite=Strict`
   drops the cookie on exactly that request. Headscale's commit says it in code
   comment: "Lax, not Strict: the OIDC callback is a cross-site top-level GET
   redirect from the IdP that must still carry this cookie. Strict would drop it and
   break login."
   ([headscale@0fdff0c](https://github.com/juanfont/headscale/commit/0fdff0c79b51d1621150b8b353ca29d009d4d63b)
   — verified fact, quoted). The Quarkus issue tracker shows the same failure in the
   wild ([quarkusio/quarkus#30625](https://github.com/quarkusio/quarkus/issues/30625),
   verified fact), and POST-callback providers break under Lax too
   ([better-auth#5243](https://github.com/better-auth/better-auth/issues/5243) —
   verified fact). OWASP's rule ("Session cookies must explicitly set
   `SameSite=Strict` (preferred) or `SameSite=Lax`") therefore needs a per-cookie
   judgement: the *state/nonce* cookie must be Lax; the *session* cookie can be
   Strict post-login (reasonable inference from the cited facts).
7. **Subdomain scope.** Without `__Host-` (which forbids `Domain` and forces
   `Secure; Path=/`), any subdomain can set/steer the cookie. OWASP: "Setting the
   `Domain` attribute to a too permissive value, such as `example.com` allows an
   attacker to launch attacks on the session IDs between different hosts … known as
   cross-subdomain cookies" (cheat sheet §Domain and Path — verified fact, quoted).
   The BCP draft: the `__Host-` prefix "prevents the cookie from being shared with
   subdomains, thereby countering subdomain-based session hijacking or session
   fixation attacks" (draft-ietf-oauth-browser-based-apps §6.1.3.2 — verified fact,
   quoted). ASVS v4 V3.4.4 makes the `__Host-` prefix an L1 requirement (verified
   fact). Pangolin's issue tracker shows the same-domain cookie confusion breaking
   real OIDC logins ([fosrl/pangolin#1740](https://github.com/fosrl/pangolin/issues/1740)
   — verified fact).
8. **What the stdlib does give.** `http.Cookie` sets Name/Value/Path/Domain/
   HttpOnly/Secure/SameSite/MaxAge (all three real services above build plain
   `http.Cookie` structs — verified fact). What it does not give: signing, constant
   time compare, timestamp semantics, size budgeting, multi-key rotation, or a
   `__Host-` enforcement (verified by absence in the cited files; reasonable
   inference that nothing in net/http does any of it — the struct is a
   serialiser, not a security control).

**Honest cost of hand-rolling vs importing** (reasonable inference, built on the
above): the code is small — oauth2_proxy's whole signed-cookie core is one file
(~90 lines of `pkg/encryption/utils.go`) — but the *checklist* is items 1–7 plus the
OWASP regeneration/logout rules, and every item is a place a future contributor can
get it silently wrong (e.g. `==` instead of `hmac.Equal`). Importing is not free
either: gorilla/securecookie "has been archived by the owner on Dec 9, 2022" per the
GitHub archive banner, then revived in July 2023
([gorilla status update](https://gorilla.github.io/blog/2023-07-17-project-status-update/);
verified fact both ways), and gitea's go.mod carries it only as an indirect
(`go.mod:169`) while oauth2_proxy chose hand-rolling. lever's own precedent (the
go.mod comment justifying x/time) suggests the honest framing: hand-rolling is
defensible if and only if the checklist above is written down as tests — the same
justification shape lever already used for x/time.

**Gaps**: no source found quantifying the maintenance cost of a hand-rolled cookie
(incident postmortems, CVE counts for hand-rolled vs library cookies) — none located,
stated as a negative result. The `dancannon/gorethink`-style "which library should
lever import" comparison (securecookie vs chi/middleware vs gorilla/sessions) was not
done; only their shapes were observed.

---

## 5. The vocabulary trap

**Direct regret cases: not found.** I found no source in which a system named its
human session and its device/machine credential with the same word and publicly
regretted it. Stated plainly as a negative result.

What I did find — systems that explicitly separate the two in vocabulary and/or data
model (all verified fact unless noted):

- **Gitea**: three distinct words, three tables — `session` (browser), `access_token`
  (PAT, `models/auth/access_token.go`: "AccessToken represents a personal access
  token"), `auth_token` (device login: "Every device login creates a new auth token
  with an individual id and hash" — `services/auth/auth_token.go`). The DDL seen in
  the wild confirms `session` and `access_token` are separate tables with different
  shapes ([gist, downgrade DDL](https://gist.github.com/Leixb/5d80f0d940cd54f76f955c5781eba38a):
  `CREATE TABLE session (key TEXT PRIMARY KEY, data BLOB, expiry INTEGER)` vs
  `CREATE TABLE access_token (uid, name, token_hash, scope, ...)`). Even an open
  refactor proposal keeps them as named siblings: "`access_token`, `auth_token`,
  `two_factor`, `webauthn_credential`, `session`"
  ([go-gitea/gitea#38904](https://github.com/go-gitea/gitea/issues/38904) — verified
  fact).
- **Coder**: same table shape (`api_keys`) for both, but deliberately different
  product vocabulary with explicit lifetime semantics — "Short-Lived Tokens
  (Sessions)" vs "Long-Lived Tokens (API Tokens)" (`docs/admin/users/sessions-tokens.md`
  — verified fact). **Reasonable inference:** this is the closest thing to a
  deliberate navigation of the trap: the storage is shared, the words and the
  expiry policies are not.
- **AWS STS**: the counter-example — machine credentials are *called* sessions.
  "The AWS STS API operations create a new session with temporary security
  credentials that include an access key pair and a session token"
  ([Request temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_request.html)).
  "Session" there means a time-bounded machine credential, not a human browser
  state. No regret found; it is simply the opposite vocabulary choice from lever's
  glossary (verified fact re: the wording; whether it causes confusion is unsourced
  speculation — not claimed).
- **Slack**: separates by prefix class (`xoxb` bot / `xoxp` user / `xoxc`+`xoxd`
  browser-session pair), and third-party write-ups note the browser-session
  credential "is not a supported credential at all … it authenticates as a human
  being" — separation exists in the wild but is enforced by prefixes, not by
  service design ([allanninal.dev write-up](https://allanninal.dev/slack/invalid-auth-wrong-token-type);
  third-party source, reasonable inference not verified fact).
- **lever itself** already separates them in the glossary (`CONTEXT.md:49`) and in
  the ADR-0002 scoping argument; that is a local verified fact and the strongest
  anti-trap evidence in this report.

---

## Named gaps

1. authentik, actual-budget server, smallstep/certificates not examined (Angle 3
   partial by design; three services met the bar, coder being the only design-1c
   precedent examined).
2. No quantified cost data for hand-rolled vs library cookies (no CVE/incident
   statistics found).
3. The 4093-byte figure is folklore-grade (browser-vendor overhead lore); the
   citable facts are RFC 6265's 4096 *minimum* and oauth2_proxy's 4000 self-limit.
4. No normative source found on session *regeneration when a session gains
   ownership powers* (device-owner transition); only the authentication-time
   regeneration rules exist. Marked inference above.
5. ASVS v4 was quoted alongside v5.0 where the current cheat sheet itself references
   v5.0 text — the two editions differ (v4 has the `__Host-` L1 rule in V3.4.4; v5
   V7 is more documentation-driven). Both cited; lever should pick one edition
   explicitly when it writes its own requirement (not decided here).
6. Whether coder's `coder_session_token` query-parameter support has caused a real
   incident (log leakage) was not researched; the RFC 6750 warning is the only
   evidence cited.

## Source index

- OWASP Session Management Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- ASVS v4.0 V3 — https://github.com/OWASP/ASVS/blob/887a658212bcfa9eddeb6d195aa6bc30e61f9a46/4.0/en/0x12-V3-Session-management.md
- ASVS v5.0 V7 — https://github.com/OWASP/ASVS/blob/4a2c473d324adcaac13a4deb8acf945e684ab981/5.0/en/0x16-V7-Session-Management.md
- oauth2_proxy @ b5f2ba9e — `pkg/sessions/cookie/session_store.go`, `pkg/encryption/utils.go`, `pkg/apis/options/cookie.go`
- gitea @ 9cf23ed5 — `modules/session/*`, `modules/setting/session.go`, `services/auth/auth_token.go`, `services/auth/source/oauth2/store.go`
- coder @ e4dcd234 — `coderd/userauth.go`, `coderd/apikey/apikey.go`, `codersdk/client.go`, `coderd/database/migrations/000001_base.up.sql`, `docs/admin/users/sessions-tokens.md`
- gorilla/securecookie README — https://github.com/gorilla/securecookie (archived-then-revived history)
- draft-ietf-oauth-browser-based-apps-27 — https://datatracker.ietf.org/doc/html/draft-ietf-oauth-browser-based-apps
- RFC 6265 — https://www.rfc-editor.org/rfc/rfc6265 ; RFC 6750 §2.3 — https://www.rfc-editor.org/rfc/rfc6750
- headscale@0fdff0c (Lax-not-Strict commit) ; quarkus#30625 ; better-auth#5243 ; fosrl/pangolin#1740
- go-gitea/gitea#38904 ; AWS STS temp-credentials docs ; RFC 9700 — https://www.rfc-editor.org/rfc/rfc9700