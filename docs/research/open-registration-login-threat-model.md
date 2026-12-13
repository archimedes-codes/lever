# Open-registration attack surface: what a public login endpoint needs that a family tool does not

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

Angle research for the OIDC human front door. The premise under test: **lever is a
public product with open registration.** Any Google/GitHub/Authentik account
provisions a `users` row on first login. No allowlist, no invite, no approval.
Every account is a stranger's. lever will serve its own website (Go templates,
one binary).

Local baseline this report stands on: the `users` table exists with exactly
`id`, `oidc_subject UNIQUE`, `created_at`
(`internal/store/migrations/0002_users_and_owner.sql:47-51`) and its own comment
says "signup, OIDC and user provisioning are out of scope (ADR 0001), so nothing
populates `users` in this card" (`0002_users_and_owner.sql:18-19`) — the premise
change invalidates that comment. The rate limiter keys on a client address and
fails open on error (`internal/ratelimit/limiter.go:161`,
`internal/server/claim_budget.go:95-104`), and that key is attacker-writable via
`chimw.RealIP` (`internal/server/middleware.go:66`; GHSA-3fxj-6jh8-hvhx, recorded
as unclosed in `docs/research/pairing-abuse-protection-design.md` F5). The
"indistinguishable failure" convention lives at
`internal/store/store_pairing.go:329-334` (`errDeviceNotRevocable`).

Claims are marked **verified** (read directly / primary source fetched this run),
**inference** (reasoned from verified material), or **speculation**. Web
citations give URL + title; note that advisory databases are full of
2025–2026-dated CVEs in this corpus, which were taken at face value from the
advisory text and marked as first-party vendor text where possible.

---

## Q1. The authorization-code flow's requirements, normatively

All quotes below were taken from the fetched RFC texts this run
(rfc-editor.org plaintext), not from memory. **Verified.**

### 1.1 Redirect-URI matching — RFC 9700 §2.1 (the key one)

RFC 9700 (OAuth 2.0 Security Best Current Practice, BCP 240), §2.1:

> "When comparing client redirection URIs against pre-registered URIs,
> authorization servers **MUST** utilize exact string matching except for
> port numbers in localhost redirection URIs of native apps (see
> Section 4.1.3). This measure contributes to the prevention of leakage of
> authorization codes and access tokens (see Section 4.1). It can also help to
> detect mix-up attacks (see Section 4.4)."

§4.1.3 repeats and sharpens it:

> "This document therefore advises simplifying the required logic and
> configuration by using exact redirection URI matching. This means the
> authorization server **MUST** ensure that the two URIs are equal; see
> Section 6.2.1 of [RFC3986], Simple String Comparison, for details. The only
> exception is native apps using a localhost URI…"

And §4.1 explains why patterns are the enemy, with the wild already cited as
evidence:

> "This approach turned out to be more complex to implement and more error-prone
> to manage than exact redirection URI matching. Several successful attacks
> exploiting flaws in the pattern-matching implementation or concrete
> configurations have been observed in the wild."

Note the direction of the MUST: RFC 9700 phrases it as a duty of the
**authorization server**. When lever is the *relying party*, the mirror-image
duty (Q4) is community practice, not RFC text — but the §2.1 quote is what lever
must enforce when *it* acts as an AS in future, and it is the reason every
pattern-matching bug in Q2 exists. **Verified (quotes); inference (the
mirror-image framing).**

### 1.2 Open redirectors on the redirect endpoint — RFC 9700 §2.1, §4.11

§2.1:

> "Clients and authorization servers **MUST NOT** expose URLs that forward
> the user's browser to arbitrary URIs obtained from a query parameter (open
> redirectors) as described in Section 4.11. Open redirectors can enable
> exfiltration of authorization codes and access tokens."

§4.11.1 (client side — this is lever's role as RP):

> "Clients **MUST NOT** expose open redirectors. Attackers may use open
> redirectors to produce URLs pointing to the client and utilize them to
> exfiltrate authorization codes and access tokens… In order to prevent open
> redirection, clients should only redirect if the target URLs are allowed or
> if the origin and integrity of a request can be authenticated."

The countermeasure sentence in §4.11.1 is a "should", but the opening MUST NOT
is unconditional. A login route that takes a `?next=` / `returnTo` parameter is
exactly the §4.11 hazard. **Verified.**

### 1.3 CSRF on the callback — `state`, PKCE, `nonce` — RFC 9700 §2.1, §4.5.3, §4.7.1

§2.1:

> "Clients **MUST** prevent Cross-Site Request Forgery (CSRF). In this
> context, CSRF refers to requests to the redirection endpoint that do not
> originate at the authorization server, but at a malicious third party…
> Clients that have ensured that the authorization server supports Proof Key
> for Code Exchange (PKCE) [RFC7636] **MAY** rely on the CSRF protection
> provided by PKCE. In OpenID Connect flows, the nonce parameter provides CSRF
> protection. Otherwise, one-time use CSRF tokens carried in the state parameter
> that are securely bound to the user agent **MUST** be used for CSRF
> protection (see Section 4.7.1)."

The binding clause — the one every login-CSRF bug in Q2 violates — §2.1.1:

> "In any case, the PKCE challenge or OpenID Connect nonce **MUST** be
> transaction-specific and securely bound to the client and the user agent in
> which the transaction was started. Authorization servers are encouraged to
> make a reasonable effort at detecting and preventing the use of constant
> values for the PKCE challenge or OpenID Connect nonce."

So: for a public client like a browser-fronted lever RP, PKCE is a **MUST**
(§2.1.1: "Public clients **MUST** use PKCE [RFC7636]"); `state` bound to the
session is the fallback **MUST**; the nonce is a CSRF cover in OIDC but the ID
Token checks below are what make it load-bearing. **Verified.**

### 1.4 `iss` — RFC 9207 §2.4 (mix-up defense)

RFC 9207 (OAuth 2.0 Authorization Server Issuer Identification):

> "Clients that support this specification **MUST** extract the value of the
> `iss` parameter from authorization responses they receive if the parameter is
> present. Clients **MUST** then decode the value… and compare the result to
> the issuer identifier of the authorization server where the authorization
> request was sent to. This comparison **MUST** use simple string comparison…
> If the value does not match the expected issuer identifier, clients **MUST**
> reject the authorization response and **MUST NOT** proceed with the
> authorization grant."

RFC 9700 §2.1 makes the requirement conditional: a mix-up defense is
"**REQUIRED**" when a client interacts with more than one AS, and clients
"**SHOULD**" then use the `iss` parameter per RFC 9207. lever with one provider
(its own Authentik/Google) is at the boundary; the moment a second issuer
exists, RFC 9207 moves from "if supported" to mandatory practice. **Verified.**

### 1.5 ID Token claims — OpenID Connect Core 1.0 §3.1.3.7

Quoted from the fetched Core spec text. The RP **MUST**:

> "The Issuer Identifier for the OpenID Provider … **MUST** exactly match the
> value of the iss (issuer) Claim."
>
> "The Client **MUST** validate that the aud (audience) Claim contains its
> client_id value … The ID Token **MUST** be rejected if the ID Token does not
> list the Client as a valid audience, or if it contains additional audiences
> not trusted by the Client."
>
> "The current time **MUST** be before the time represented by the exp Claim."
>
> "The Client **MUST** validate the signature of all other ID Tokens according
> to JWS … The Client **MUST** use the keys provided by the Issuer."
>
> "If a nonce value was sent in the Authentication Request, a nonce Claim
> **MUST** be present and its value checked to verify that it is the same value
> as the one that was sent in the Authentication Request. The Client **SHOULD**
> check the nonce value for replay attacks."

`iat` is weaker: "The iat Claim **can** be used to reject tokens that were issued
too far away from the current time" — MAY-grade, client-specific. And RFC 9700
§4.5.3.2 closes the loophole the Q2 authlib CVE exploits: a client using nonce
for code-injection defense "**MUST** validate the nonce in the ID Token obtained
from the token endpoint" and "**MUST** ensure that, unless and until that check
succeeds, all tokens … are disregarded". **Verified.**

### 1.6 Confused deputy

Honest finding: **the literal phrase "confused deputy" does not appear anywhere
in RFC 9700 or RFC 9207** (verified by grep over both fetched texts, this run).
The concept exists in three places that matter here, all **verified**:

- RFC 9700 §4.4 (Mix-Up Attacks): an AS "under the control of the attacker"
  tricks "the client into sending those credentials to the compromised
  authorization server" — this is the deputy confusion RFC 9700 does regulate.
- The OIDC BCP family / RFC 8252 §4.4 use the term explicitly for native apps
  (loopback interfaces standing in for a registered client) — outside lever's
  browser flow. **Inference** that this is the "confused deputy" the question
  means; if it means mix-up, the RFC 9700 §4.4 quote above is the citation.
- RFC 9700 §2.6 carries the deployment-side cousin: "authorization servers
  **SHOULD NOT** allow clients to influence their client_id or any other claim
  that could cause confusion with a genuine resource owner."

### 1.7 Tokens in query strings — RFC 9700 §4.3, §2.1.2

> "Clients **MUST NOT** pass access tokens in a URI query parameter in the way
> described in Section 2.3 of [RFC6750]." (§4.3, countermeasures bullet)

and §2.1.2 on the implicit grant: use `response_type=code` so "access tokens are
not exposed in URLs". For lever this also governs the *callback itself*: the
authorization code arrives in lever's own query string, which is why the request
logger's "never the query string" rule (README, logging section) is a
load-bearing control, not a style choice. **Verified.**

---

## Q2. What actually breaks in the wild

Each row: advisory → bug → the lever-side decision that prevents it. All
advisories first-party vendor text or NVD text unless noted. **Verified** for
the bug description; the "prevents it" column is **inference**.

### 2.1 Redirect-URI prefix/wildcard matching → open redirect / token theft

- **CVE-2023-6927** — Keycloak < 23.0.4: clients with a redirect URI ending in
  `*` were matched by *prefix* comparison instead of the RFC-mandated "simple
  string comparison"; attacker-built authorization URLs bypassed validation and
  "could be exploited to steal a victim's authorization code or access token".
  https://securityblog.omegapoint.se/en/writeup-keycloak-cve-2023-6927 (writeup)
  and Red Hat/NVD records. The writeup quotes the BCP: "mandates that simple
  [string comparison]".
- **CVE-2024-1132** — Keycloak: "does not properly validate URLs included in a
  redirect… affects any client that utilizes a wildcard in the Valid Redirect
  URIs field". https://nvd.nist.gov/vuln/detail/CVE-2024-1132
- **CVE-2023-6291** — Keycloak: "redirect_uri validation logic… may allow a
  bypass of otherwise explicitly allowed hosts. A successful attack may lead to
  an access token being stolen". https://nvd.nist.gov/vuln/detail/CVE-2023-6291
- **CVE-2026-3872 / CVE-2026-7504** — newer Keycloak wildcard-redirect bypasses
  (Java URI parser disagreement on user-info `@`), same class.
  https://access.redhat.com/security/cve/cve-2026-3872,
  https://nvd.nist.gov/vuln/detail/CVE-2026-7504
- **CVE-2021-21291 / GHSA-4mf2-f3wh-gvf2** — oauth2-proxy `< 7.0.0`: allowlist
  domain `.example.com` matched by suffix, so `badexample.com` and
  `example.com` itself were allowed as redirect targets.
  https://github.com/oauth2-proxy/oauth2-proxy/security/advisories/GHSA-4mf2-f3wh-gvf2

**Lever-side prevention:** one hard-coded, exactly-compared callback URL
(`https://lever.example/auth/callback`, string equality, no wildcards, no
prefixes, no `?next=` passthrough). lever serves its own site, so it needs
*zero* configured redirect URIs — the URL is its own route. This is the single
cheapest MUST-to-own in the whole card.

### 2.2 `state` not bound to the session → login CSRF

- **CVE-2026-110008** — `@fastify/oauth2` 7.2.0–8.3.1: state/code-verifier
  cookies were set without a `Path` on a multi-segment login route but cleared
  at root path, so the state cookie survived the callback and "the documented
  single-use guarantee for the state value does not hold… letting the attacker
  drive their own authorization flow in the victim's browser and sign the victim
  in to the attacker's account (login CSRF)".
  https://api.osv.dev/v1/vulns/CVE-2026-110008
- **apache/infrastructure-asfquart issue #86** — "OAuth State Parameter Not
  Bound to User Agent Session (Login CSRF)": "Any HTTP client possessing a valid
  state value can complete the callback, regardless of whether it was the same
  user agent that initiated the authorization request… trick a victim into
  completing the attacker's OAuth flow, logging the victim in as the attacker."
  https://github.com/apache/infrastructure-asfquart/issues/86

**Lever-side prevention:** `state` generated per flow, stored server-side
bound to the pre-login session cookie, **consumed once** (delete in the same
transaction that accepts the callback — the consumed-atomically pattern the
community writes up; see Q5), short TTL. The pairing-claim precedent in the
tree — one code, one claim, `consumed_at IS NULL AND expires_at > now()`
(`internal/store/store_pairing.go` claimSQL per
`pairing-abuse-protection-design.md` F3) — is the same shape and already
tested.

### 2.3 `nonce` not validated

- **CVE-2026-114617 / GHSA-c5mf-xmp2-59rc** — authlib < 1.9.0:
  `parse_id_token()` reads `nonce_supported` **from the untrusted token**; when
  it is `false` the expected nonce is set to `None` and "nonce validation is
  skipped… A captured, validly signed ID token belonging to a victim can be
  replayed into an attacker-controlled session".
  https://github.com/authlib/authlib/security/advisories/GHSA-c5mf-xmp2-59rc —
  the lesson is not "validate the nonce" but "**never let the token influence
  the validation policy**" (CWE-294/347 class).
- **OSV GHSA-h2r5-x5m7-3935** — a Python OAuth2/OIDC library finding that the
  nonce was not bound to the session that started the login: "An attacker who
  gets a victim's authorization code before it is used can log in to the
  relying party as the victim… This is the exact case the OIDC nonce is meant
  to cover." https://osv.dev/vulnerability/GHSA-h2r5-x5m7-3935

**Lever-side prevention:** generate the nonce at login initiation, store it
next to `state` in the session, compare against the ID Token *from the token
endpoint*, and disregard all tokens until the check passes (RFC 9700 §4.5.3.2
MUST, quoted in §1.5 above). Never read any "should I check this?" flag from
the token itself.

### 2.4 `aud` / `iss` not checked (the 2024-era JWT-library incidents)

- **CVE-2024-51744 / GHSA-29wx-vh33-7x7r** — golang-jwt v4: `ParseWithClaims`
  can return a combined error; "If users only check for the `jwt.ErrTokenExpired`
  using `error.Is`, they will ignore the embedded `jwt.ErrTokenSignatureInvalid`
  and thus potentially accept invalid tokens." Fixed 4.5.1 by returning
  immediately on dangerous errors. https://github.com/golang-jwt/jwt/security/advisories/GHSA-29wx-vh33-7x7r
- **CVE-2025-30204** — golang-jwt: `ParseUnverified` allocation DoS on
  attacker-controlled token strings (fixed 5.2.2 / 4.5.2).
  https://nvd.nist.gov/vuln/detail/CVE-2025-30204
- **CVE-2020-26160** — jwt-go: `m["aud"]` of `[]string{}` made audience
  verification silently pass with `aud == ""`.
  https://nvd.nist.gov/vuln/detail/CVE-2020-26160
- **CVE-2022-23540** — node-jsonwebtoken ≤ 8.5.1: insecure default `none`
  algorithm in `jwt.verify()`; fixed in 9.0.0 by removing the default.
  https://nvd.nist.gov/vuln/detail/CVE-2022-23540
- **CVE-2024-37568** — authlib < 1.3.1: algorithm confusion; HMAC verification
  allowed with any asymmetric public key when `jwt.decode` is called without an
  explicit algorithm. https://nvd.nist.gov/vuln/detail/CVE-2024-37568
- The "authproto" of the brief: searched directly — `github.com/srcgod/authproto`
  has **no advisories** (deps.dev), and the ATProto `authproto` Ruby gem is
  unrelated. I found no 2024-era authproto JWT incident; treating it as a gap,
  not silently dropping it (see Gaps).

**Lever-side prevention:** these are exactly the arguments for the library
choice recorded in `docs/research/oidc-library-dependency-footprint.md` —
`go-oidc/v3` validates `iss`/`aud`/`exp` and pins signature verification to
keys "provided by the Issuer" per OIDC Core, instead of a general-purpose JWT
library whose error semantics are the CVE. If lever ever touches token parsing
directly: explicit algorithm allowlist, no `ParseUnverified`, and error checks
that treat signature failure as fatal before anything else.

---

## Q3. Open-registration abuse — three different things

### 3a. Login-flow abuse (normative-ish, mostly community practice)

- **`state` flooding.** A state value stored server-side per flow is a
  per-flow allocation an attacker can drive. lever's own precedent: the claim
  budget bounds "the RESOURCE cost of a wrong guess… a transaction and two round
  trips against a 10-connection pool" (`claim_budget.go:60-67`) — the same
  reasoning applies to a state table: bound it per client address and give rows
  a short TTL, swept by the same background-goroutine pattern the design doc
  already mandates (`pairing-abuse-protection-design.md`, design §1: ctx-joined
  sweeper owned by `cmd/lever`). **Community practice** for the binding;
  **inference** for the budget transfer.
- **Forcing discovery/JWKS fetches per request.** RFC 9700 §2.6 RECOMMENDS
  metadata use "so that security features… can be enabled automatically";
  the abuse angle is that every `/login` hit could trigger an outbound
  discovery fetch. Mitigation is caching the discovery doc and JWKS at startup
  and on rotation — **community practice**; no RFC number for it. **Verified**
  that RFC 9700 does not require per-request fetching.
- **Callback amplification / provider-side limits lever would hit.**
  First-party numbers, both **verified** this run:
  - GitHub: "If an app signs the user in ten times within one hour, the next
    sign in within the same hour will require re-authorization of the
    application" — a per-app-per-user 10 sign-ins/hour limit, explicitly framed
    as anti-infinite-loop abuse control.
    https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/rate-limits-for-oauth-apps
    — "Rate limits for OAuth apps - GitHub Docs".
  - Google: "applications that use OAuth and Google Identity have certain quota
    restrictions… A new user authorization rate limit that limits how quickly
    your application can get new users. A total new user cap." Exceeding it
    surfaces as `403: rate_limit_exceeded`.
    https://support.google.com/cloud/answer/9028764 — "OAuth Application Rate
    Limits". Google Health's docs add an "OAuth token grant rate limit… 10,000
    user sign-ups or re-authentications within a 24-hour sliding window" figure
    (https://developers.google.com/health/rate-limits, first-party but
    product-specific — mark as such).
  The consequence for lever is inversion-of-control: **the provider, not lever,
  is the natural throttle on how fast strangers can arrive**, and an open
  registration product that trips Google's new-user limit is a Google problem
  with lever's UX attached. **Inference.**

### 3b. Provisioning abuse (community practice, clearly separate)

This is the one the premise change actually creates. Sources, all community
practice:

- OWASP classifies bulk account creation as **OAT-019** in its Automated
  Threats handbook (https://owasp.org/www-project-automated-threats-to-web-applications/assets/oats/EN/OAT-019_Account_Creation.pdf),
  with signals "unusually high account-creation rates, incomplete profiles, and
  accounts that remain unused" — signals, not proof.
- OWASP Bot Management cheat sheet: "Rate limiting is the foundational control.
  Apply it at multiple keys, not just IP" — per IP (a floor), per session, per
  authenticated identity, per endpoint, per ASN.
  https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html
- Practitioner guidance that signup ≠ login: "Do not mistake login throttling
  for registration protection… Keep registration limits distinct from limits on
  actions that deliver value" (https://sekin.in/laravel-signup-middleware-how-to-assess-and-respond-to-risk;
  https://cybersapien.xyz/writings/2026/07/02/signup-is-a-production-surface —
  tier 2/3, consistent with OWASP).

**Does the `users` table join the unbounded-growth problem of `tsk_53979621`
(pairing-code sweep)? My honest answer: no, with one caveat.** The argument:

- `pairing_codes` is *inherently* ephemeral — every row is minted to die
  (`expires_at`, partial live index at `0001_init.sql:57-59`) and no sweep
  exists, so the table grows without bound under any usage. That is why the
  card exists.
- A `users` row is created **once per human per identity** — the row is
  keyed by `oidc_subject UNIQUE` (`0002_users_and_owner.sql:49`), so
  re-login is an upsert-no-op, not growth. Human population is a slow,
  naturally bounded quantity. Under *benign* open registration, `users` is
  bounded by "number of strangers who ever existed", which is the same kind of
  bound `devices` has.
- The caveat: under *adversarial* open registration that bound is attacker-
  choosable — every Google account is free, so `users` growth is bounded only by
  the attacker's account inventory. That is provisioning abuse (3b), and the
  controls above (multi-key rate limits at the login-initiation route, which is
  also the provisioning gate in a first-login-provisions model) are the answer;
  a sweeper is not. A `created_at` index (none exists today; the migration
  says "Add one when a query needs it", `0002_users_and_owner.sql:78-80`) is
  what a "signups per hour" anomaly query would need. **Inference**, argued from
  the schema as read.
- What must be indexed or swept if lever does provision on login: nothing
  swept; possibly a `created_at` index for monitoring; and the
  `oidc_subject UNIQUE` constraint is the natural idempotency key that makes
  "create or load" a single statement (upsert), which lever's claim path
  already demonstrates the pattern for.

### 3c. Enumeration (community practice; lever's own convention already answers it)

Does a mint/list surface leak which subjects exist? lever's list route is
device-scoped and auth-required, so today nothing enumerates subjects; but the
question is about the *login route's* future behaviour. The tree's own
convention is the precedent: `errDeviceNotRevocable` deliberately collapses
"unknown or already revoked" into one error
(`internal/store/store_pairing.go:329-334`), and the claim route collapses
expired/unlabelled/never-inserted into one 410 `code_unusable`
(`claim_budget.go:37-39`). The login analogue: a callback for a subject lever
has never seen must be **indistinguishable** from one that fails validation —
same status, same body, same timing envelope — because "provision" vs "reject"
is exactly the distinction an enumerator wants.

- OWASP Authentication Cheat Sheet: an application "must respond with a generic
  error message regardless of whether… The account does not exist"
  (https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
  — and warns the HTTP status code itself can leak.
- OWASP WSTG §4 Testing for Account Enumeration
  (https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/03-Identity_Management_Testing/04-Testing_for_Account_Enumeration_and_Guessable_User_Account.html).
  All **community practice**; there is no RFC requirement here. Be honest
  about that: nothing normative says a login callback may not 404.

---

## Q4. The redirect-URI allowlist, concretely

**For a server that serves its own website, "the allowlist" is one entry: its
own callback route.** There is no per-client registration table to build, no
admin UI, no database of redirect URIs — lever is simultaneously the RP and the
origin of the redirect target. The failure mode when it is wrong is the Q2
list: prefix/wildcard/suffix matching that lets a code or token go somewhere
else. The cheapest correct implementation is a compile-time or config-time
constant compared with `==` after `url.Parse` round-trip (exact string
comparison per RFC 3986 §6.2.1, per RFC 9700 §4.1.3), rejecting anything
containing `\r\n` (the argo-cd code below shows why that check exists).
**Verified for the cited implementations; inference for the recommendation.**

Real implementations, with permalinks:

1. **dexidp/dex** — exact, structural equality. `ValidRedirectURL` compares
   with `reflect.DeepEqual(ru, *rURL)` against a configured list; no prefixes,
   no patterns. https://github.com/dexidp/DEX/blob/v0.6.1/client/client.go
   (v0.6.1 tag — permalink).
2. **argoproj/argo-cd** — scheme+host mandatory equality, plus a path-containment
   rule and a CRLF guard: "the protocol and host (including port) have to match
   and if allowed path is not '/', redirectURL's path must be within allowed
   URL's path"; `strings.ContainsAny(r.Path, "\r\n")` → false.
   https://github.com/argoproj/argo-cd/blob/master/util/oidc/oidc.go —
   `isValidRedirectURL`. (Master permalink; the function has moved versions —
   mark as master-tracking.)
3. **oauth2-proxy** — config-file allowlist, and its bug history is the warning:
   `--whitelist-domain` documented as "allowed domains for redirection after
   authentication. Prefix domain with a `.` to allow subdomains", configured in
   `/etc/oauth2-proxy.cfg` via `--config`
   (https://github.com/oauth2-proxy/oauth2-proxy/blob/825ff5544ddeed2b4a0113666b9c4da6487c431d/docs/configuration/configuration.md
   — permalinked commit). The suffix-matching implementation shipped
   CVE-2021-21291 (Q2 §2.1). Where the list lives: **config file / CLI**, not
   a database.
4. **authentik (as the AS lever will face)** — the counter-example of what not
   to do: regex-matched redirect URIs by default, then CVE-2024-52289 ("When no
   Redirect URIs are configured in a provider, authentik will automatically use
   the first `redirect_uri` value received as an allowed redirect URI, without
   escaping characters that have a special meaning in regex"), fixed by a
   backwards-incompatible migration to explicit per-URI matching modes
   (`strict` / `regex`).
   https://docs.goauthentik.io/security/cves/CVE-2024-52289 — "CVE-2024-52289 |
   authentik". Its current docs: "Strict — the URI must be identical, character
   for character… Strict matching is what you want almost always"
   (https://docs.goauthentik.io/add-secure-apps/providers/oauth2 — "OAuth 2.0
   provider | authentik").

The surveyed spread — exact (dex), exact-with-path-rule (argo-cd), domain
list (oauth2-proxy), per-entry mode (authentik) — supports one conclusion:
**for lever's topology the answer is exact match against its own URL, and the
whole "where does the list live" question reduces to "a constant, or one
`LEVER_` env var defaulting to `LEVER_BASE_URL`-derived"**, consistent with the
env-only config rule (README, Configuration section; "There is no config file").
**Verified for the four implementations; inference for lever's shape.**

---

## Q5. Rate limiting a login route with lever's own tooling

**The exposure, restated locally.** `internal/ratelimit` keys on a client
address handed in by the caller (`limiter.go:161` — `Allow(ctx, key, now)`),
the caller passes `r.RemoteAddr` (`claim_budget.go:89`), `chimw.RealIP` sits
unconditionally in the chain (`middleware.go:66`) and mutates `RemoteAddr` from
the leftmost `X-Forwarded-For` with no trust check (GHSA-3fxj-6jh8-hvhx; F5 of
`pairing-abuse-protection-design.md`). The limiter also **fails open** on
limiter error (`claim_budget.go:95-104`) — a deliberate choice for a route "that
has no other way in"; a login callback arguably has no other way in either, but
the honest note is that fail-open is only safe when the thing being protected
is strong without the budget, which for a state table is a TTL, not the budget.

**Does anyone rate-limit the authenticated callback? The honest answer is
no — and I could find the pattern that says so plainly:**

- The surveyed first-party and practitioner guidance all puts the limit on
  **initiation** and the *correctness* burden on the callback:
  - TanStack Router's auth-server primitives: "For OAuth authorization-code
    flow, generate a one-time `state` (CSRF defense) and a PKCE verifier… Store
    both in a short-lived signed cookie keyed to this exact login attempt. In
    the callback handler, verify the cookie state matches… and exchange the
    code… If state is missing or doesn't match, abort." Rate limiting appears
    one section later and about *login/password endpoints*: "A login endpoint
    without rate limiting is a credential-stuffing target."
    https://tanstack.com/start/latest/docs/framework/react/guide/authentication-server-primitives
    — "Auth server primitives" (community practice; the password-endpoint
    distinction is the tell — callbacks are not credential submission).
  - GitHub's own anti-abuse model limits **sign-ins**, i.e. authorize
    initiations that mint tokens ("If an app signs the user in ten times within
    one hour…", Q3a citation) — the provider rate-limits the flow's *entry*,
    not the provider's callback back to the app.
  - The draft that supersedes/updates RFC 9700 (OAuth security topics update)
    states the callback duty as binding + validation, not throttling: "the
    client **MUST** validate the binding of any newly fixated authorization
    session (conveyed via `state` or the pre-authorization URL) to the existing
    user session… that initiates the OAuth flow, before proceeding with the
    access token request."
    https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics-update-02
    — draft-ietf-oauth-security-topics-update-02 (IETF draft, i.e. pre-BCP;
    mark accordingly).
- What *is* rate-limited on the callback path in the wild is failure *logging*,
  not the request: oauth2-proxy GHSA-hhqp-vx7f-5c6m fixed the callback's
  error path dumping full requests (with credentials) into logs.
  https://github.com/oauth2-proxy/oauth2-proxy/security/advisories/GHSA-hhqp-vx7f-5c6m
  — "Credential disclosure through OAuth callback error logging". Corroborates
  lever's own rule that the callback's failure record must be fixed-vocabulary
  like `claimRejected` (`claim_budget.go:120-166`). **Verified as advisory;
  inference as pattern.**

**So, plainly:** nobody rate-limits the callback as the primary control; they
rate-limit login *initiation* (per IP, per account, per app-at-the-provider)
and make the callback's correctness rest on `state` bound to the session,
PKCE, and one-time consumption. If lever adopts its own `internal/ratelimit`
for login, the shape that follows is:

1. Mount a budget on **`GET /auth/login` (initiation)** — the route that
   allocates the state row and can trigger provider traffic — keyed on the
   client address, accepting the same RealIP caveat the claim budget carries.
   The claim budget's numbers (burst 5 / 2m) are for 256-bit codes; a human
   re-trying a botched login needs more headroom, so the numbers are lever's
   risk decision again, exactly as `pairing-abuse-protection-design.md` F2
   already established for itself. **Inference.**
2. The **callback** gets no per-address budget but gets: one-time `state`
   consumption (bounded table, short TTL, swept), the fail-loud single audit
   record shape (`claimRejected`'s five fields, minus any code-shaped value),
   and — the part that matters *because* the key is spoofable until
   `tsk_bdee67d5` lands — no security property that depends on the address.
   The claim doc already says a spoofable-key budget "produces a false sense of
   coverage"; the login callback should therefore have **no** address-keyed
   control at all until RealIP is fixed, only the session-bound one-time state.
   **Inference, argued from verified F5 text.**

   > **Closed by ADR 0004 (2026-12-12).** The "until `tsk_bdee67d5` lands" clause no longer has a
   > future tense: that card landed, `internal/server/clientip.go` resolves the client address
   > behind `LEVER_TRUSTED_PROXIES` (believing `X-Forwarded-For` only from a declared peer), and
   > lever never terminates TLS — a decision, not a deferral. The advice in this item still reads
   > correctly for a *new* address-keyed control; it just no longer waits on anything.
3. Google/GitHub limits (Q3a) sit behind lever as a provider-side backstop
   lever does not control — do not design as if they protect lever's database.

---

## Evidence — credibility notes

- **Tier 1, read directly this run:** RFC 9700 and RFC 9207 full texts
  (rfc-editor.org plaintext, quoted in §1); OpenID Connect Core 1.0 §3.1.3.7
  (fetched from openid.net); the lever tree at commit `0bbb940` (README,
  `claim_budget.go`, `limiter.go`, `0002_users_and_owner.sql`,
  `store_pairing.go`, `middleware.go`, the two existing research docs).
- **Tier 1, vendor first-party:** GitHub Docs (OAuth app rate limits), Google
  support answer 9028764 (OAuth Application Rate Limits), oauth2-proxy GHSA
  advisories, golang-jwt GHSA-29wx-vh33-7x7r, authentik docs CVE page,
  Red Hat/NVD CVE records (NVD is a aggregator; the *statements* quoted are
  Red Hat's).
- **Tier 2/3, practitioner:** the Keycloak CVE-2023-6927 writeup
  (securityblog.omegapoint.se), TanStack auth-primitives guide, sekin.in /
  cybersapien.xyz signup-abuse posts, dev.to OAuth-callback posts, OWASP cheat
  sheets and WSTG (community, but the canonical ones), the
  draft-ietf-oauth-security-topics-update draft (pre-normative).
- **Claims deliberately NOT attributed to a source:** the decision to key the
  login budget on initiation rather than callback (synthesis of F5 + the
  surveyed pattern, not a citation); the "users table is naturally bounded"
  argument (argued from the schema, Q3b); the redirect-URI one-constant design
  for lever (Q4, inference from the four implementations).

## Unresolved contradictions

1. **RFC 9700 §2.1 assigns redirect-URI matching to authorization servers as a
   MUST; no BCP text states the mirror MUST for relying parties validating
   their own callback.** The community treats exact matching as universal, but
   strictly the RP-side requirement in the tree's own citation chain is
   inference, not quoted norm.
2. **"Confused deputy" is not in RFC 9700/9207** despite the question's
   framing; the closest normative content is mix-up (§4.4) and RFC 9700 §2.6's
   "clients to influence their client_id" SHOULD NOT. If the intended reference
   is RFC 8252 §4.4 or the OAuth Web Messages draft, that needs its own
   verification pass — flagged, not silently substituted.
3. **Google's numbers disagree across first-party pages**: the Cloud support
   answer describes the new-user limit qualitatively; developers.google.com/health
   gives "10,000 sign-ups per 24h sliding window" for a specific product. I
   could not confirm a single universal Google number; treat 10k/24h as
   product-scoped, not platform-wide.
4. **Fail-open vs fail-closed.** lever's claim budget fails open
   (`claim_budget.go:95-104`) because the route has no other way in. Whether a
   login *initiation* budget should fail open the same way is a real design
   fork the surveyed material does not adjudicate: TanStack-style guidance is
   silent; availability argues open, state-table-exhaustion argues closed.
   Unresolved.

## Gaps

1. **No verified 2024-era "authproto" JWT incident exists** — searched; the
   Go module `srcgod/authproto` has no advisories (deps.dev) and ATProto's
   authproto is a Ruby SDK. If the brief meant a different library, it was not
   found; the golang-jwt/jsonwebtoken/algorithm-confusion class is covered in
   §2.4 regardless.
2. **No surveyed system was found that publishes a *number* for login-
   initiation rate limiting** that lever could cite as a precedent value. NIST
   800-63B's 100-failures figure (from F2 of the pairing design) is about
   credential submission, not OAuth initiation. Any number lever picks is
   lever's own risk decision, in the same register as the pairing design's
   10-per-TTL.
3. **Provisioning-abuse precedent for *federated* open registration** (as
   opposed to email+password signup) is thinner than for password signup: the
   OWASP OAT-019 material presumes form signup. Whether Google-account-farming
   changes the control set (it plausibly shifts abuse upstream to Google's
   new-user caps, Q3a) is **speculation** and was not further researched.
4. **The JARM / `request` object and push-authorization variants** were out of scope and
   unexamined; if lever later uses JARM, RFC 9700 §4.4.2.1's iss handling
   needs a pass.
5. **Timing side-channels on the provisioning path** (does "known subject" vs
   "new subject" take measurably different time — upsert vs insert, provider
   userinfo fetch) were not measured; OWASP flags exactly this class and the
   login route's shape would need a constant-work review before claiming Q3c's
   indistinguishability is real. **Gap, flagged for the implementation card.**