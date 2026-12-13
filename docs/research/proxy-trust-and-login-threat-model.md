# Proxy trust and the login threat model

> **Citation banner (added 2026-12-13):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

Angle research feeding card `tsk_bdee67d5` (#12, TLS and deployment topology) **and** the
OIDC human front-door card. Written to read from either side: #12 owns the topology, the
OIDC card owns the login routes, and this report is the seam between them — the client
address a login route would key on is the same one `POST /v1/pairing/claim` keys on today.

Tree: `main` at `0bbb9403a5424ca4859517c2a62994be3a79c1d5`. All `path:line` citations are
from this tree; library citations are permalinks at the tagged SHA or the local module
cache, which holds the pinned versions.

## 0. What the tree actually does today (verified)

- `chimw.RealIP` is mounted in the **global** chain, second position, so it runs on every
  request including `/healthz` — `internal/server/middleware.go:64-70`
  (`requestID, chimw.RealIP, requestLogger(logger), recoverer(logger), chimw.Compress(...)`);
  the chain is applied by `internal/server/routes.go:34-37`.
- chi's pinned version is v5.2.3 — `go.mod:6`.
- The claim limiter keys on the resolved address: `internal/server/claim_budget.go:89`
  (`s.deps.Limiter.Allow(r.Context(), r.RemoteAddr, time.Now())`).
- The request log and the claim-rejection audit record both log the resolved address:
  `internal/server/middleware.go:146` (`"remote", r.RemoteAddr`) and
  `internal/server/claim_budget.go:167`.
- `README.md:141-143` says: "`RealIP` trusts `X-Forwarded-For`, `X-Real-IP` and
  `True-Client-IP`, which is only correct behind a reverse proxy that overwrites them.
  Direct-exposed deployments should strip those headers at the edge." **Verified accurate**
  against source (§1.1) — with one refinement about *which* of the three is worst.
- `README.md:161-164`, `ARCHITECTURE.md:192-195` and `internal/ratelimit/limiter.go:72-79`
  all record the exposure and the card that will close it (`tsk_bdee67d5`);
  `docs/research/pairing-abuse-protection-design.md` §F5 (`:135-168`) is the fullest prior
  treatment, including the GHSA. No doc claims it is closed.

  > **Closed by ADR 0004 (2026-12-12).** `tsk_bdee67d5` landed and the exposure is closed, so
  > "no doc claims it is closed" is no longer a true description of the tree:
  > `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md` records it. `internal/server/clientip.go`
  > resolves the client address behind `LEVER_TRUSTED_PROXIES`, and lever never terminates TLS —
  > a decision, not a deferral. The three cited files were the ones updated.
- lever has no TLS listener and no cookies today: `internal/server/server.go:206-222`
  (`newHTTPServer` sets no `TLSConfig`; `Serve` dials plain TCP at `:214`), and
  `grep -rn 'cookie\|Cookie' internal/ cmd/ --include='*.go'` (non-test) returns nothing.
  The session-cookie question is entirely prospective, for the OIDC card.
- `CONTEXT.md:24-31` defines **client address** as "the network address lever believes a
  request came from … the address a *trusted* proxy resolved, not merely an address a
  client asserted: when no trusted hop is configured it is the TCP peer," and says a client
  address "identifies a *route*, never a person: keying an abuse control on it is a rate
  bound, not an identity." This report uses that vocabulary throughout. Note the
  glossary's definition is the *target state*; the code today resolves the client address
  from whatever the attacker sent.

### 0.1 chi v5.2.3 `RealIP`, read from source

The pinned source, from the module cache
(`~/.go/pkg/mod/github.com/go-chi/chi/v5@v5.2.3/middleware/realip.go`), byte-identical to
the permalink [github.com/go-chi/chi v5.2.3, `middleware/realip.go`,
SHA `9b9fb55def404397748a9fc7e044efe9db1d618e`](https://github.com/go-chi/chi/blob/9b9fb55def404397748a9fc7e044efe9db1d618e/middleware/realip.go):

```go
// realip.go:42-56
func realIP(r *http.Request) string {
	var ip string

	if tcip := r.Header.Get(trueClientIP); tcip != "" {   // True-Client-IP
		ip = tcip
	} else if xrip := r.Header.Get(xRealIP); xrip != "" { // X-Real-IP
		ip = xrip
	} else if xff := r.Header.Get(xForwardedFor); xff != "" { // X-Forwarded-For
		ip, _, _ = strings.Cut(xff, ",")                    // LEFTMOST entry
	}
	if ip == "" || net.ParseIP(ip) == nil {
		return ""
	}
	return ip
}
```

and the wrapper (`realip.go:31-40`):

```go
func RealIP(h http.Handler) http.Handler {
	fn := func(w http.ResponseWriter, r *http.Request) {
		if rip := realIP(r); rip != "" {
			r.RemoteAddr = rip            // mutates in place; no port appended
		}
		h.ServeHTTP(w, r)
	}
	return http.HandlerFunc(fn)
}
```

Exact behaviour, **verified**:

1. **Precedence**: `True-Client-IP` first, then `X-Real-IP`, then `X-Forwarded-For`.
   First non-empty header wins; within `X-Forwarded-For` the **leftmost** comma-separated
   value is taken (`strings.Cut(xff, ",")`).
2. **Trust**: none. `net.ParseIP` is an *is-it-an-address* check, not a trust check — it
   validates syntax, not provenance. There is no trusted-peer list, no right-to-left walk,
   no hop count anywhere in the file.
3. **When no header is present** (or the value is not an IP literal): `realIP` returns
   `""`, the wrapper leaves `r.RemoteAddr` untouched, and the address is the TCP peer that
   `net/http` set — the correct fail-safe for that one case. The failure mode is not
   "no header means broken"; it is "**any** header means overridden."
4. **Port handling quirk** (verified): on the header paths lever's key becomes a bare IP
   with no `:port` (the raw header text is assigned to `RemoteAddr`); on the TCP-peer path
   it is `IP:port`. Two shapes for one field, which matters for any consumer that parses
   it — `internal/ratelimit` treats the string opaquely, so it is unaffected today.
5. The upstream doc comment itself warns: "You should only use this middleware if you can
   trust the headers passed to you … If your reverse proxies are configured to pass along
   arbitrary header values from the client, or if you use this middleware without a reverse
   proxy, malicious clients will be able to make you very sad" (`realip.go:26-30`).

`README.md:141`'s "trusts `X-Forwarded-For`, `X-Real-IP` and `True-Client-IP`" is
accurate; the refinement is that for `X-Forwarded-For` it takes the *leftmost* value —
the value a client controls entirely — and `True-Client-IP`/`X-Real-IP` are *single-value*
headers whose trust story depends on whether the edge overwrites them.

## Q1. Why an attacker-writable client address is worse for a login route than for a claim route

### 1.1 The claim budget bounds the attacker's own rate — and only that

For `POST /v1/pairing/claim` the exposure is bounded and, in lever's own words, honest:
an attacker who renames their client address via `X-Forwarded-For` resets their token
bucket and gets a fresh `LEVER_CLAIM_BURST` attempts, while burning two round trips and a
transaction against the 10-connection pool per guess (`docs/research/pairing-abuse-protection-design.md`
F4/F5; `internal/ratelimit/limiter.go:13-18`). The thing being defended — 256-bit pairing
codes — is unhurried by any rate at all. The spoofing cost to the attacker is one header.
The residual harm is: (a) the per-address budget is not a budget, it is a suggestion;
(b) the per-address *map* becomes an attacker-chosen key space (every distinct header
value creates an `entry`, bounded only by `Sweep`); (c) the audit record's `remote` field
lies. All three are logged as known (`ARCHITECTURE.md:192-195`). **Verified — the tree is
consistent that this reduces exposure without closing it.**

One amplification the prior docs do not spell out (**inference**): the leftmost-XFF
control means renaming costs *less* than rotating — an attacker can rotate on every single
request (`X-Forwarded-For: <random>, …`) and the limiter never sees two requests from the
same key twice. `ratelimit.Memory`'s ~112 B/entry sizing (`limiter.go:100-107`) is
computed for a realistic address population, not for one entry per request; the sweeper
bounds the memory but the bound is wall-clock, not request-count.

### 1.2 The login route: the same key, load-bearing controls

A publicly-registered OIDC login (the OIDC card's front door) introduces controls that
are *all keyed on, or defended by, the client address*, and every one of them inherits
the renameability. Open registration means the attacker needs only an ordinary provider
account — no stolen credential, no privileged position — which makes every attack below
**available to anyone, trivially** (verified for the premise: open registration is the
OIDC card's stated shape; the attacks themselves are inference from it plus the
verified `RealIP` behaviour).

| # | Attack | What the attacker achieves | Which lever-side control fails, and why |
|---|---|---|---|
| L1 | **Login rate-limit evasion** — one new `X-Forwarded-For` per request (or per batch) | Unlimited passwordless/OIDC login attempts against the front door; brute-forcing whatever *is* address-limited (e.g. a future verification-code path, `state`-exhaustion) | Any limiter keyed on the client address — the exact `ratelimit.Limiter` seam lever already has — keyed on an attacker-written string. Same failure as the claim budget, but the thing behind it (a session, a provider round trip) is expensive, and the audit log below makes the evasion *invisible* rather than merely present. |
| L2 | **Audit-trail poisoning** — log every sign-in under chosen addresses | "Who signed in from where" is unanswerable for a determined attacker; blue-team IP-tracing, geo-attribution, and any future anomaly detection keyed on the login log are defeated. The claim-rejection precedent shows how much weight lever puts on the `remote` field (`claim_budget.go:160-167` explicitly documents that it records the post-`RealIP` value). | The request logger's `"remote"` field (`middleware.go:146`) and any future sign-in audit record inherit the same value. CONTEXT.md: a client address identifies a *route*, never a person — but a *fabricated* client address doesn't even identify the route; it identifies nothing. |
| L3 | **DoS framing** — forge the victim's address on abusive traffic | The abusive route is attributed to a third party; operators chasing the `remote` field burn time on an innocent party; in a multi-tenant deployment this can get a victim IP blocked by an upstream that *does* key on the recorded value | Same log fields. Worse than the claim case because a login audit trail is the one place lever will promise provenance ("who signed in"), and that promise is false at the exact moment it is consulted (an incident). |
| L4 | **Per-tenant or per-route quota bypass** — rename between attempts | If any login-adjacent control is keyed on client address (e.g. rate-limiting the `/v1/pairing/code` mint path per address, or future CAPTCHA/step-up triggers keyed on address), the attacker steps around it by rewriting one header | The same resolution point; there is no second, honest address to fall back to, because `RealIP` overwrote `RemoteAddr` before the control ran. |
| L5 | **`state` binding games** — split the login across addresses, or pair a `state` the attacker never got from a browser | The OAuth `state` check is about *browser* binding (the cookie vs the callback), not IP; a well-built OIDC implementation should NOT bind `state` to client address. But many hand-rolled implementations *do* add address-matching as defence-in-depth (the prior research found exactly this pattern in real services — `docs/research/human-session-designs.md:209-211` on fixation, and coder's session store). If lever's OIDC card adds address-checking of `state` on top of the stdlib, the check is void against a renamer, and worse, its *presence* invites the false confidence that the login is bound to something. | No lever-side control fails yet — the attack is a design trap for the OIDC card. **Speculation** about what the card will build; stated so the card does not build it. The correct binding for `state` is the one lever already has: an HttpOnly cookie the attacker's rename cannot reach. |
| L6 | **Redirect-URI check confusion** — none directly | The redirect-URI check is about the `redirect_uri` *parameter* against the registered set; it is not client-address-keyed and a renamer does not weaken it. The adjacent risk: if lever logs or rate-limits *callback* requests by client address (an easy mistake, since callbacks carry the user's `state`), L1/L2 apply to the callback path too. | The redirect-URI check itself is **not** affected by client-address spoofing (verified by construction — it compares parameter values, not addresses). Flagged so the OIDC card does not assume address-keyed anything near the callback. |
| L7 | **`X-Forwarded-Proto` sibling attack** (see Q3) — forge the scheme | If lever decides "is this request secure?" (for `Secure` cookies, HSTS, or a same-origin check) from a spoofable header, the attacker downgrades-or-upgrades the perceived scheme of their own traffic | Not present in the tree today (no TLS, no cookies — verified §0), but this is the *same* trust gap one field over, and #12 owns it. |

The structural difference from the claim route, in one line: **on the claim route a
spoofed client address costs the attacker their own rate bound; on the login route a
spoofed client address costs lever its rate bound, its audit trail, and (if the OIDC card
adds it) a defence the card will believe it has.** The attacker's cost is identical — one
header — because open registration means there is no account to lose.

### 1.3 What `RealIP` specifically hands the attacker today

Three headers, not one (`realip.go:45-51`): `True-Client-IP: 1.2.3.4` alone beats a real
`X-Forwarded-For` the proxy might set, and `X-Real-IP` beats XFF too. The README's "only
correct behind a reverse proxy that overwrites them" is therefore *three* overwrite
requirements plus one ordering guarantee (the proxy must overwrite all three, or lever
falls through to a client-supplied one). `docs/research/pairing-abuse-protection-design.md`
F5 already cites [GHSA-3fxj-6jh8-hvhx](https://github.com/advisories/GHSA-3fxj-6jh8-hvhx)
(affected `chi/v5 >= 5.2.1, < 5.3.0`, patched 5.3.0, CVSS 6.9 Moderate, CWE-290/345;
impact names "Rate Limiting Evasion: Circumventing rate limiters that use `RemoteAddr` as
a key") — **verified** against the advisory page. chi v5.5.0, also in the local module
cache, marks `RealIP` **Deprecated** with the text "vulnerable to IP spoofing — it mutates
`r.RemoteAddr` to the leftmost `X-Forwarded-For` value, or to True-Client-IP / X-Real-IP
whether or not your infrastructure actually sets them"
([permalink, SHA `3a33ba578e0dd93444e0ff386cc26e665d92e31e`](https://github.com/go-chi/chi/blob/3a33ba578e0dd93444e0ff386cc26e665d92e31e/middleware/realip.go),
lines 20-29) and ships the replacements — verified locally and at the permalink.

## Q2. The correct mechanism, normatively and in practice

### 2.1 Neither `net/http` nor chi v5.2.3 has a trusted-proxy concept — verified

- **Go's `net/http`** (GOROOT of the toolchain that built this tree, go1.27.5): the only
  place `net/http` touches forwarding headers is `httputil/reverseproxy.go:62-99`
  (`ProxyRequest.SetXForwarded`, which *writes* `X-Forwarded-For/-Host/-Proto` on the
  outbound side). `grep -ci 'x-forwarded\|trusted prox'` over
  `$GOROOT/src/net/http/{server,request,response,header,cookie}.go` returns **0** for
  every one of them. `Request.RemoteAddr`'s contract (`request.go:290-297`): "The HTTP
  server in this package sets RemoteAddr to an 'IP:port' address before invoking a
  handler" — the peer, full stop. **Verified: no built-in trusted-proxy concept.**
  The long-standing request to at least do *something* about the footgun is
  [golang/go#51493](https://github.com/golang/go/issues/51493) (opened Mar 4 2022 by
  Adam Pritchard, "misuse of X-Forwarded-For … by rate limiters"); it remains an
  open `NeedsInvestigation` issue — there is no resolution in favour of a stdlib
  trusted-proxy API as of this writing. **Verified** (issue state fetched).
- **chi v5.2.3 `RealIP`**: no trusted-hop list — the full file is quoted in §0.1;
  there is nothing else in it. The *fix shipped in chi v5.5.0* is the trusted-peer-list
  design: `middleware/client_ip.go` at SHA `3a33ba57` provides
  `ClientIPFromHeader(header, trustedIPPrefixes...)`, `ClientIPFromXFF(trustedIPPrefixes...)`
  (right-to-left walk, first non-trusted address is the client, fail-closed on garbage),
  `ClientIPFromXFFTrustedProxies(numTrustedProxies)` (rightmost-N), and
  `ClientIPFromRemoteAddr` (trust nothing, ever); all of them store the result in the
  request *context* and **never mutate `r.RemoteAddr`** (verified, lines 60-232 of the
  permalink above). Their doc comments state the rule lever must adopt verbatim:
  "Overwriting only protects requests that pass through your proxy. A client that reaches
  this server directly can set the header to anything. Pass your proxy's CIDR prefixes as
  trustedIPPrefixes to close that gap … This mirrors nginx (`set_real_ip_from`), Apache
  (`RemoteIPTrustedProxy`), and Caddy (`trusted_proxies`)."

### 2.2 The Go libraries

- **`liil/go-trusted-proxy`: does not exist — verified.** The brief named it; pkg.go.dev
  returns "Oops! We couldn't find 'github.com/liil/go-trusted-proxy'", the GitHub API
  returns 404 for `repos/liil/go-trusted-proxy`, and a GitHub repo search for
  `go-trusted-proxy` returns no such repository (checked 2026-02; the nearest hits are
  `sorenisanerd/go-trustedproxies` — archived, and `chi-middleware/proxy`, the well-known
  one). **The card must not plan against this name.** The real libraries that do the job:
  - `chi-middleware/proxy` — chi's own forwarded-headers middleware; default options trust
    only `127.0.0.1` and only the *last* header value
    (pkg.go.dev/github.com/chi-middleware/proxy).
  - chi v5.5.0's built-in `ClientIPFrom*` family (§2.1) — the zero-new-dependency answer
    for lever, since chi is already pinned.
  - `bajankristof/trustedproxy` — net/http middleware, "rightmost non-trusted IP
    algorithm", updates `RemoteAddr` **and** derives `IsSecure(r)` from a trusted-peer-
    checked `X-Forwarded-Proto` — the exact Q3 combination in one package
    (pkg.go.dev/github.com/bajankristof/trustedproxy).
  - `unrolled/secure` — the HSTS/security-header stack; its proxy handling is
    `SSLProxyHeaders map[string]string` (e.g. `{"X-Forwarded-Proto": "https"}`), with the
    upstream comment "Only configure headers that a trusted reverse proxy sets or
    overwrites, and prevent clients from accessing the backend directly", and
    `isSSL()` implemented as `ssl := r.TLS != nil; if !ssl { for k, v := range … }`
    (github.com/unrolled/secure, `secure.go`, `Options.SSLProxyHeaders` and
    `func (s *Secure) isSSL`). Note what it does *not* do: no trusted-peer check of its
    own — the trust is the operator's assertion, which is exactly the trap lever must not
    repeat.
  - `fasthttp` (for completeness, though lever is `net/http`): fasthttp's server likewise
    has **no** trusted-proxy IP resolution; the ecosystem answer is external resolvers
    (e.g. `ferluci/fasthttp-realip`, whose `Resolver` walks the configured header from the
    right and returns the TCP peer unless it is a trusted proxy — verified on its README).
    The `ExtHost`/host-override surface in fasthttp is a *host*-header feature, not a
    client-IP one.
- **The stdlib-adjacent oddity worth knowing**: `httputil.ReverseProxy`'s new
  `SetXForwarded` (Go 1.27, `reverseproxy.go:62-99`) shows the *proxy side* of the same
  rule: it **appends** the client IP to any existing `X-Forwarded-For`
  (`clientIP = strings.Join(prior, ", ") + ", " + clientIP`) — i.e. it makes the
  rightmost value the one it just added, which is precisely why rightmost-walk rules work
  and leftmost rules don't.

### 2.3 The proxy side — official docs (this half is not optional)

- **nginx** — [ngx_http_realip_module](https://nginx.org/en/docs/http/ngx_http_realip_module.html):
  "`set_real_ip_from` — Defines trusted addresses that are known to send correct
  replacement addresses"; "`real_ip_header` — Defines the request header field whose value
  will be used to replace the client address"; "`real_ip_recursive off|on`" — with
  `on`, "the original client address that matches one of the trusted addresses is replaced
  by the **last non-trusted address** sent in the request header field." That is the
  canonical rightmost-non-trusted rule, stated by nginx. Also relevant: the `unix:` value
  for `set_real_ip_from` trusts all UNIX-domain sockets — the proxy-on-the-same-box case
  lever will likely hit (Q4).
- **Caddy** — [reverse_proxy directive](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy):
  `trusted_proxies [private_ranges] <ranges...>` — Caddy "removes the specified headers …
  from incoming requests, to prevent spoofing"; and "If Caddy is not the first server
  being connected to by your clients (for example when a CDN is in front of Caddy), you
  may configure `trusted_proxies` with a list of IP ranges (CIDRs) from which incoming
  requests are trusted to have sent good values for these headers," with a strong
  recommendation to set it as the global `servers > trusted_proxies` option so every
  handler inherits it. Caddy also supports the HAProxy PROXY protocol upstream
  (`protocol_extractor haproxy`), "best paired with the `servers > trusted_proxies` global
  option."
- **Traefik** — [entrypoints reference](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints):
  `forwardedHeaders.trustedIPs` — "Set the IPs or CIDR from where Traefik trusts the
  forwarded headers information (`X-Forwarded-*`)"; and the decisive line for the
  standards question: "The `forwardedHeaders` options apply only to the `X-Forwarded-*`
  headers. **Traefik does not process the RFC 7239 `Forwarded` header**: it passes the
  header from the client to the backend unchanged, whether or not it is trusted" (the
  `forwardedHeaders.insecure` "always trust" mode exists but is explicitly framed as
  insecure). Verified against the docs; the older
  [v2.5 entrypoints doc](https://doc.traefik.io/traefik/v2.5/routing/entrypoints)
  documents the same keys.

### 2.4 What is the actual rule?

**The authorities converge on: trust only headers from a configured peer list, walk
`X-Forwarded-For` from the right, skip trusted peers, and take the first untrusted address
as the client; if the TCP peer is not a configured trusted proxy, ignore all headers and
use the peer.** ("Trust the rightmost N" — chi's `ClientIPFromXFFTrustedProxies`,
`ForwardLimit` in chi-middleware/proxy — is the degenerate case of the same rule for
operators who cannot enumerate their proxies by address; it is weaker because N is a guess
about topology, and a miscount trusts an attacker-written hop. "Strip at the edge and use
`RemoteAddr`" is the same rule enforced one hop earlier — the edge *is* the configured
peer list — and is strictly stronger when the edge is the only path in, which is why
README.md:142-143 and every CDN document push it.)

Evidence for each authority:

| Authority | Rule, in its own words |
|---|---|
| nginx | `set_real_ip_from` (trusted addresses) + `real_ip_recursive on` = "replaced by the last non-trusted address" |
| Caddy | `trusted_proxies` CIDRs; headers stripped/rewritten "to prevent spoofing" |
| Traefik | `forwardedHeaders.trustedIPs` — trust `X-Forwarded-*` only from configured IPs |
| chi v5.5.0 | `ClientIPFromXFF(trustedIPPrefixes...)` right-to-left walk; "mirrors nginx (`set_real_ip_from`), Apache (`RemoteIPTrustedProxy`), and Caddy (`trusted_proxies`)" |
| Go issue #51493 | "the leftmost values are untrusted … taking the rightmost value from the first XFF header is a security failure" |
| OWASP / GHSA-3fxj-6jh8-hvhx | leftmost-XFF trusts attacker-chosen entries; the advisory's own PoC is rate-limiter bypass |

There is no authority anywhere for "trust the leftmost value" or "trust any peer" except
Traefik's explicitly-labelled `insecure` escape hatch and gin's disclaimed
`SetTrustedProxies(nil)`-trusts-all mode, which gin's own README warns against
("don't trust all proxies", pkg.go.dev/github.com/gin-gonic/gin).

### 2.5 RFC 7239 `Forwarded`: adopted, and effectively dead — with a date and a citation

- RFC 7239 (Petersson & Nilsson, **June 2014**, Standards Track) defines the `Forwarded`
  header "to replace several ad-hoc solutions already deployed today" (IESG writeup,
  [datatracker.ietf.org/doc/rfc7239/writeup](https://datatracker.ietf.org/doc/rfc7239/writeup))
  — i.e. it was adopted *as the normative replacement for* `X-Forwarded-*`.
  [RFC 7239 itself, §1](https://datatracker.ietf.org/doc/html/rfc7239).
- A successor WG draft (`draft-ietf-httpbis-forwarded`) was started to update it and has
  **no active document and no active drafts on the IETF datatracker** (404 at
  datatracker.ietf.org/doc/draft-ietf-httpbis-forwarded/, checked 2026-02). **Verified.**
- In practice the ecosystem did not adopt it: **Traefik's own docs state it passes RFC
  7239 `Forwarded` through unprocessed and untrusted** (§2.3); chi's replacement
  middlewares read `X-Forwarded-*` only; `bajankristof/trustedproxy` and
  `chi-middleware/proxy` likewise; Caddy's `trusted_proxies` governs `X-Forwarded-*`. The
  one significant production consumer found in research is **zitadel** (which pins
  `muhlemmer/httpforwarded v0.1.0` in its go.mod and parses `Forwarded` for host
  derivation — [zitadel/zitadel go.mod](https://github.com/zitadel/zitadel/blob/main/go.mod),
  verified), notable precisely because it is the exception.
- Verdict (**inference from verified facts**): RFC 7239 was adopted normatively in 2014
  and abandoned de facto — no major proxy implements it by default, no update draft is
  alive, and every trusted-proxy library that supports `Forwarded` treats it as optional.
  lever should plan on `X-Forwarded-For` + peer list, and may *parse* `Forwarded` as a
  secondary signal but must not *depend* on it.

## Q3. The TLS half — #12's territory

### 3.1 The problem, stated precisely

A session cookie needs `Secure` (verified: Go's `http.Cookie` has the field,
`$GOROOT/src/net/http/cookie.go:40`; browsers require it for `SameSite=None` —
MDN Set-Cookie, verified). `Secure` means "the request arrived over HTTPS." But when TLS
terminates at the proxy, lever's `r.TLS` is **nil** on every request — the stdlib sets it
only "for TLS-enabled connections" (`$GOROOT/src/net/http/request.go:307-312`) — so
`r.TLS != nil` reads as "insecure" for traffic that *was* secure. The naive reading of the
evidence is that lever can never set `Secure`; the correct reading is that the only
evidence of the client-facing scheme is `X-Forwarded-Proto`, which is **spoofable unless
the peer list from Q2 gates it**. The two halves of this report are the same half.

### 3.2 The four remedies, with real implementations

1. **Trusted `X-Forwarded-Proto`** (the standard answer). Read the scheme from the header
   *only when the TCP peer is a configured trusted proxy*; otherwise `r.TLS != nil`.
   Real implementations:
   - `unrolled/secure`'s `SSLProxyHeaders` map + `isSSL()` (§2.2) — the canonical Go
     expression, with the operator-trust caveat in its own comment.
   - `bajankristof/trustedproxy`'s `IsSecure(r)`: "The request can only be considered
     secure if it came from a trusted proxy with the `X-Forwarded-Proto` header set to
     'https' or if the request did NOT come from a trusted proxy but was made over HTTPS"
     — the peer-gated form, verified on its pkg.go.dev page.
   - nginx sets the header the backend reads: `proxy_set_header X-Forwarded-Proto
     $scheme;` is in every nginx TLS-terminating example; Caddy's `reverse_proxy` sets
     `X-Forwarded-Proto` itself and the `trusted_proxies` option governs whether it is
     honoured downstream (verified, Caddyfile docs).
   - Go's own `httputil.ReverseProxy.SetXForwarded` (§2.2) writes
     `X-Forwarded-Proto: https` iff `r.In.TLS != nil` — the proxy-side truth of the same
     rule.
2. **PROXY protocol** — the carrier-side answer: the proxy prepends a binary header with
   the real client address *and* (v2 TLVs) the scheme, outside the HTTP header space, so
   no client can inject it. nginx supports it (`real_ip_header proxy_protocol`, verified);
   Caddy supports `protocol_extractor haproxy` upstream (verified); Traefik supports it
   per-entrypoint with its own `proxyProtocol.trustedIPs` (verified, entrypoints docs).
   For lever this is the strongest option when the proxy and lever share a machine or
   network lever controls, and it is a #12 deployment decision, not a code decision.
3. **Unix socket** — nginx `proxy_pass http://unix:/run/lever.sock;` + lever listening on
   the socket (Go: `net.Listen("unix", ...)`, a two-line change from `server.go:214`'s
   TCP dial). The peer is then the socket's owner by construction; no header can rename
   it. The prior research already found the socket shape in the wild: the coder session
   research and the vaultwarden-api README both describe "the socket peer is
   authoritative" designs (verified, both cited there). Caveat verified from
   `ferluci/fasthttp-realip`'s README: some servers report the peer as `0.0.0.0` on unix
   sockets — lever's `net/http` sets `RemoteAddr` from the socket's LocalAddr for unix
   listeners (inference from stdlib behaviour; test it, don't assume).
4. **Always set `Secure` and document it.** lever's login is HTTPS-only in every intended
   deployment (the OIDC callback cannot work over plaintext http anyway — browsers and
   providers reject `http` redirect URIs for public clients), so setting `Secure`
   unconditionally and documenting "lever's HTTP listener must never be exposed to
   browsers" is coherent. This is the lowest-code answer and the one that cannot be
   *broken* by proxy misconfiguration; its failure mode is "the cookie silently stops
   working in a dev-on-http setup," which is loud, not quiet. **Speculation on operator
   preference; the mechanism is sound.**

**Recommendation (inference):** the minimum safe combination for lever is (1) peer-gated
`X-Forwarded-Proto` **and** (4) as the default when no peer list is configured — i.e.
`Secure` unconditionally when lever is exposed directly, and derived from the gated header
when a trusted proxy is configured. Both come from the same config value as Q2's peer
list; there is no second list to maintain.

### 3.3 HSTS consequence (verified, MDN)

If lever sets `Strict-Transport-Security`, the failure modes above become sticky: "HSTS
identifies a host by its domain name only … applies to all ports … and if a TLS warning or
error occurs when connecting to an HSTS host, the browser does not offer the user a way to
bypass it" (MDN, [Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security),
verified). Two concrete consequences for #12:
- Emitting HSTS from a **spoofable-scheme** code path means an attacker who can get lever
  to see `X-Forwarded-Proto: https` on a plain-HTTP request can make lever advertise HSTS
  for the domain — pinning the victim's browser to HTTPS and, with `includeSubDomains`,
  to every subdomain, for `max-age`. The header must be emitted only on requests the
  peer-gated scheme check says were really HTTPS (or unconditionally, per remedy 4 —
  simpler and immune).
- HSTS on `localhost`/IP hosts is inert (an IP address cannot be an HSTS host, verified),
  so dev ergonomics are unaffected either way.
- `unrolled/secure`'s `ForceSTSHeader` exists precisely to send STS "even when the
  connection is HTTP" — which under a trusting-but-unverified `X-Forwarded-Proto` reading
  is an attacker-triggerable advertisement. lever should not adopt that flag without the
  peer gate.

## Q4. What lands first, and what the dependency actually is

### 4.1 The constraint

lever must boot with no Postgres, no SMTP, no OIDC and answer `/healthz` 200
(verified: `config.go` "Every value has a default that lets lever boot with an empty
environment", `config.go:1-9`; `/healthz` is registered outside every limit,
`routes.go:38-42`; README documents `curl -s localhost:8080/healthz` → 200). Any
trusted-proxy change must preserve this: **unset config ⇒ today's behaviour, with the
peer gate simply not configured** — which, per §2.4, must then mean "trust the TCP peer
only," i.e. `RealIP` off and headers ignored, not `RealIP` on.

### 4.2 The minimal change — candidate for #12's plan

**One new resolution step replacing `chimw.RealIP`, defaulting to off, config-gated:**

- **`internal/config/config.go`** — add two keys following the existing pattern
  (`keyAddress`…`keyClaimTimeout`, `config.go:203-216`):
  - `LEVER_TRUSTED_PROXIES` — comma-separated CIDR list of proxy peers
    (default unset ⇒ trust nothing ⇒ client address is the TCP peer, exactly as
    CONTEXT.md:26-27 defines it). Validation: parse with `netip.ParsePrefix` at load
    time and return the existing typed `*Error` (config.go's contract: never panic,
    never `os.Exit`); an invalid CIDR is a boot error, not a per-request panic — this
    is where chi v5.5.0's "Panics at startup if any prefix is invalid" behaviour must
    become a config `*Error` instead, because lever's boot contract forbids panics.
  - `LEVER_TRUSTED_PROXY_COUNT` (optional, the "rightmost N" degenerate case) — or omit
    it in the minimal version; N is a guess about topology and the CIDR list is the
    authority-recommended form. Minimal version: **CIDR list only.**
- **`internal/server/middleware.go`** — replace `chimw.RealIP` (line 66) in
  `buildMiddlewareChain` with a lever-owned `trustedPeerIP`-style resolver:
  - if the TCP peer is in the configured list: resolve the client address from
    `X-Forwarded-For` by right-to-left walk, skipping trusted entries, first untrusted
    wins, fail-closed on garbage (chi v5.5.0's `ClientIPFromXFF` algorithm, reimplemented
    or adopted — see below);
  - if the peer is not in the list: **ignore all forwarding headers entirely**; the client
    address is the TCP peer. `RemoteAddr` keeps its stdlib meaning; the resolved address
    goes into the request context (chi's `GetClientIP` pattern) and the logger/limiter
    read it from there.
  - When no peer list is configured the middleware is a pass-through — boot-with-no-
    config is preserved and `/healthz` is untouched (it is not keyed on anything).
- **`internal/server/routes.go`** — no structural change required; the chain is already
  built in one place (`buildMiddlewareChain`, mounted at `routes.go:35`). The only edit is
  plumbing the resolved config value into `buildMiddlewareChain`'s signature.
- **Consumers to repoint in the same card (they are the reason this exists):**
  `internal/server/claim_budget.go:89` and `:167`, and
  `internal/server/middleware.go:146` read the resolved client address from the context
  instead of `r.RemoteAddr`. `internal/ratelimit` itself needs **no change** — its
  `Allow(ctx, key, now)` seam already takes the key as an opaque string
  (`limiter.go:71-84`), which is exactly the right interface for this.
- **Dependency shape:** chi is already pinned; the two honest options are (a) bump chi to
  v5.5.0+ and use `ClientIPFromXFF`/`GetClientIP` (upstream-maintained algorithm, but a
  minor-version bump across a GHSA patch line — the advisory's own fix path, patched at
  5.3.0) or (b) keep v5.2.3 and write the ~40-line resolver in lever (no new dependency,
  full control, but lever owns the algorithm). **(Inference — a #12 decision; option (a)
  is preferred if the bump is clean, because `RealIP`-deprecation means the algorithm
  stays maintained.)**

### 4.3 Does it land before the OIDC card, or with it?

**It can land before, and should** — with one honest caveat:

- Before: it is independent of Postgres/SMTP/OIDC (config default off ⇒ zero behaviour
  change; verified boot contract above), it closes the *already-documented* claim-budget
  exposure (`ARCHITECTURE.md:192-195` says the docs "may not claim otherwise" until it
  lands — that claim is currently load-bearing on this card), and it gives the OIDC card
  a trustworthy client address to build login rate limits on instead of inventing one
  atop the renameable key. The OIDC card's `state`/redirect-URI controls do not
  *depend* on it (Q1, L5/L6) but its rate limits and audit trail would.
- Must-land-with caveat: if the OIDC card adds a login limiter keyed on client address,
  it must not ship before this one, or it ships a control the Q1 table says is void. The
  dependency is one-directional: **Q4's card ≤ OIDC card**; it does not depend on the full
  #12 topology (PROXY protocol, unix socket, TLS termination are all *later* #12 work —
  the CIDR-list resolver works identically whether the proxy is remote-TCP or a
  same-box unix socket, because the peer check is on the address the OS reports).

  > **Closed by ADR 0004 (2026-12-12).** "TLS termination … *later* #12 work" is the part that did
  > not age: ADR 0004 **rejects** it outright, so it is not deferred and will not become work —
  > lever never terminates TLS, with no `TLSConfig`, no cert files and no ACME client. The
  > resolver's indifference to the topology, which is the claim this bullet actually rests on, held
  > exactly as predicted: `internal/server/clientip.go` behind `LEVER_TRUSTED_PROXIES`, on the
  > address the OS reports unless a declared proxy appended to `X-Forwarded-For`.
- `README.md:141-143` and `ARCHITECTURE.md:192-195` must be updated in the same commit —
  they are the two places that promise the exposure stays open until `tsk_bdee67d5`.

  > **Closed by ADR 0004 (2026-12-12).** Both promises were retired when `tsk_bdee67d5` landed:
  > `internal/server/clientip.go` resolves the client address behind `LEVER_TRUSTED_PROXIES`, and
  > the two docs now say the exposure is closed. Same card, same commit, as this bullet asked for.
  > The topology half of `#12` shipped as the opposite of "later work": lever never terminates TLS.

## Q5. What is already wrong in the tree because of this

The precedent for this audit is real and valued: ADR 0002
(`docs/decisions/0002-device-token-lifetime-revocation-and-scope.md:99,134`) and
`docs/research/device-token-verification.md` C3 (`:315`, `:567`, `:640`) record that
"`poolConfig`'s comment claims a ~1-second failure the pinned driver does not provide" —
and the claim is still live in the tree: `internal/store/store.go:87-89` still says the
tuning makes "a dead or slow database fail a request in about a second," while the
research established pgx v5.13.0's floor is a 2-minute `ConnectTimeout` and there is no
query deadline at all. Same genus as everything below: **a comment or field asserting a
bound the code does not provide.**

Findings, worst first:

1. **The limiter key is resettable by a header — confirmed, and the tree knows it.**
   `claim_budget.go:89` keys on post-`RealIP` `r.RemoteAddr`; `limiter.go:72-79`,
   `README.md:161-164`, `ARCHITECTURE.md:192-195` all record it. **Verified — documented,
   not a new defect; listed because Q4's card closes it and the doc updates are part of
   closing it.**
2. **The request log's `"remote"` field records an attacker-chosen value on every
   request** — `middleware.go:146`. Unlike the claim record, this one carries **no
   comment saying so**: the claim path's log line at `claim_budget.go:164-166` explicitly
   warns "this is also an address an attacker can rename by sending X-Forwarded-For, and
   the record should not imply otherwise," but the global request logger's identical
   field does not. **Verified — an inconsistency in the disclosure, the kind this audit
   exists for.** The fix is a comment at minimum; the real fix is Q4's card repointing
   both at the context-resolved address.
3. **`README.md:141` under-states the `True-Client-IP` risk** (verified against
   `realip.go:45-46`): it is listed first in precedence, so a single attacker-supplied
   `True-Client-IP` header beats any `X-Forwarded-For` the real proxy writes — the
   "reverse proxy that overwrites them" sentence covers it only if the operator reads
   "them" as all three *and* configures the proxy to overwrite all three. chi v5.5.0's
   own comment sharpens this: "`True-Client-IP`, `X-Azure-ClientIP`, and
   `Fastly-Client-IP` look similar but pass through from the client by default in those
   products; don't use them unless your edge strips the inbound value"
   (`client_ip.go:20-33` at SHA `3a33ba57`). **Verified — the README should single out
   `True-Client-IP` as the header that is trusted *first* and stripped by nobody by
   default.**
4. **`ratelimit.Memory`'s key-space bound assumes a realistic address population.**
   `limiter.go:100-112` sizes 10,000 addresses at ~1.1 MB; with leftmost-XFF the key
   space is per-*request*, not per-address, so the working set is bounded only by the
   sweeper's wall-clock interval, not by the sizing comment's population figure.
   **Inference** (the comment is not wrong about what it measures; it is silent about
   the rename amplification, which Q1.1 notes). Q4's card removes the amplification.
5. **The `RemoteAddr` shape split** (§0.1, item 4): header-resolved keys are bare IPs,
   TCP-peer keys are `IP:port`. No consumer parses it today (**verified** —
   `ratelimit` treats the key as an opaque string; the logger prints it), so this is a
   latent trap for any future consumer that tries to `SplitHostPort` the field. Worth a
   comment when Q4's card repoints the consumers.
6. **`CONTEXT.md:24-31` describes the target state as if it were the definition.**
   "It is the address a *trusted* proxy resolved" — there is no trusted-proxy concept in
   lever today (verified §0). The glossary is prescriptive, which is fine for a glossary,
   but the card that makes it true is `tsk_bdee67d5`; until then the entry documents an
   aspiration, and a reader of CONTEXT.md alone would not know the code disagrees.
   **Verified — flag for the Q4 card's commit to reconcile.**

   > **Closed by ADR 0004 (2026-12-12).** The card that makes it true is no longer future work:
   > `internal/server/clientip.go` implements the trusted-proxy resolution `CONTEXT.md:24-31`
   > describes, gated on `LEVER_TRUSTED_PROXIES` with the TCP peer as the no-proxy default. The
   > glossary entry and the code now agree; nothing in this item documents an aspiration any more.
7. **Not a defect, worth saying: `/healthz` is unaffected.** It is not keyed on the client
   address and carries no limiter (`routes.go:38-42`, pinned by
   `TestHealthzIsNeverRateLimited` per the routes.go comment), so the spoofable resolution
   cannot make the health probe lie about liveness — only about *who* knocked.

## Evidence

### Credibility

**Tier 1 (read directly, highest confidence):**
- chi v5.2.3 `middleware/realip.go` — local module cache
  (`~/.go/pkg/mod/github.com/go-chi/chi/v5@v5.2.3`), byte-compared against the permalink
  at SHA [`9b9fb55def404397748a9fc7e044efe9db1d618e`](https://github.com/go-chi/chi/blob/9b9fb55def404397748a9fc7e044efe9db1d618e/middleware/realip.go).
- chi v5.5.0 `middleware/realip.go` (Deprecated notice) and `middleware/client_ip.go` —
  local module cache + permalink at SHA
  [`3a33ba578e0dd93444e0ff386cc26e665d92e31e`](https://github.com/go-chi/chi/blob/3a33ba578e0dd93444e0ff386cc26e665d92e31e/middleware/client_ip.go).
- Go 1.27.5 stdlib (`$GOROOT/src/net/http/{request,cookie,response}.go`,
  `httputil/reverseproxy.go`) — the toolchain that built this tree.
- The lever tree at `0bbb940`; `docs/research/pairing-abuse-protection-design.md`;
  `docs/research/device-token-verification.md`; `docs/decisions/0002-*.md`; CONTEXT.md;
  README.md; ARCHITECTURE.md.
- [GHSA-3fxj-6jh8-hvhx](https://github.com/advisories/GHSA-3fxj-6jh8-hvhx) — advisory page,
  fetched.
- [RFC 7239](https://datatracker.ietf.org/doc/html/rfc7239) + its
  [IESG writeup](https://datatracker.ietf.org/doc/rfc7239/writeup) — fetched; the
  absence of any live `draft-ietf-httpbis-forwarded` — checked via datatracker 404.
- [nginx ngx_http_realip_module](https://nginx.org/en/docs/http/ngx_http_realip_module.html),
  [Caddy reverse_proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy),
  [Traefik entrypoints](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints)
  (and the v2.5 forwarded-headers page) — official docs, fetched.
- [MDN Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)
  and MDN Set-Cookie — fetched.
- [golang/go#51493](https://github.com/golang/go/issues/51493) — issue body and label
  state, fetched.

**Tier 2/3 (practitioner, corroborating):** pkg.go.dev pages for `chi-middleware/proxy`,
`bajankristof/trustedproxy`, `unrolled/secure` source (`secure.go`, fetched raw),
`ferluci/fasthttp-realip` README, `sorenisanerd/go-trustedproxies` README,
Turbootzz/vaultwarden-api README (socket-peer-authoritative design), zitadel go.mod
(`muhlemmer/httpforwarded`), Adam Pritchard's X-Forwarded-For research (via #51493).

**Negative results (stated as negative results):**
- `liil/go-trusted-proxy` — **does not exist** (pkg.go.dev 404, GitHub API 404, repo
  search empty; checked 2026-02). The brief's citation is unsupportable; the real
  equivalents are named in §2.2.
- Go stdlib trusted-proxy concept — **absent** (grep-verified across the server files;
  #51493 open, unresolved).
- fasthttp `ExtHost`/`TRUSTED_PROXY` — fasthttp has no trusted-proxy *client-IP*
  resolution; the ecosystem answer is external resolvers (§2.2). The `ExtHost` name did
  not resolve to a client-IP feature in any source fetched; treated as **unverified** and
  not relied on.
- `RFC 7239` adoption — de facto dead outside zitadel (§2.5).

## Unresolved contradictions

1. **README.md:141 vs the code's precedence.** The README lists the headers in the order
   XFF, X-Real-IP, True-Client-IP; the code trusts them in the **reverse** order
   (`realip.go:45-51`: True-Client-IP first). The sentence is true as far as it goes but
   its ordering invites a reader to think XFF dominates. Not a lie; a mis-ordering worth
   fixing when Q4's card updates the README.
2. **CONTEXT.md's client-address definition vs the shipped code.** The glossary defines
   the client address as one "a *trusted* proxy resolved"; lever resolves it from
   whatever the attacker sends. Prescriptive vs descriptive — the glossary is right about
   what the term *should* mean and silent that the code does not yet honour it (§5.6).
3. **`ratelimit.Memory`'s population bound vs the rename amplification.** The sizing
   comment (10k addresses ≈ 1.1 MB) and the leftmost-XFF key-space behaviour describe two
   different worlds; neither comment acknowledges the other (§5.4).
4. **chi's own advice vs chi's shipped default.** v5.2.3 ships `RealIP` with a warning
   comment ("you should only use this middleware if you can trust the headers") while
   mounting it in essentially every example; v5.5.0 deprecated it outright. The
   ecosystem-level contradiction — "trust the headers" advice was the *only* advice for
   years — is why this report states the rule normatively (§2.4) rather than citing chi.

## Gaps

- **No measurement of the rename amplification's memory ceiling.** §5.4 is an inference
  from the entry size and the sweeper interval; a test that drives 10⁵ distinct XFF
  values through the real middleware chain and measures `entries` size would turn it into
  a verified number. Out of scope here; belongs in Q4's card as a regression pin.
- **Unix-socket peer reporting unverified for lever's exact stdlib version.** §3.2
  remedy 3 flags the `0.0.0.0` peer quirk reported for fasthttp; whether Go's `net/http`
  on this toolchain reports the same for a unix listener was not tested (a one-line
  program; noted as a #12 spike).
- **`ExtHost`/`TRUSTED_PROXY` fasthttp surface not resolved to source.** The brief named
  it; no authoritative source defining it as a client-IP trust mechanism was found, and
  it is not relied on anywhere in this report. If #12 needs the fasthttp answer, the
  resolver-library route (§2.2) is the verified one.
- **No verification of what the OIDC card will actually build** for `state` binding,
  rate limiting or audit — Q1's L1–L6 are constructed from lever's stated shape (open
  registration, `ratelimit` seam, audit vocabulary), not from a design that exists. The
  OIDC card should treat the table as a checklist to confirm or rebut, not as a spec.
- **HSTS emission policy for the no-peer-list case is a judgement call, not a verified
  fact** (§3.2 remedy 4 vs §3.3): "always set `Secure`, never emit HSTS unless the scheme
  is really HTTPS" is coherent and safe, but no authority was found that states the
  combination as *the* rule; it is this report's recommendation (**inference**).