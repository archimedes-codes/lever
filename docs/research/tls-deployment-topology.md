---
status: current
last-verified: 2026-12-12
last-verified-note: 2026-12-14 — re-read against the tree, not re-verified; the scope note below the gap list and beside item 3 records Gap 3 (the SLAAC-rotation bypass) as CLOSED. `last-verified` is deliberately left at 2026-12-12, the date this report's evidence was actually checked; only the four code facts the scope note states (the two closing commits, `clientkey.go`'s `CanonicaliseClientAddress`, and its two consumers) were verified today.
verified-by: web research + local code read — 4 research angles, 2026-12-12; advisory ranges and chi pin re-verified against api.osv.dev and proxy.golang.org by the main session
plan-attached: 2026-12-14 — docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md
task: tsk_bdee67d5-855c-4830-9e14-2712f8bf9e9c
---

# TLS and deployment topology — the recommended package

> **Citation banner (added 2026-12-14):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

The question this card asked: how is lever meant to be exposed, what is trusted, and what
should refuse to start when the two disagree. Research and the recommendation were reviewed
in one session on 2026-12-12 and the package below was accepted by the card's owner.

**The package, in one paragraph.** A reverse proxy terminates public TLS and lever never
does — no `autocert`, no `TLSConfig`. The trusted-header question is settled by a
`LEVER_TRUSTED_PROXIES` CIDR allowlist whose empty value means *TCP peer only*, which is the
rule `CONTEXT.md`'s **Client address** term already states; getting that rule to be true
requires chi **v5.5.0**, because both `RealIP` and its replacement `ClientIPFrom*` were
spoofable at earlier pins. `LEVER_ADDRESS` keeps its `:8080` default, because a container's
publish address is where a listener is narrowed and binding loopback inside a container
breaks port publishing for no security gain. `LEVER_ENV=prod` finally does something: it
refuses to start when the published base URL is `http://` and no trusted proxy is declared.

**What this document is not.** It is a report with a recommendation, not an implementation
plan. The plan — numbered tasks, TDD steps, verification commands — is `specify`'s work in a
session started from this card. The Gaps section at the end names what that session must
decide that this one did not.

## Findings

### 1. The trusted-header half is a version floor, not a design preference

The card filed "which `X-Forwarded-*` hop is trusted" as one of several open design questions.
It is not. It has a floor below which no rule can be made true, and lever is under it.

`chimw.RealIP` is mounted unconditionally at `internal/server/middleware.go:66`, second in the
chain. chi v5.2.3's implementation (`go.mod:6`) is:

```go
// realip.go:42-56, chi v5.2.3
func realIP(r *http.Request) string {
    var ip string
    if tcip := r.Header.Get(trueClientIP); tcip != "" {   // True-Client-IP
        ip = tcip
    } else if xrip := r.Header.Get(xRealIP); xrip != "" {  // X-Real-IP
        ip = xrip
    } else if xff := r.Header.Get(xForwardedFor); xff != "" {
        ip, _, _ = strings.Cut(xff, ",")                   // LEFTMOST
    }
    if ip == "" || net.ParseIP(ip) == nil { return "" }
    return ip
}
```

`RealIP` then overwrites `r.RemoteAddr` in place (`realip.go:31-40`). `net.ParseIP` is an
*is-it-an-address* check, not a trust check: there is no `RemoteAddr` inspection, no CIDR
allowlist, no RFC 7239 `Forwarded` support, no merging of duplicate header lines. Verified by
grep over every non-test `.go` file in the pinned module: **zero hits** for `trusted`, `Trusted`,
`CIDR` or `netip`. chi v5.2.3's middleware set contains nothing proxy-aware.

Four advisories bear on this exact code. Ranges re-read from `api.osv.dev/v1/vulns/<id>` on
2026-12-12:

| Advisory | Severity | Published | Affects `github.com/go-chi/chi/v5/middleware` |
|---|---|---|---|
| `GHSA-9g5q-2w5x-hmxf` | HIGH | 2026-06-25 | `0 → 5.3.0` |
| `GHSA-rjr7-jggh-pgcp` | HIGH | 2026-06-25 | `0 → 5.3.0` |
| `GHSA-3fxj-6jh8-hvhx` | MODERATE | 2026-06-25 | `5.2.1 → 5.3.0` |
| `GHSA-j6qf-3m9c-vwj3` | MODERATE | 2026-10-23 | `0 → **5.4.0**` |

**Lever is inside all four.** The first three are the spoofing bug. The fourth is the
important one and it is easy to miss: `RealIP` was **deprecated** in chi v5.3.0 (PR #967,
merged 2026-05-22) in favour of `ClientIPFromHeader` / `ClientIPFromXFF` /
`ClientIPFromXFFTrustedProxies`, and `ClientIPFromXFF` **was itself spoofable until v5.4.0** —
it walked the `X-Forwarded-For` list for an entry in a trusted CIDR and "never verifies that
the direct TCP peer in `http.Request.RemoteAddr` belongs to that CIDR. A client that can reach
the Go server directly can therefore append a trusted-looking proxy address." The fix is
`PR #1214` "treat RemoteAddr as the rightmost hop", tagged v5.4.0.

Two consequences for this card:

- **Upgrading chi changes no behaviour on its own.** `diff v5.2.3/middleware/realip.go
  v5.5.0/middleware/realip.go` differs only in doc comments; `RealIP` still mutates
  `RemoteAddr` and still trusts the leftmost entry. The upgrade *exposes* a safe API, it does
  not switch to it. The code change is separate and mandatory.
- **`ClientIPFromXFFTrustedProxies(n)` — the count-based variant, pre-named by the abuse-protection
  design — is the weakest of the three** and even at v5.5.0 it "does not inspect `r.RemoteAddr`",
  so it needs a firewall behind it. chi's own v5.3.0 doc called the count approach "brittle to
  network architecture changes. If you add or remove a proxy level, numTrustedProxies silently
  becomes wrong and you may start trusting an attacker-supplied IP." It is not the right choice
  for lever, and the recommendation below departs from the design's pre-naming deliberately.

The latest release is **v5.5.0** (`proxy.golang.org/github.com/go-chi/chi/v5/@latest`,
`3a33ba578e0dd93444e0ff386cc26e665d92e31e`, 2026-10-14) and it carries **no open advisories**.
v5.4.0 clears the client-IP ones but still reports `GHSA-rqrp-8cg2-5958` (SupressNotFound route
mutation); lever does not use `SupressNotFound` or `RedirectSlashes` (grep is empty), so v5.4.0
would technically suffice — but v5.5.0 is clean and requires only `go 1.24` against lever's
`go 1.27.4`.

**A second quirk worth recording, because it is not about spoofing.** `strings.Cut(xff, ",")`
leaves a trailing space, so a header of the form `1.2.3.4 , 5.6.7.8` fails `net.ParseIP` and
`realIP` returns `""` — the middleware silently does nothing and the audit record attributes the
request to the TCP peer. Verified by running the exact header logic under Go 1.27.5. chi's own
tests only exercise the space-free forms. This is a *legal-looking* header that disables a
security control, which is a worse failure than a loud one.

### 2. The rule lever should adopt, and where it is already written down

`CONTEXT.md:24-31` already contains a rule, not an aspiration:

> **Client address**: … It is the address a *trusted* proxy resolved, not merely an address a
> client asserted: **when no trusted hop is configured it is the TCP peer.** *Avoid*: IP, remote
> IP, source IP, X-Forwarded-For — … the last names a header that is client-writable by
> construction.

A decision that trusts `X-Forwarded-For` unconditionally contradicts the project's own glossary.
The recommended allowlist is that term made executable: **empty ⇒ TCP peer only; peer in the
allowlist ⇒ take one address and fail closed.**

Three other places already carry statements the decision must satisfy rather than restate:

- **`README.md:141-143`** — "`RealIP` … is only correct behind a reverse proxy that overwrites
  them. **Direct-exposed deployments should strip those headers at the edge.**" This is a rule
  the app could enforce itself, and today it is a request to an operator. `cmd/lever/main.go:182`
  names README as the canonical statement, so **README is the doc that must change when the
  answer lands.**
- **`ARCHITECTURE.md:187-195`** — the seam paragraph, closing with a standing prohibition on
  future edits: *"The budget REDUCES that exposure; it does not close it, and **no doc here may
  claim otherwise**."* This decision must *update* that sentence, not sit beside it.
- **`docs/research/pairing-abuse-protection-design.md:37-45, :467-471`** — the shipped rate-limit
  card handed this decision to `tsk_bdee67d5` in writing, pre-naming chi ≥ 5.3.0 and
  `ClientIPFrom*`, and recording the premise *"lever has no TLS listener at all"*. It also
  deferred a **second** item to this card that is easy to lose: journald `RateLimit=` is absent
  from `lever.service` (`:357, :362`).

The rule projects converge on — six clauses, each individually cited, the synthesis mine:

1. **There is no safe default; the operator must pick a trust source explicitly.** chi's v5.3.0
   release notes cite adam-p's "The perils of the real client IP" and say so. chi had earlier
   *added* `CF-Connecting-IP` and then reverted it (PR #908 → #966, 2024-12-14): "I don't want to
   add another function to the public API that shares the same problems / pitfalls."
2. **Directly exposed ⇒ `RemoteAddr` only.** No header is read.
3. **Behind a proxy ⇒ the TCP peer must be in a configured CIDR list, and only then is a header
   read.** This is the clause chi v5.3.0 got wrong and v5.4.0 fixed.
4. **Then take exactly one address**: a single-IP header the proxy *unconditionally overwrites*,
   or `X-Forwarded-For` walked right-to-left to the first entry that is not trusted. Never
   `True-Client-IP`, which chi v5.5.0's own doc flags as "pass through from the client by default
   in those products".
5. **Never the leftmost entry, and merge all header lines.** The leftmost is "trivially spoofable"
   and the multiple-header attack works against Go's `Header.Get`, which returns the *first* line
   (`golang/go#51493`).
6. **Fail closed and canonicalise**: an unparseable hop yields no client address; `Unmap()`
   v4-in-v6 and strip zones before the prefix check.

RFC 7239 §8.1 is the normative basis: *"The 'Forwarded' HTTP header field cannot be relied upon
to be correct, as it may be modified … by every node on the way to the server, including the
client making the request."* Worth knowing: **`X-Forwarded-For` appears zero times in RFC 9110**
(verified by grep) — it is de facto forever, which is exactly why every framework hand-rolls it.

nginx's realip module is the reference implementation of clause 3 (`set_real_ip_from` +
`real_ip_header` + `real_ip_recursive`), and chi v5.5.0's doc says it mirrors nginx, Apache's
`RemoteIPTrustedProxy`, and Caddy's `trusted_proxies`.

Precedent for an allowlist-shaped config, all verified: headscale `trusted_proxies` (default
empty = ignore forwarded headers), Gitea `REVERSE_PROXY_TRUSTED_PROXIES` (default
`127.0.0.0/8,::1/128`) with `REVERSE_PROXY_LIMIT` default `1`, Miniflux
`TRUSTED_REVERSE_PROXY_NETWORKS`, Actual Budget `app.set('trust proxy', config.get('trustedProxies'))`,
n8n `N8N_PROXY_HOPS`. The navidrome implementation (`server/middlewares.go` @ `2fe988fe`) is the
most complete worked example: gate on the peer *before* trusting anything, chain the
`ClientIPFrom*` middlewares in RealIP's precedence order, and log "Ignoring forwarding headers
from untrusted peer".

**Fastify is the precedent for removing the unsafe option entirely**: "Hop-count-only trust is
disabled because it cannot validate the immediate peer and lets direct clients spoof
`X-Forwarded-*` values."

### 3. Proxy-terminated TLS; no autocert

**Precedent is unanimous on the shape.** Every surveyed project that holds bearer credentials
documents the reverse proxy as the reference topology, and every one of them *also* supports
direct TLS — the single exception is **step-ca**, whose restriction runs the other way (it
forbids plaintext, not proxies):

> "By design, `step-ca` does not have an option to run in HTTP only. Philosophically, we value
> perimeterless security … Your proxy server should be configured to trust the `step-ca` root."

That stance is being contested by users — `smallstep/certificates#246`, "Step-ca should be able
to respond over plain HTTP", is still open, on the grounds that *"there are situations where the
use of HTTPS at the step-ca level is unnecessary or nearly impossible, such as when tls
terminating load balancers as used."*

| Project | Proxy-only? | Direct TLS | Mode switch |
|---|---|---|---|
| Headscale | No | BYO cert, ACME (HTTP-01/TLS-ALPN-01/DNS-01 via certmagic) or plaintext | presence: `cert_path` or `acme.hostname` set |
| Miniflux | No | `CERT_FILE`/`KEY_FILE` or `CERT_DOMAIN` (ACME) | flag + mutually-exclusive pair |
| Gitea | No | `PROTOCOL=https` + `CERT_FILE`, or `ENABLE_ACME=true` | flag; **`log.Fatal` on ACME without https** |
| Grafana | No | `protocol = https`/`h2`, or a Unix socket | enum |
| Vault | No | TLS is the **default**; `tls_disable` is the opt-in | "opt-in to insecure communication" |
| Keycloak | No | HTTPS default; `--http-enabled true` for edge termination | flag + prod guard |
| Actual Budget | No | `https.key`+`https.cert`, else plaintext | presence |
| n8n | **Effectively yes** (absence of documented options) | nothing documented | — |

ACME-in-the-binary clusters among **small single-binary Go services** (headscale, Miniflux,
Gitea) and is absent from the enterprise ones (Vault, Grafana, Keycloak). That split tracks
"one binary on a VPS" vs "orchestrated deployment", not language or size — and lever is on the
small side of that line, which is the honest argument *for* autocert and the reason it must be
weighed rather than waved away.

**What autocert actually costs, verified in `golang.org/x/crypto/acme/autocert` at v0.61.0:**

- **Needs inbound :80 (HTTP-01) or :443 (TLS-ALPN-01).** RFC 8555 §8.3 step 3 and RFC 8737 §4
  step 3 both say MUST. **TLS-ALPN-01 can never work behind a terminating proxy** — the proxy
  answers the handshake — and several projects state this independently (Stalwart,
  `gin-gonic/autotls`, `myguard-labs/nginx-autocert-module`).
- **`HostPolicy` nil is a documented attack**: "anyone on the internet can cause a server running
  autocert to send many requests to a CA, possibly exceeding its rate limits and/or getting
  blocked" (`autocert.go:120-132`).
- **`GetCertificate` blocks the handshake for up to 5 minutes** on a cold issuance
  (`autocert.go:272-275`).
- **429 handling is still broken upstream.** `golang/go#40376` and `#40161` are both open,
  labelled `NeedsInvestigation`; `Client.post` retries on 429 until the context is done
  (`acme/http.go:170-196`). Inside `GetCertificate` that context is the 5-minute one, so **a
  rate-limited first issuance burns five minutes of a client's handshake and then fails.**
- **No DNS-01.** The behind-NAT / no-inbound-ports / behind-someone-else's-proxy case has **no
  autocert path at all** — which is precisely the case that motivates using a proxy.
- **`DirCache` is mandatory in practice.** In-memory means the cert *and the ACME account key*
  live only for the process lifetime. That collides with Let's Encrypt's **New Certificates per
  Exact Set of Identifiers: 5 per 7 days, global, no overrides**, whose "Common Causes" names
  lever's failure mode verbatim: *"deleting your ACME client's configuration data each time you
  deploy your application."*
- **No clustering, ever.** `golang/go#42361` is the definitive statement ("Cache stored in file
  … doesn't work in a cluster with multiple nodes"); `rsc` engaged in 2020 and the issue closed
  for an unrelated reason. `Manager.state` and `Manager.renewal` are per-process maps.
- **Maintenance status: maintained-but-minimal, and *not* deprecated.** 2–4 commits/year, latest
  2026-08-18. The package doc still says "a work in progress and makes no API stability
  promises". The evidence that it is not deprecated is comparative: `openpgp` in the same repo
  carries an explicit `// Deprecated: … It is not maintained, and should not be used.` pointing
  at an issue, and **autocert carries no such marker, and no Go-team "use a proxy" advisory
  exists.** Its known-bad defaults are a *stalled proposal*: `golang/go#46439`, open since
  2021-05-29, exactly one comment, no reply from anyone cc'd.

**Against all of that, lever would gain almost nothing from a public cert.** It is a JSON API
for devices — no HTML, no `http.Redirect`, no browser surface anywhere in `internal/` or `cmd/`
(verified by grep). HSTS and 301-to-https are browser mechanisms; ACME's value is public browser
certs. A device that ignores either gains nothing, and a device that honours them is not the
threat model.

**And the unit makes it impossible today anyway.** `lever.service:100-101` sets
`CapabilityBoundingSet=` and `AmbientCapabilities=` **both empty**, with `NoNewPrivileges=true`
at `:52`. **lever cannot bind port 80 or 443.** An in-process ACME listener would need both
lines changed (Caddy ships `AmbientCapabilities=CAP_NET_BIND_SERVICE` for exactly this), plus a
writable cache path and a cert-reload story — against a `Dockerfile` that is distroless `nonroot`
and a unit whose only `ReadWritePaths` is `/var/lib/lever`, commented "lever writes nothing
today".

### 4. `LEVER_ADDRESS` keeps its `:8080` default

The default is all-interfaces (`internal/config/config.go:309`), and the container argument is
decisive for keeping it. Docker's `-p` DNAT forwards to the **container's eth0 address**, not to
its loopback: binding `127.0.0.1` inside a container makes it "inaccessible to anything other
than processes in the same container", breaks published ports, `docker run -P`, compose port
mappings, and external load-balancer healthchecks. **The correct place to make a container
private is the publish address** (`"127.0.0.1:8000:8000"`), not the app's bind.

The default split in the wild is not ideological — it tracks whether the product is a clustered
backend other machines must reach (Prometheus `0.0.0.0:9090`, Grafana empty≡`0.0.0.0`, MinIO
`:9000`, n8n `::`) or a secrets/identity store reached by a local CLI or a proxy (Vault
`127.0.0.1:8200`). **Keycloak is the closest analogue and it is mode-split**: "`localhost` in
development mode … in prod mode or when running on WSL the default is to bind to all network
addresses (0.0.0.0)".

`Dockerfile:50-51`'s `EXPOSE 8080` with its "`docker run -P` maps it" comment is correct as
written. **The unsafe part of lever's current default is not the bind** — it is that a plaintext
listener holding bearer tokens is reachable on every interface and has no way to say "no".

One trap that cuts the other way, worth recording for whoever adds a `HEALTHCHECK`: a
`HEALTHCHECK` runs *inside* the container's network namespace, so it can only use loopback — and
it must target `127.0.0.1` explicitly, not `localhost`, because `localhost` resolving to `::1`
first has broken container healthchecks in production.

### 5. `prod` finally does something — and nothing exists to attach to yet

`LEVER_ENV` is parsed (`config.go:336-341`), defaulted (`:310`), logged via `Safe()` (`:179`),
and `IsProd()` exists (`:145-146`) with a doc comment on `EnvProd` promising it "turns on
stricter behaviour" (`:23-28`).

**`IsProd()` has no non-test caller.** Grep over the whole module: the only consumer is
`internal/config/config_test.go:496-507`. `cmd/lever` and `internal/server` never read `Env` at
all. `.env.example:22` and `README.md:114` repeat the promise. **This card would be the first to
cash it**, which means "prod refuses plaintext" is new behaviour, not a wire-up.

Precedent for the guard, in order of usefulness:

- **Keycloak is the closest and it is a hard, mode-scoped refusal** — `HttpPropertyMappers.
  validateConfig` runs only for serving commands and throws `httpsConfigurationNotSet`:
  *"Key material not provided to setup HTTPS. Please configure your keys/certificates, or if
  HTTPS access is not needed see the http-enabled option."* Three properties to steal: the guard
  is **mode-scoped** so dev still boots bare; it fails the **process**, not a request; and the
  message **names the exact variable that unlocks it** — because users kept hitting it and filing
  issues (`keycloak#33605` is literally a request to document `http-enabled` because the message
  did not say it).
- **Vault is the inversion**: "Vault assumes TLS by default, so you must explicitly disable TLS to
  opt-in to insecure communication."
- **The Docker daemon made the unsafe option unreachable rather than documented**: "Exposing the
  daemon API over HTTP without TLS is not permitted, and such a configuration causes the daemon
  to fail early on startup."
- **Django and Rails chose warnings instead** (`security.W008` on `SECURE_SSL_REDIRECT`;
  `config.force_ssl` opt-in with **no** guard). This is the weaker precedent for lever, because
  lever's credential is a long-lived bearer token and RFC 9700 (BCP 240) is categorical: "The
  resource server **MUST** treat access tokens like other sensitive secrets and not store or
  transfer them in plaintext", and §4.13 requires that "the communication link between the
  reverse proxy and application server **MUST** be protected against eavesdropping, injection,
  and replay." Rails does carry one lesson that transfers directly: its generated template ships
  the health-check exemption **commented out in the same file** — "Skip http-to-https redirect for
  the default health check endpoint" — because a plaintext prober is a legitimate consumer.
- **Grafana is the counter-precedent**: `cookie_secure = false` ships as a default with a comment
  and no enforcement, while Gitea *derives* it — `COOKIE_SECURE` defaults to `true` when
  `ROOT_URL` is `https://`. Derivation beats a flag nobody sets.
- **Headscale is the closest cross-check to what lever is proposing**, and it only warns:

  ```go
  // hscontrol/tls.go:194-199
  tlsEnabled := h.cfg.TLS.ACME.Hostname != "" || h.cfg.TLS.CertPath != ""
  if tlsEnabled && !strings.HasPrefix(h.cfg.ServerURL, "https://") {
      log.Warn().Msg("listening with TLS but ServerURL does not start with https://")
  } else if !tlsEnabled && !strings.HasPrefix(h.cfg.ServerURL, "http://") {
      log.Warn().Msg("listening without TLS but ServerURL does not start with http://")
  }
  ```

  It compares the scheme of the URL it publishes against whether the listener really has a cert,
  and warns both ways. The community docs had to pre-emptively explain the second message as
  *expected* for a proxy topology — which is the cost of warning-only. **Nobody surveyed
  refuses to start on "production + plaintext."** lever would be first in this set, and the
  justification is the credential's shape, not taste.

The attachment point is unambiguous and small: the post-field cross-check in `config.load`,
beside the SMTP precedent at `internal/config/config.go:427-429` ("`LEVER_SMTP_FROM` is required
when `LEVER_SMTP_HOST` is set"). That is where the tree already puts "variable A is invalid
because of variable B", it precedes any listener existing, and it returns a typed `*config.Error`
that already names key + reason + detail. The alternative — `server.New`'s validation switch at
`internal/server/server.go:121-127` — is documented at `ARCHITECTURE.md:64-65` as validating
"only what would otherwise nil-dereference in a request goroutine", so a plaintext-prod refusal
there is a *wider* mandate than that sentence grants and would need an `ARCHITECTURE.md` edit too.

### 6. `LEVER_BASE_URL` is inert, and its two doc descriptions contradict each other

Every read of it in the module: the key const (`config.go:208`), the default
`"http://localhost:8080"` (`:313`), the parse (`:350-355`), `validateBaseURL` (`:490-497`,
requiring a non-empty scheme **and** host), the `Safe()` row (`:182`), and **one** runtime read —
the `base_url` field of the `"lever listening"` log line (`cmd/lever/main.go:399`).

**Nothing builds an absolute URL from it.** The only `url.*` call in the whole module is the
validator itself. It cannot, either: `notify.Message` has exactly `To`, `Subject`, `Body`,
`Kind` (`internal/notify/notifier.go:42-53`) and `grep -n "URL\|http\|link" internal/notify/*.go`
returns zero matches. `POST /v1/pairing/code` is a 501 seam, so there are no HTTP-minted pairing
links either.

So the card's question — "does `LEVER_BASE_URL` drive anything real yet?" — answers **no**, and
the docs are wrong in two different directions:

- `.env.example:32-33` — "Public base URL of this deployment. **Used to build pairing links**."
- `README.md:117` — "Externally reachable URL, **for links in notifications**."

Neither is true. The honest description today is "recorded in the startup log line and nothing
else." Fixing those two lines is cheap and belongs with this decision; **making the field real is
new work, not a change**, and belongs to the notification card.

One consequence for the prod guard: `validateBaseURL` accepts `http://` freely and nothing
compares the scheme to `Env`. The guard is the first consumer of the field's scheme, which makes
it the field's first real job.

### 7. mTLS: a project, not a header — rejected

The security argument, from the standard, in one sentence. RFC 8705 §1: certificate-bound tokens
mean *"only the party in possession of the private key … can utilize the token"*, which is
*"unlike the case of the bearer token described in [RFC6750], where any party in possession of
the access token can use it"* — and binding *"prevents the use of stolen access tokens or replay
of access tokens by unauthorized parties."* That is precisely lever's weakness: ADR 0002 records
a token with **no expiry**, re-checked against the database on every request, carrying no scope.

What it would cost:

1. **A CA.** lever runs one (`smallstep/certificates`' `ca.BootstrapServer` is the worked example
   — it is structurally the same shape as lever's pairing code, exchange a one-time token for a
   credential, then serve mTLS with rotation at 2/3 lifetime) or adopts an external PKI.
2. **Per-device key generation and private-key custody** on every device platform lever
   supports — against a deployment story that is "distroless, writes nothing to disk today".
3. **Enrollment.** The out-of-band bootstrap *is* the pairing code; mTLS does not remove that
   step, it replaces the output.
4. **Revocation.** Long-lived certs need CRL/OCSP or short lifetimes with an issuance service.
   `cossacklabs/acra` is the scale-of-work evidence: `network/crl.go` is several hundred lines of
   CRL config, HTTP/file fetching with an LRU cache, `ErrOutdatedCRL`, and a four-value policy
   flag — machinery that exists *only* because long-lived client certificates need a way to be
   withdrawn.
5. **It fixes neither problem this card is about.** It does not stop a terminating proxy seeing
   the credential in cleartext, and it does nothing for the rate-limit key.

There is also a caveat that belongs in any future ADR: **RFC 8446 Appendix E.1.2** — a client
that has sent authentication data "cannot be sure whether the server afterwards considers the
client to be authenticated or not", so mTLS gives the *server* strong assurance about the
*device* and gives the device no cryptographic proof that lever accepted it. And SPIFFE's own
operational literature warns that **connection lifetime must be ≤ credential lifetime**, because
a TLS 1.3 PSK-resumed session does not re-run client-certificate authentication — which matters
directly for lever, which issues long-lived tokens and keeps connections alive.

**Rejected, and recorded.** The cheap 80% of RFC 8705's benefit — "a stolen token is useless" —
is available without PKI by making the token sender-constrained (a per-request signature over a
device-held key), which is the same `cnf`/`x5t#S256` idea without a CA. That is a different
card's work.

### 8. Two rejected alternatives worth naming, so they are not re-proposed

**Unix domain socket as a TLS substitute — no.** Grafana has it as a first-class protocol
including an additive `serve_on_socket` mode, and Prometheus has an open issue for it
(`prometheus#20578`), so the mechanism exists. But: the peer credential is a **uid, not an
identity**, so a socket bypasses lever's entire device-token model; Tailscale's own history shows
socket-served endpoints becoming a root-privileged surface (`tailscale#19611`, `#22117`
restricted socket-served endpoints to root), and `tailscaled.sock` ships `0666` on platforms with
peer creds (`safesocket/unixsocket.go`); `systemd.socket`'s `SocketMode=` **defaults to 0666**.
`docs/research/pairing-codes-device-login.md:352-360` already records this reasoning as a
rejection *for a different feature*, and it carries over. A UDS also would not serve lever's
actual threat, which is a bearer token on the wire to a remote device. Separately,
`internal/server/server.go:214` hard-codes the network as the literal `"tcp"` — the seam exists
one layer down (`Serve(ctx, ln net.Listener)` at `:229` accepts an injected listener) but not
where the network is named.

**Tailnet / Tailscale as a third topology — not as a TLS substitute.** It is genuinely
documented by comparable projects (`permission-slip`: "no port forwarding, no manual TLS, your
own HTTPS hostname … only reachable from devices on your tailnet"), and `tsnet` makes it a
pure-Go option with `Server.ListenTLS`. But it *adds* a TLS layer rather than removing one
(Tailscale's own security best-practices page still says to get public certs "because browsers
are not aware of that"), it fails closed on two admin-console settings
(`tsnet`: "you must enable MagicDNS … you must enable HTTPS in the admin panel"), a headless
first boot needs a human with a browser — which collides with lever's "boots on a fresh machine
with an empty environment file" property — and the decisive problem: **a paired device is not
necessarily on the tailnet.** Serve identity headers "are not populated for traffic originating
from tagged devices", which is the likely Archimedes case.

### 9. systemd: the network side has one cheap win

`lever.service` hardens the process thoroughly and says **nothing** about the network: no cert
path, no proxy dependency, no `RateLimit=`. The one hard constraint it does impose is the empty
`CapabilityBoundingSet`/`AmbientCapabilities` pair (§3).

The cheap win, and it is a config-only change with no Go involved:

```
SocketBindDeny=any
SocketBindAllow=tcp:8080
```

`SocketBindAllow=`/`SocketBindDeny=` (systemd v249+) implement a `cgroup/bind4`/`bind6` filter
whose precedence rules match `IPAddressAllow=`/`IPAddressDeny=`, and which "apply to any
`bind(2)` system call invocation by the unit processes, **regardless in which network namespace
they are placed**." With these two lines an operator who sets `LEVER_ADDRESS=0.0.0.0:9090` gets
`bind: operation not permitted` instead of a surprise listener. That is the strongest
"impossible rather than documented" tool available on the network side.

Caveats to record rather than discover: the man page warns these "might not be supported on some
systems … and will have no effect in that case", recommending operators "not exclusively rely on
them for IP security"; `SocketBindAllow=` needs systemd v249+, `IPAddressAllow=` v235+,
`RestrictNetworkInterfaces=` v250+, and an older systemd **silently ignores** the directive; and
the `SocketBindTLSType=` directive the card's question implies **does not exist** — searched
`systemd.socket(5)`, `systemd.resource-control(5)` and targeted search, no such directive.

**Socket activation is the one path that would give lever TLS without
`CAP_NET_BIND_SERVICE`**, and lever already has the seam for it: `Server.Serve(ctx, ln
net.Listener)` (`internal/server/server.go:229`) takes a caller-supplied listener, which is what
tests already use. `coreos/go-systemd/v22/activation` even exposes
`TLSListeners(tlsConfig *tls.Config)`. Cost: a second unit file to ship and install, plus
systemd's own warning that an IP access list on a socket unit is **not** applied to sockets passed
into the service — "it is usually a good idea to replicate the IP access lists on both".
Recorded as available, not recommended while the topology is proxy-terminated.

`IPAddressAllow=`/`IPAddressDeny=` are worth adding but explicitly **not load-bearing**, for the
same eBPF caveat, and the same socket-activation caveat applies.

### 10. HSTS and the redirect: the proxy owns both, and lever emits nothing

RFC 6797 §7.2, final paragraph: *"An HSTS Host **MUST NOT** include the STS header field in HTTP
responses conveyed over non-secure transport."* So the failure mode of a naive implementation is
emitting a policy directive on the strength of an attacker-chosen header — the same defect as
`X-Forwarded-For`, since RFC 7239 §8.1 covers the whole header family. Go gives no help: grep for
`X-Forwarded` across `GOROOT/src/net/http/*.go` hits only `httputil/reverseproxy.go`, on the
*sending* side.

The correct arrangement is the one nginx, Caddy and Traefik already implement by default: **the
component that terminates TLS is the component that knows the scheme, so it redirects and emits
HSTS.** Traefik is the clearest implementation of the gate when an app *does* read forwarded
headers — `isTrustedIP(r.RemoteAddr)` fails ⇒ `DeleteXForwardedHeaders(r.Header)`, headers are
deleted rather than trusted — with `insecure` mode documented as "for tests purposes, not in
production".

For lever specifically this is close to moot (§3: no browser surface). Two statements are worth
recording anyway:

1. **If lever ever emits HSTS, it must be gated on `r.TLS != nil` or on a peer-trusted
   `X-Forwarded-Proto` — never on the header alone.**
2. **lever sets no `Cache-Control` anywhere** (grep empty). RFC 9111 §3.5 already forbids a shared
   cache storing a response to a request carrying an `Authorization` header unless a response
   directive allows it, so correctness currently rests on that RFC rather than on an explicit
   `no-store`. chi ships `middleware.NoCache` if an explicit header is ever wanted.

One RFC line that matters more than HSTS here: **RFC 9110 §11.6.2** — "A proxy forwarding a
request **MUST NOT** modify any `Authorization` header fields." A compliant proxy therefore
cannot substitute or strip lever's credential; but a proxy that *terminates* TLS sees it in
cleartext, which is the standing argument for keeping the proxy under the operator's control.

## Recommended package

Accepted by the card's owner on 2026-12-12. This is a decision record, not a plan.

| Decision | Recommendation | Grounded in |
|---|---|---|
| **TLS topology** | **Reverse proxy terminates public TLS. lever never terminates TLS — no `autocert`, no `TLSConfig`, no cert files.** | §3; unanimous precedent; lever has no browser surface; the unit cannot bind :80/:443 anyway |
| **chi version** | **Upgrade `go.mod` to v5.5.0.** Hard floor is v5.4.0; v5.5.0 is the clean pin and needs only `go 1.24`. | §1; four advisories, ranges re-verified on OSV |
| **Client address** | **Replace `chimw.RealIP`** with a resolver gated on `LEVER_TRUSTED_PROXIES`: empty ⇒ TCP peer only; peer in the list ⇒ one address, right-to-left, fail closed. | §1, §2; makes `CONTEXT.md`'s **Client address** term executable |
| **Not the count variant** | Do **not** adopt `ClientIPFromXFFTrustedProxies(n)`, which the abuse-protection design pre-named. It never inspects `RemoteAddr` and chi's own doc calls the count "brittle". | §1 |
| **Default bind** | **Keep `:8080`.** Narrow at the publish address, not in the app. | §4 |
| **prod guard** | **Fail at startup in `config.load`** when `LEVER_ENV=prod` and the base URL scheme is `http://` and no trusted proxy is declared. Message names the variable and the fix. Dev stays exempt so the documented loopback quickstart survives. | §5; Keycloak's shape; RFC 9700 §2.6 and §4.13 |
| **`/healthz`** | **Never gated by the guard or by any new middleware.** It is the invariant the bare-machine boot property rests on. | §5 (Rails' same-file exemption); `ARCHITECTURE.md:116-119` |
| **HSTS / redirect** | **The proxy owns both. lever emits nothing.** If ever added, gate on `r.TLS != nil` or a peer-trusted header. | §10 |
| **mTLS** | **No.** Record as rejected; note sender-constrained tokens as the future direction. | §7 |
| **Unix socket** | **No.** | §8 |
| **Tailnet** | **No**, not as a TLS substitute. | §8 |
| **`LEVER_BASE_URL`** | **Fix the two contradictory doc lines now** (`.env.example:32-33`, `README.md:117`) — the field is inert. Making it real is the notification card's work. | §6 |
| **systemd** | **`SocketBindDeny=any` + `SocketBindAllow=tcp:8080`**, and **journald `RateLimit=`** — the second item the abuse-protection design deferred here. | §9; `docs/research/pairing-abuse-protection-design.md:357, :362` |

  > **Superseded (ADR 0004) — journald `RateLimit=` is not a systemd deliverable.** The
  > `SocketBindDeny=any` + `SocketBindAllow=tcp:8080` half is what shipped. The `RateLimit=` half
  > was never available to ship: **there is no `RateLimit=` directive in a unit file**, so the
  > row names a thing that does not exist. The real ones are `[Service]
  > LogRateLimitIntervalSec=` and `LogRateLimitBurst=` (journald 240+), and ADR 0004 rejects
  > adding either, because lever's only log amplification is the claim-audit record and that path
  > is already bounded by the attempt budget at ten per address per ten minutes — the budget *is*
  > the log's rate limit. See `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md`,
  > "Considered options", last bullet.

### The three things this package costs

Named so they are accepted rather than discovered:

1. **A dependency bump with a behavioural change.** chi v5.2.3 → v5.5.0 moves a pin that
   `go.mod`'s comment block must explain, as `golang.org/x/time`'s does at `go.mod:8-13`. The
   upgrade alone changes nothing; the `RealIP` replacement is the change, and it must keep
   writing `r.RemoteAddr` or two readers change at once — the request log's `remote` field
   (`internal/server/middleware.go:146`) and the claim-budget key
   (`internal/server/claim_budget.go:89`). chi's `ClientIPFrom*` **deliberately does not mutate
   `RemoteAddr`**, so the mirror-back is lever's decision to make and to document.
2. **One existing test inverts.** `TestClaimBudgetAsksTheLimiterForTheClientAddressAndNow`
   (`internal/server/claim_budget_test.go:318-352`) currently sets
   `X-Forwarded-For: 203.0.113.9` and asserts the limiter *saw* it. That is a contract on today's
   unsafe behaviour and it must be rewritten to assert the new rule: with no trusted hop
   configured the header must **not** reach the key; with one configured from an allowed peer it
   must. Its shape (fake limiter recording keys, `postClaim` with a header map, `srv.Router()`,
   stdlib `t.Errorf`) carries over unchanged.
3. **Four files are within ~20 lines of the 600-line tripwire**, and AGENTS.md requires the split
   **in the same commit** that crosses it, not in a follow-up: `internal/config/config_test.go`
   (**596**), `internal/server/claim_budget_test.go` (**594**), `internal/config/config.go`
   (**509**), `cmd/lever/main.go` (**489**). A config-heavy answer must plan the split up front —
   `internal/config` has no sibling file today, so the split is a new file, not a reshuffle.

   > **Superseded (ADR 0004) — nothing was mirrored back into `r.RemoteAddr`.** Item 1's last two
   > sentences say the `RealIP` replacement "must keep writing `r.RemoteAddr`", and that the
   > mirror-back is lever's decision to make. It shipped the **opposite** way: `internal/server/clientip.go`
   > puts the answer on the request context and never mutates `RemoteAddr`, so a value an attacker
   > could rename by sending a header is not handed to every downstream reader as a fact about the
   > connection. The two named readers were migrated rather than fed — the request log's `remote`
   > field and the claim-budget key both call `ClientIPFrom(r.Context())`. The fallback is
   > `r.RemoteAddr` verbatim, port included: stripping the port would collapse clients behind one
   > NAT onto a single shared bucket. See `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md`,
   > "Consequences". (Item 3's line counts are also stale — `internal/config` has since gained
   > `config_prod.go`, `config_oidc.go` and `config_validate.go` — but that is a count, not a claim.)

### Change surface, for the planning session

Production: `internal/config/config.go` (new key(s), the cross-field guard beside `:427-429`,
the `Safe()` row, possibly `validateAddress`), `internal/server/middleware.go` (the chain at
`:60-71` and the `remote` log field), `internal/server/server.go` (only if the refusal moves
here), `cmd/lever/main.go` (composition beside `buildLimiter`, the `"lever listening"` line),
`go.mod` (the pin and its comment). **New file** `internal/server/<trustedproxy>.go` plus a
mirror test — one subject per file, and `middleware.go` is where a reader looks.

Docs that carry statements the decision must not contradict, and must therefore update:
`README.md:141-143` and `:161-164` and `:218-226`, `ARCHITECTURE.md:187-195` (its prohibition
makes the update mandatory, not optional), `CONTEXT.md:24-31` (may need a sentence, not a
rewrite), `.env.example`, `lever.service`.

Tests: `internal/config/config_test.go` (the `TestLoadErrors` `wantKey` table or the
`t.Setenv` form), `internal/server/middleware_test.go` (`TestRequestIDRejectsAnOverlongHeader` at
`:182-205` is the exact template — it drives `buildMiddlewareChain` directly with a raw
`httptest.NewRequest`, no router, no socket), `internal/server/claim_budget_test.go` (the
inverting test), `cmd/lever/main_test.go` (`TestRunReportsABusyAddress` at `:358-380` is the
model for "boot fails and the error names the offending value"). **None of this needs a
database, so none of it carries the `integration` tag** — that is what keeps it in the default
`go test ./...` and in both CI test steps.

## Evidence

Four research angles ran in parallel on 2026-12-12: precedent (web), mechanics (web + pinned
module cache + GOROOT), secure defaults (web), and local code (this tree at `0bbb940`).
Credibility, highest first:

- **Verified by the main session, independently, on 2026-12-12**: the four advisory ranges
  (`api.osv.dev/v1/vulns/{GHSA-9g5q-2w5x-hmxf,GHSA-rjr7-jggh-pgcp,GHSA-3fxj-6jh8-hvhx,GHSA-j6qf-3m9c-vwj3}`),
  chi's latest version and commit (`proxy.golang.org/github.com/go-chi/chi/v5/@latest` →
  v5.5.0, `3a33ba578e0dd93444e0ff386cc26e665d92e31e`, 2026-10-14), lever's pin (`go.mod:6`),
  the file line counts, and every local `path:line` claim re-read in the tree.
- **Official source code, permalinks at commit SHAs**: chi v5.2.3/v5.3.0/v5.4.0/v5.5.0
  (`middleware/realip.go`, `middleware/client_ip.go`), Grafana (`conf/defaults.ini`,
  `pkg/api/http_server.go`), Gitea (`modules/setting/server.go`, `session.go`, `cmd/web.go`),
  Headscale (`hscontrol/tls.go`, `hscontrol/types/config_errors.go`), Actual Budget
  (`packages/sync-server/src/app.ts`), Keycloak (`HttpPropertyMappers.java`, `HttpOptions.java`),
  Tailscale (`safesocket/unixsocket.go`, `tsnet/tsnet.go`, `ipn/ipnlocal/serve.go`),
  cossacklabs/acra (`network/crl.go`), navidrome (`server/middlewares.go`),
  `anatolykoptev/go-kit` (`httputil/trusted_proxy.go`), `go-chi/httprate` (`httprate.go`),
  labstack/echo (`ip.go`), `realclientip/realclientip-go`.
- **RFCs and specs**: 6797, 7239, 8446 (App. E.1.2), 8555 §8.3, 8705, 8737 §4, 9110 §11.6.2,
  9111 §3.5, 9700 §2.6/§4.9.3/§4.13.
- **Go project trackers**: `golang/go#46439` (autocert safe defaults, open), `#40376`/`#40161`
  (429 retries, open), `#42361` (autocert clustering, closed unresolved), `#51493`
  (`Header.Get` first-line), `#62459` (TLS 1.2 server default), `#79936`
  (`MaxHeaderValueCount`), `#83663` (autocert algorithms).
- **Official docs**: Vault TCP listener, step-ca production, Miniflux configuration, n8n
  production requirements, Keycloak reverse-proxy, Docker port publishing / security / deprecated,
  `systemd.socket(5)`, `systemd.resource-control(5)`, `systemd.exec(5)`, Let's Encrypt rate limits,
  Tailscale Serve.
- **Community, marked as such**: the headscale reverse-proxy page (self-flags as
  community-maintained and unverified), Stack Overflow and Docker-forum threads on container
  loopback binding.

Distinguishing verified from inferred throughout: the six-clause trusted-header rule, the
"nobody refuses on prod+plaintext" observation, the mTLS cost/benefit balance, and the systemd
ranking are **syntheses**, each built from individually cited clauses. Everything labelled with a
permalink or an RFC section is a verified fact.

## Unresolved contradictions

Recorded rather than smoothed:

1. **`README.md:141-143` asks the operator to strip forwarding headers at the edge; this package
   has the app enforce the same rule itself.** Both can be true, but README's sentence is the
   weaker guarantee and it is the one `cmd/lever/main.go:182` points at as canonical. It must be
   rewritten, not left as a second answer.
2. **`ARCHITECTURE.md:195` prohibits any doc from claiming the seam is closed, and this decision
   closes it.** The update is mandatory and the file must stop saying "until card `tsk_bdee67d5`
   lands" in four places (`ARCHITECTURE.md:193`, `README.md:163`,
   `internal/server/server.go:84`, `internal/server/claim_budget.go:68` and `:162`).
3. **The abuse-protection design pre-named `ClientIPFromXFFTrustedProxies` and this package
   rejects it** on chi's own documented grounds. The design's doc is `status: current` and should
   be marked superseded on this point when it is next touched — not silently overwritten.
4. **Keycloak and Gitea refuse or warn on config contradictions; Grafana and nobody else
   enforce anything.** There is no industry consensus to defer to here. The recommendation is
   lever's own, justified by the credential's shape (RFC 9700) rather than by precedent.

## Gaps

**What this research did not establish.** The planning session should treat each as unknown, not
as settled.

> **Settled after this research was written — recorded here so a reader does not take the gap
> list as the current state.** Two of the eight were answered by code that shipped first, and
> one of the two answers is the OPPOSITE of the shape this document's planning session intended.
>
> - **Gap 2 (the mirror-back) was settled the other way.** `internal/server/clientip.go` stores
>   the resolved address on the **request context**, read back with `ClientIPFrom(ctx)`, and
>   **never mutates `r.RemoteAddr`** — `r.RemoteAddr` stays what `net/http` put there. The
>   planning session's first option (write `RemoteAddr` back, matching chi v5.2.3's `RealIP`, so
>   the request-log `remote` field and the claim-budget key stay unchanged) was not taken. The
>   fallback keeps the **port** — `r.RemoteAddr` verbatim, `"192.0.2.1:1234"` and not
>   `"192.0.2.1"` — as policy rather than oversight: stripping it would collapse many clients
>   behind one NAT onto a single bare address and hand them one shared bucket, a stricter bound
>   on legitimate users than anybody asked for and a looser one on nobody.
> - **Gap 4 (the prod-guard rule) was settled in `internal/config/config_prod.go`, and its
>   answer inverts one of the gap's own sub-questions.** The loopback check is on the **listener**
>   (`LEVER_ADDRESS`'s host), not on the base URL's host: a loopback base URL is refused on
>   `:8080` (every interface), and an off-host base URL is *admitted* on `127.0.0.1:8080`, the
>   same-host-proxy topology. The guard requires the allowlist to be *declared* — any declared
>   prefix satisfies it, since it tests `len(cfg.TrustedProxies) > 0`, not a length threshold —
>   and the failure is a `*config.Error` from `load`, the recommendation §5 made. The guard's
>   first draft also carried a **sixth rule this research never contemplated**, and it was
>   **REMOVED before the card landed**: an operator who never set `LEVER_BASE_URL` at all was
>   accepted, on the argument that the loopback default (`http://localhost:8080`) stands and
>   nothing off-host was directed to a plaintext URL. It excused the exact configuration the
>   guard exists to refuse — `LEVER_ENV=prod` on its own, with the default `:8080` listener and no
>   declared proxy, booted and served on every interface in plaintext — because the exposure is
>   reachability in plaintext on every interface and not the base URL's host, which is the
>   listener/host inversion this gap had already warned about. An unset `LEVER_BASE_URL` is
>   therefore no excuse for a non-loopback listener, and the guard takes the resolved `*Config`
>   alone, with no provenance flag. `docs/decisions/0004-tls-terminated-by-a-
>   reverse-proxy.md` states the rule as shipped.
> - **Gap 1 (the live PoC) was NOT done here.** The advisories' ranges and the v5.4.0 fix were
>   read from `api.osv.dev` and `proxy.golang.org`, not reproduced against a running server; no
>   spoof was built and no peer check was proven to defeat one. That gap stands exactly as
>   written.
>
> Gaps 3, 5-8 stand. Gap 3 (`internal/ratelimit`'s missing IPv6 `/64` canonicalisation) is a
> filed gap on the Task board, not a fixed one: the SLAAC-rotation bypass is open.
>
> **Scope note (added 2026-12-14): Gap 3 is CLOSED. The two sentences above are a record of
> what was true when this report was written and are kept verbatim, exactly as gap 2's and
> gap 4's notes above keep the settled shape of the plan they contradict. The report's body
> is not rewritten; a snapshot that has been corrected where the reader lands is not a
> snapshot that can still mislead.**
>
> The bypass was closed by **`0705b27`** ("feat: canonicalise an IPv6 client address to its
> /64 before keying a budget") and **`59e6ce6`** ("fix: a /64 budget key is a masked address,
> and a zoned address is not canonicalised"). The canonicalisation lives in
> `internal/server/clientkey.go` — `CanonicaliseClientAddress`, which masks an IPv6 address to
> its /64 and returns everything else unchanged — and in its **two consumers**,
> `internal/server/claim_budget.go`, which keys the claim budget on
> `CanonicaliseClientAddress(ClientIPFrom(r.Context()))`, and `cmd/lever/login_budget.go`,
> which canonicalises the login budget's key before the `Allow` call.
> `grep -rn 'CanonicaliseClientAddress' internal/server cmd/lever` finds all three.
>
> **Gap 3's own grep still returns nothing, and that is by design, not a leftover.**
> `grep -rniE 'netip|ipv6|canonical|mask' internal/ratelimit/` returns nothing today exactly
> as it did when this report ran it, because `ratelimit` never could hold the fix: it is a
> leaf that never resolves an address — it partitions on whatever key it is handed — so the
> canonicalisation belongs in the consumers, which own both the resolver's answer and the
> request's context. A reader who took gap 3's stated location literally would "fix" the gap
> in the wrong package. `go-chi/httprate`'s `CanonicalizeIP`, the reference gap 3 named, made
> the same choice as `CanonicaliseClientAddress`; `clientkey.go` cites it and no dependency
> on httprate followed.
>
> The scope limits are deliberate and stay visible, so a reader does not "complete" them:
> **IPv4 is untouched** (no SLAAC analogue, and masking it would only tighten the bound for
> no gain), **v4-mapped IPv6 is untouched** (a /64 mask of `::ffff:a.b.c.d` is `::/64`, which
> would pool every such client into one bucket), and a **zoned address is returned unchanged**
> (a zone names a local interface, not a route). An unparseable address is returned unchanged,
> the fail-safe direction the resolver already promises.
>
> The same close is recorded in `docs/decisions/0004-tls-terminated-by-a-reverse-proxy.md`'s
> Addendum, in `ARCHITECTURE.md`'s seams section and in `README.md`'s budget paragraphs.
> Gaps 5-8 stand, and gap 1 still stands exactly as written: no live PoC was built here.

1. **No live PoC against chi v5.5.0.** The advisories' ranges and the v5.4.0 fix were read, not
   reproduced. A session that implements the resolver should build the spoof and confirm the peer
   check defeats it before trusting the upgrade.
2. **The mirror-back decision is unmade.** chi's `ClientIPFrom*` deliberately does not mutate
   `RemoteAddr`; lever has two readers that depend on it having happened. Whether the new resolver
   writes `RemoteAddr` (matching chi v5.2.3's behaviour and keeping both readers and their tests
   unchanged) or stores a `netip.Addr` in context and both readers change is **not decided here**
   — it is the first thing the plan must settle, because it determines how many files move.
3. **`internal/ratelimit` has no IPv6 `/64` canonicalisation** (verified by grep). Fixing client
   address resolution without it leaves the SLAAC-rotation bypass open: an IPv6 client rotates
   inside its own /64 and wins a fresh bucket per request. `go-chi/httprate`'s `CanonicalizeIP` is
   the ready-made reference. **This is a real hole adjacent to this card's decision, and it is
   easy to ship the fix and leave it open.**

   *(**Superseded 2026-12-14 — the bypass is closed and item 3 is now a warning that was
   taken.** The canonicalisation shipped in the consumers, not in `internal/ratelimit`:
   `server.CanonicaliseClientAddress` (`internal/server/clientkey.go`) masks an IPv6 address to
   its /64, and `internal/server/claim_budget.go` and `cmd/lever/login_budget.go` are its two
   call sites — `0705b27`, extended by `59e6ce6`. The text above is kept as the record of the
   risk; the full close, including why the `internal/ratelimit` grep still returns nothing by
   design, is the scope note in the gap list above.)*
4. **The exact prod-guard rule is not pinned.** "prod + `http://` base URL + no trusted proxy" is
   the shape, but three sub-questions are open: does a `localhost`/`127.0.0.1` base URL stay
   legal in prod (Keycloak does not exempt hosts; Django's `ALLOWED_HOSTS` check does), does the
   guard require the allowlist to be non-empty or only to be *declared*, and is the failure a
   `*config.Error` from `load` (recommended, §5) or a check in `server.New`?
5. **No precedent exists for a `LEVER_BASE_URL`-scheme guard.** The closest are Keycloak (TLS vs
   HTTP, not URL scheme) and the paperless-ngx/wger "secret is the known default value" family.
   Defensible by RFC 9700, but there is no named precedent to copy message wording from.
6. **Not researched**: Plane, Uptime Kuma, WireGuard-api panels, and other small Go APIs;
   Tailscale's own control plane (closed-source — headscale, the open reimplementation, was
   substituted); the Rust/Axum `tower-http::RequireTLS` and `actix-web::SecureTransport`
   precedents; Kubernetes probe semantics as a third `/healthz` consumer; ACME client
   alternatives (`lego`, `mholt/acmez`) — moot while the topology is proxy-terminated, but the
   natural next question if it ever is not.
7. **Two claims the research could not source, recorded so nobody repeats them as fact**:
   Express's widely-quoted "can't set `trust proxy` when running in production" warning **does not
   exist** in the 4.x source (`lib/utils.js#compileTrust` has no `NODE_ENV` branch); and
   **`SocketBindTLSType=` is not a systemd directive.**
8. **CI will not notice either way.** No image build, no TLS step, no proxy in
   `.github/workflows/ci.yml`. Every guarantee in this package is only as real as the unit test
   that pins it.

**Next step for the planning session:** start from finding §1 and gap 2 — the chi upgrade and
the `RemoteAddr` mirror-back decision are the only items that change other cards' files, and
`internal/server/claim_budget_test.go:318-352` inverting is the failing test that proves the
decision landed.