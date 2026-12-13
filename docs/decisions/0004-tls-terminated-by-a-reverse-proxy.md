---
status: accepted
date: 2026-12-12
amended: 2026-12-13
superseded-by:
---

# A reverse proxy terminates public TLS and lever never does, a declared proxy is the only source of the client address, and prod refuses a plaintext base URL on a listener that is not loopback

The evidence base for every claim below is `docs/research/tls-deployment-topology.md`, which
gathered the precedent, the mechanics and the standards and laid out the option set without
deciding; the sections and advisories named here are cited there rather than re-derived. This
record is 0004 and not 0003: `0003-human-session-and-federated-subject-scoping.md` is the
human-session ADR, the two decisions share nothing except a date, and neither existing ADR is
renumbered or retitled by this one — no second file claims 0003.

**The decision.** A reverse proxy the operator runs terminates public TLS, and lever never
does: no `TLSConfig`, no certificate files, no ACME client, and no setting for any of the
three. `LEVER_ADDRESS` keeps its `:8080` default, because a container's *publish* address is
where a listener is narrowed — Docker's `-p` DNAT forwards to the container's eth0 address and
not to its loopback, so binding `127.0.0.1` inside a container breaks published ports,
`docker run -P`, compose port mappings and external load-balancer healthchecks for no security
gain. The client address is the TCP peer, unless `LEVER_TRUSTED_PROXIES` declares the peer, in
which case `X-Forwarded-For` is walked right-to-left and the first entry that is not a declared
proxy is the answer. `LEVER_ENV=prod` refuses to start when the base URL is plaintext, the
listener is not loopback-bound, and no proxy is declared. A reader who wants the argument for
each half reads the research report's findings §3 (the topology), §4 (the bind), §5 (the guard)
and §1-§2 (the client address).

## Considered options

- **autocert in the binary** — `golang.org/x/crypto/acme/autocert`. Rejected on eight counts,
  every one of them verified in the package at v0.61.0 rather than assumed. It needs inbound
  :80 (HTTP-01) or :443 (TLS-ALPN-01), and both RFC 8555 §8.3 and RFC 8737 §4 say MUST at step
  3 of their respective flows; TLS-ALPN-01 can therefore never work behind a terminating proxy,
  because the proxy is the component answering the handshake. A nil `HostPolicy` is a
  documented attack — autocert's own doc warns that "anyone on the internet can cause a server
  running autocert to send many requests to a CA" — and `GetCertificate` blocks the handshake
  for up to five minutes on a cold issuance. 429 handling is still broken upstream:
  `golang/go#40376` and `golang/go#40161` are both open and labelled `NeedsInvestigation`, and
  `Client.post` retries until the context is done, which inside that five-minute window means a
  rate-limited first issuance burns five minutes of a client's handshake and then fails. There
  is no DNS-01, so the behind-NAT, no-inbound-ports and behind-someone-else's-proxy cases have
  no autocert path at all — which is precisely the case that motivates using a proxy.
  `DirCache` is mandatory in practice, because in-memory state keeps the certificate *and the
  ACME account key* only for the process lifetime, against Let's Encrypt's limit of five new
  certificates per exact set of identifiers per 7 days whose own "Common Causes" list names
  "deleting your ACME client's configuration data each time you deploy your application". It is
  never clusterable — `golang/go#42361` is the definitive statement — because the manager's
  state and renewal maps are per-process. And `lever.service`'s empty `CapabilityBoundingSet=`
  and `AmbientCapabilities=` (lever.service:100-101) mean lever cannot bind :80 or :443 without
  changing two hardening lines and shipping a writable cache path, against a distroless
  `nonroot` image whose unit's only `ReadWritePaths` is `/var/lib/lever`, commented "lever
  writes nothing today".
- **BYO certificate files on `http.Server.TLSConfig`.** Rejected: it adds a certificate-reload
  story to a deployment that is distroless and writes nothing, and it still leaves :443
  unbindable under the same two capability lines, so it buys the reload problem without buying
  the port.
- **mTLS.** RFC 8705's benefit is real — the research quotes its §1 that only the party in
  possession of the private key can use the token, "unlike the case of the bearer token … where
  any party in possession of the access token can use it" — and it is aimed exactly at the
  weakness ADR 0002 records: a device token with **no expiry**, re-checked against the database
  on every request. The cost is a CA, per-device key generation and private-key custody on every
  platform lever supports, and enrollment: the pairing code *is* that out-of-band bootstrap, so
  mTLS does not remove the step, it replaces the output. Long-lived certificates then need
  CRL/OCSP or an issuance service with short lifetimes. It also fixes neither problem this
  record is about: it does not stop a terminating proxy reading the credential in cleartext, and
  it does nothing for the rate-limit key. One caveat belongs in any future attempt: RFC 8446
  Appendix E.1.2 — a client that has sent authentication data cannot be sure whether the server
  afterwards considers it authenticated, so mTLS gives the *server* assurance about the *device*
  and gives the device no proof that lever accepted it.
- **Unix domain socket.** Rejected: the peer credential is a uid, not an identity, so a socket
  bypasses lever's entire device-token model; `systemd.socket`'s `SocketMode=` defaults to
  `0666`, which is the same socket-served-endpoint-as-root surface Tailscale had to restrict;
  and it would not serve the actual threat, which is a bearer token on the wire to a remote
  device.
- **Tailnet / `tsnet`.** Rejected as a TLS substitute: it *adds* a TLS layer rather than removing
  one, a headless first boot needs a human with a browser — which collides with lever's "boots
  on a fresh machine with an empty environment file" property — and the decisive problem is that
  a paired device is not necessarily on the tailnet at all.
- **HSTS and HTTP→HTTPS redirect inside lever.** Rejected. RFC 6797 §7.2 is explicit that "An
  HSTS Host MUST NOT include the STS header field in HTTP responses conveyed over non-secure
  transport", and Go gives no way to know the scheme except through an attacker-chosen header,
  so a naive implementation would emit a policy directive on an attacker's say-so — the same
  defect as `X-Forwarded-For`. More fundamentally, lever has no browser surface anywhere in
  `internal/` or `cmd/`: HSTS and 301-to-https are browser mechanisms, a device that ignores
  either gains nothing, and the component that terminates TLS is the component that knows the
  scheme, so the proxy owns both. If lever ever emits HSTS it must be gated on `r.TLS != nil` or
  on a peer-trusted header, never on the header alone.
- **Binding `127.0.0.1` by default.** Rejected: it breaks Docker port publishing, `-P`, compose
  port mappings and external healthchecks, because `-p` DNATs to the container's eth0 address
  and not to its loopback. The correct place to make a container private is the publish address,
  not the application's bind.
- **`chimw.ClientIPFromXFFTrustedProxies(n)`** — the count variant the abuse-protection design
  pre-named. Rejected on chi's own documented grounds, which is the point of recording it here
  rather than quietly departing: it "does not inspect `r.RemoteAddr`", so it needs a firewall
  behind it, and chi's own v5.3.0 doc called the count approach "brittle to network architecture
  changes. If you add or remove a proxy level, numTrustedProxies silently becomes wrong and you
  may start trusting an attacker-supplied IP." The shipped answer is instead a hand-written
  resolver in `internal/server/clientip.go`, gated on the `LEVER_TRUSTED_PROXIES` prefix list.
- **journald log rate-limiting.** Rejected, because the directive it was filed against does not
  exist: there is no `RateLimit=` in a unit file. The real ones are `[Service]
  LogRateLimitIntervalSec=` and `LogRateLimitBurst=` from journald 240, and lever's only log
  amplification is the claim-audit record, which exists only on a path the attempt budget
  already bounds at ten per address per ten minutes — the budget *is* the log's rate limit.

## Why lever is first here

No surveyed project refuses to start on "production plus plaintext". Headscale warns both ways,
comparing the scheme of the URL it publishes against whether the listener really has a
certificate; Gitea refuses only in a narrower case (its ACME mode without `PROTOCOL=https`);
Keycloak refuses only in a narrower case (HTTPS material missing for a serving command); Grafana
ships `cookie_secure = false` with a comment and no enforcement at all; Django and Rails warn
instead of refusing. There is therefore no consensus to defer to, and the justification is the
credential's shape rather than precedent: RFC 9700 — the OAuth 2.0 Security BCP — §2.6 requires
a resource server to treat access tokens like other sensitive secrets and not to transfer them
in plaintext, and a device token is a long-lived bearer credential with no expiry (ADR 0002).
**The two sections do different work and must not be merged.** §2.6 is what justifies refusing
at all. §4.13 is about the reverse-proxy-to-application link — which is exactly what
`LEVER_TRUSTED_PROXIES` declares — and says nothing about whether lever's own listener is TLS,
so a guard justified by §4.13 alone would be reasoning about the wrong leg.

## The prod guard's rule, as shipped — five rules, and the listener decides

`internal/config/config_prod.go`'s `checkProdExposure` is the whole rule, and it reads four
fields at once — `Env`, `Address`, `BaseURL`, `TrustedProxies` — because the answer is a
relationship between them and not a property of any one. Five rules, in order, stopping at the
first accept: not prod, so nothing to enforce; a declared proxy, which is the operator's answer
to "is the plaintext leg protected" and settles what the process cannot see; an `https` base URL,
which starts **whatever the listener does**, because the one place plaintext would otherwise be
handed out is encrypted; a listener whose host is loopback, because a plaintext base URL is only
survivable when nothing off-host can reach the listener; otherwise refuse on `LEVER_BASE_URL`,
naming the three ways out — put a reverse proxy in front and declare it with
`LEVER_TRUSTED_PROXIES`; set `LEVER_BASE_URL` to the `https://` URL clients use; or bind
`LEVER_ADDRESS` to loopback, e.g. `127.0.0.1:8080`, so a same-host proxy can reach the listener
and nothing off-host can. The third is the escape that keeps the shipped default usable, and an
earlier draft of this paragraph listed only two actions in three clauses: it repeated
`LEVER_TRUSTED_PROXIES` as a separate "if the proxy is on this host" switch, which implies a
same-host flag that does not exist and never named the loopback bind at all.

The loopback check is attributed to the **listener** and deliberately not to the base URL's
host, and that is the part a reader is most likely to "simplify" wrongly. A `https` base URL
starts whatever the listener does. A plaintext base URL starts only when `LEVER_ADDRESS`'s host
is loopback, because then only a same-host proxy can reach it — `http://lever.example.com` on
`127.0.0.1:8080` is nginx terminating TLS on the host with the plaintext leg never leaving it.
And the **default** `LEVER_ADDRESS=:8080` — an empty host, which means every interface and not
loopback — with a plaintext base URL and no declared proxy fails: `net.SplitHostPort(":8080")`
returns an empty host and a nil error, so treating that as safe would invert the whole guard,
refusing the contained topologies and admitting the exposure.

**An unset `LEVER_BASE_URL` does not excuse a non-loopback listener**, and that is worth stating
here rather than leaving in a comment, because it is the reading most likely to be re-argued. The
exposure is not the URL's host; it is that clients can be **reached in plaintext on every
interface** while `prod` claims stricter behaviour, and only `LEVER_ADDRESS` says how far the
listener answers. `LEVER_ENV=prod` on its own therefore loads the default `http://localhost:8080`
on the default `:8080` listener and is **refused** on `LEVER_BASE_URL` — the same three ways out
enumerated above. The loopback default is a URL nothing off-host would be handed in plaintext, which
is true and beside the point, because nothing stops a client from connecting to the peer address
instead.

An earlier draft of the guard carried a **sixth rule** doing the opposite — an operator who never
set `LEVER_BASE_URL` was accepted, on the argument that the loopback default stands and nothing
off-host was directed to a plaintext URL — and `load` threaded a `baseURLSet` flag through so the
guard could tell that boot from a configured one. It was **removed** before this record landed.
It was the same mistake as inspecting the base URL's host: it read the provenance of `BaseURL` to
answer a question only `Address` can answer, and in doing so it accepted precisely the
configuration the guard exists to refuse, invisibly — prod booted, logged `lever starting`, and
served on every interface. The rule above is the card's done-when verbatim, so removing a rule,
merging two, or adding a sixth is a scope change and not a tidy-up.

The trade the guard does **not** close is recorded in that file rather than hidden. `prod` + a
loopback listener + a plaintext base URL + no declared proxies **starts**, and serves device
tokens over a plaintext listener that only loopback can reach: the exposure is *contained to the
host*, not eliminated. lever cannot do better here, because `config` cannot see whether a
database is configured in any meaningful sense — `DatabaseURL` is optional by design — so it
cannot tell "prod with real storage" from "prod on a laptop", and it refuses the composition
where the plaintext is reachable off-host instead of guessing.

The guard also gates `lever -migrate up`, not just serving: `main` in `cmd/lever/main.go`
calls `config.Load()` first thing and only reaches the `-migrate` branch — `if *migrate != ""`,
which wraps `runMigrations` — after the logger is built, so a prod-shaped environment that this
guard refuses fails a migration run too, before any logger exists and with the error on stderr.
(Both call sites are cited by symbol, not by line, because a line number is a fact about a file
that moves — the same reasoning the previous pass recorded when it dropped the line-number
citations from `applyStatementTimeout`'s doc in `internal/store/store.go`.)

## Consequences

- **chi moves v5.2.3 → v5.5.0 and `chimw.RealIP` is out of the middleware chain.** The pin sat
  inside four open advisories, and each is cited with its range so a reader can check it against
  the pin rather than take a summary for one: `GHSA-9g5q-2w5x-hmxf` (introduced `0`, fixed
  `5.3.0`) and `GHSA-rjr7-jggh-pgcp` (`0` → `5.3.0`) are the `X-Forwarded-For` spoofing pair,
  `GHSA-3fxj-6jh8-hvhx` (`5.2.1` → `5.3.0`) is the `middleware.RealIP` one whose impact section
  names rate-limit evasion, and `GHSA-j6qf-3m9c-vwj3` (`0` → `5.4.0`) is client-IP spoofing in
  `ClientIPFromXFF`. **Both facts about the fourth matter:** v5.2.3 was affected by it, *and* it
  is what sets the floor at v5.4.0 rather than v5.3.0, because it is what makes chi's own
  `ClientIPFrom*` replacement safe at all — until `5.4.0` the recommended fix never verified
  that the direct TCP peer belonged to the trusted CIDR, so a client that could reach lever
  directly could append a trusted-looking proxy address. v5.5.0 is the clean pin; v5.4.0 clears
  the client-IP ones but still reports `GHSA-rqrp-8cg2-5958`, which lever does not touch
  because it uses neither `SupressNotFound` nor `RedirectSlashes`. The bump alone changed no
  behaviour lever depends on: the upgrade *exposes* a safe API, and mounting the resolver is the
  change.
- **The resolver's answer lives on the request context, not on `r.RemoteAddr`, and the fallback
  keeps the port.** `ClientIPFrom(ctx)` is the shipped shape; `internal/server/clientip.go`
  never writes `RemoteAddr`, so a value an attacker could rename by sending a header is not
  handed to every downstream reader as a fact about the connection, and `r.RemoteAddr` stays
  what `net/http` put there. The fallback is `r.RemoteAddr` verbatim — `"192.0.2.1:1234"`, port
  included — and the port's retention is **deliberate**: stripping it would collapse many
  clients behind one NAT onto a single bare address and share one bucket, which is a stricter
  bound on legitimate users than anybody asked for and a looser one on nobody. An ephemeral
  source port is not more identifying than the address it is attached to.
- **One environment variable and one guard.** `LEVER_TRUSTED_PROXIES` is parsed by
  `parseTrustedProxies` in `internal/config/config_oidc.go` into `[]netip.Prefix`, defaults to
  empty — trust nothing — and a malformed prefix is a startup error rather than a silently
  ignored element. `checkProdExposure` is the second cross-field rule in `load`, beside the
  SMTP one, and its failure is a typed `*config.Error` naming key, reason and the fix.
- **The IPv6 `/64` canonicalisation gap is left OPEN.** `internal/ratelimit` has no
  canonicalisation, so an IPv6 client rotating inside its own /64 wins a fresh bucket per
  request — the SLAAC-rotation bypass this resolver does not close. It is a filed gap, not a
  closed one, and the grep that proves it is still open is
  `grep -rniE 'netip|ipv6|canonical|mask' internal/ratelimit/`, which returns nothing.
  *(Superseded — the gap was closed later; see the Addendum. The bullet above is kept
  verbatim as the record of what was true when this ADR landed.)*
- **`docs/research/pairing-abuse-protection-design.md` is marked superseded on the two points
  this record overturns** — the pre-naming of `ClientIPFromXFFTrustedProxies`, and the journald
  `RateLimit=` deferral. Both notes are appended beside the original sentences, because that
  file is `status: current` evidence and silently overwriting it would destroy the record of
  what was decided and why.

## What this does not do

A reader of this ADR alone must not conclude that lever supports direct TLS. It does not, and
none of the following exists or is intended:

- no TLS listener of any kind — lever speaks plaintext HTTP and expects something in front of it
  to be the thing clients reach
- no certificate reload, no cert path, no key path, no watcher
- no ACME client, and no setting that would need one
- no mTLS, no client-certificate verification
- no HSTS response header, ever
- no HTTP→HTTPS redirect
- no `IPAddressAllow=`/`IPAddressDeny=` in `lever.service`, for the same eBPF-availability
  caveat the `SocketBind*` pair carries; the host firewall is the right tool for those
- no RFC 7239 `Forwarded:` support. lever reads `X-Forwarded-For` and nothing else: `X-Real-IP`
  and `True-Client-IP` are not read, each names a single address rather than a chain, and a proxy
  configured to emit `Forwarded:` instead leaves every request attributed to the proxy's own
  address.

## Addendum — 2026-12-13: the IPv6 `/64` gap is CLOSED

The Consequences bullet "The IPv6 `/64` canonicalisation gap is left OPEN" is a stale factual
claim, and it is corrected here rather than rewritten in place: this ADR's body records what
was decided and what was true when it landed, and an accepted ADR's body is not edited. The
DECISION stands unchanged — a reverse proxy terminates TLS, `LEVER_TRUSTED_PROXIES` is the
only source of the client address, `prod` refuses the plaintext exposure — and nothing below
reopens any of it. What changed is one fact the bullet recorded.

**The gap was closed by `0705b27` ("feat: canonicalise an IPv6 client address to its /64
before keying a budget"), extended by `59e6ce6` ("fix: a /64 budget key is a masked address,
and a zoned address is not canonicalised").** The canonicalisation lives in
`internal/server/clientkey.go` — `CanonicaliseClientAddress`, which masks an IPv6 address to
its /64 and returns everything else unchanged — and in its two consumers:
`internal/server/claim_budget.go`, which keys the claim budget on
`CanonicaliseClientAddress(ClientIPFrom(...))`, and `cmd/lever/login_budget.go`, which
canonicalises the login budget's key before the `Allow` call. `grep -rn
'CanonicaliseClientAddress' internal/server cmd/lever` finds all three.

**`internal/ratelimit` deliberately stays untouched**, and that is the part to read
carefully, because the bullet's own grep is still true:
`grep -rniE 'netip|ipv6|canonical|mask' internal/ratelimit/` still returns nothing. The grep
proves the canonicalisation is not in that package, and it never could be: `ratelimit` is a
leaf that never resolves an address — it partitions on whatever key it is handed — so the
canonicalisation belongs in the consumers, which own both the resolver's answer and the
request's context. A reader who acts on the bullet's stated reason would "fix" the gap in the
wrong package. The key the budgets use is the `/64`-masked form; the audit records' `remote`
field still carries the resolved address verbatim, because that field is a fact about the
connection and the mask is a bucket decision — the doctrine `clientkey.go`'s "WHAT IT MUST
NOT BE USED FOR" paragraph states.

The scope limits are deliberate and stay visible: **IPv4 is untouched** (no SLAAC analogue,
and masking it would only tighten the bound for no gain), **v4-mapped IPv6 is untouched**
(a /64 mask of `::ffff:a.b.c.d` is `::/64`, which would pool every such client into one
bucket), and a **zoned address is returned unchanged** (a zone names a local interface, not a
route, so merging zones would hand a budget to whoever chose to present one). An unparseable
address is returned unchanged, the fail-safe direction the resolver already promises.

The same close is recorded in `ARCHITECTURE.md`'s seams section and in `README.md`'s budget
paragraphs; this addendum is the durable record of why.
