# The OIDC Go library decision — what "pluggable providers" actually costs in dependencies

Research angle for the OIDC-human-front-door card. No recommendation is made here;
the report states facts, marks each one, and names gaps. Every dependency count
below was resolved locally with the Go module proxy (`go list -m all` in a scratch
module at `/tmp/oidcprobe`), not read from READMEs.

## 0. Ground truth from the worktree

- **verified fact** — `go.mod` in `lever-feature-oidc-human-front-door` has exactly
  three direct requires: `github.com/go-chi/chi/v5 v5.2.3`, `github.com/jackc/pgx/v5
  v5.13.0`, `golang.org/x/time v0.15.0` (the third carries the per-address claim
  budget comment). Indirects: jackc/pgpassfile, jackc/pgservicefile, jackc/puddle/v2,
  golang.org/x/sync, golang.org/x/text.
- **verified fact** — `internal/auth` imports no package of ours
  (ARCHITECTURE.md dependency rule: `auth` imports nothing of ours; `PairingStore`
  and `TokenVerifier` are declared where consumed). `internal/auth/*.go` import
  only stdlib + test helpers.
- **verified fact** — lever's graph today contains **none** of: go-jose, x/oauth2,
  golang.org/x/crypto, golang.org/x/net (the x/ packages lever has are `x/time`,
  `x/sync`, `x/text`). So *any* OIDC library adds new modules to the graph.

## 1. `github.com/coreos/go-oidc/v3` — the de-facto standard

### Dependency footprint (measured, not quoted)

**verified fact** — At **v3.22.0** (latest, released Dec 3 2026 per pkg.go.dev),
`go.mod` requires only two modules: `github.com/go-jose/go-jose/v4 v4.1.8` and
`golang.org/x/oauth2 v0.36.0`. The graph shrunk over time: at **v3.15.0** it also
required `golang.org/x/net v0.37.0` and `golang.org/x/crypto v0.36.0` (indirect).

Full module graph after `go mod tidy` with an import of `go-oidc/v3/oidc`:

| Module | In graph | Overlaps lever? |
| --- | --- | --- |
| `github.com/go-jose/go-jose/v4` | yes (new) | no |
| `golang.org/x/oauth2` | yes (new) | no |
| `cloud.google.com/go/compute/metadata v0.3.0` | yes, but **pruned** | no |
| `golang.org/x/net`, `golang.org/x/crypto` (≤v3.15) | dropped since v3.16 | no |
| `github.com/golang-jwt/jwt` etc. | never | no |

Notes on the pruned entry: `golang.org/x/oauth2 v0.36.0`'s go.mod requires
`cloud.google.com/go/compute/metadata`, but oauth2 imports it only for Google Cloud
platform token sourcing; with module graph pruning it appears in the build list but
**not in the compiled binary** unless lever imports `oauth2/google`. **reasonable
inference** — the practical compile-time addition to lever's binary is go-jose
itself (it declares no requires) plus x/oauth2: **two new modules, one new
non-stdlib crypto/JWT dependency tree (go-jose)**. **verified fact** — none of
these is already in lever's graph.

**reasonable inference** — go-jose/v4 is a full JOSE implementation (JWS/JWE/JWK/JWT).
It is the actual surface being added; x/oauth2 is thin.

### Maintenance

- **verified fact** — latest release **v3.22.0, Dec 3 2026** (pkg.go.dev; release
  notes cite ML-DSA support PR #507 and CI updates #518). Repo `pushed_at`
  2026-12-03, 2,520 stars, 30 open issues (PRs included), not archived (GitHub API).
  6 releases in the trailing 365 days per awesomerepos snapshot; v3.21.0 was
  Sep 1 2026, v3.20.0 Jul 8 2026, v3.19.0 Jun 17 2026.
- **verified fact** — `MAINTAINERS` file in the module names **Eric Chiang
  (Google), Mike Danese (Google), Rithu Leena John (Red Hat)**. CoreOS-adjacent
  origin, but ownership is today via these individuals; the repo has a `SECURITY.md`
  with an explicit scope and supported versions (v2 and v3 branches).
- **verified fact** — pkg.go.dev shows the oidc package imported by **2,082 modules /
  1,331 packages**; the README itself says "imported by over 1000 open source
  projects" (README, conservative by its own link).
- **reasonable inference** — the cadence (roughly monthly-to-quarterly tags, 2026)
  and Google/Red Hat maintainer overlap read as actively maintained, not in
  maintenance-only mode. **speculation** — no claim about issue-response latency;
  I did not measure triage times.

### What it does and does not implement

Read from `oidc/oidc.go`, `verify.go`, `jwks.go` at v3.22.0:

- **verified fact** — **discovery**: `NewProvider(ctx, issuer)` fetches
  `.well-known/openid-configuration`; `Provider.Endpoint()` yields an
  `oauth2.Endpoint`, `Provider.Claims` decodes raw claims. Done.
- **verified fact** — **ID-token verification**: `IDTokenVerifier.Verify` checks
  signature (via a `KeySet`), `iss` (with a documented Google
  `accounts.google.com` vs `https://` special case), `aud`/ClientID (with explicit
  `SkipClientIDCheck`/`azp` caveat in the comment), `exp`, `nbf` (5-minute leeway).
  It does **not** check `iat` freshness and it explicitly does **not** check `nonce`:
  the doc comment says *"Verify does NOT do nonce validation, which is the caller's
  responsibility."* A `Nonce()` AuthCodeOption helper exists to put `nonce` on the
  authorize URL, and `IDToken.Nonce` is exposed — matching happens in your code.
- **verified fact** — **key rotation**: `RemoteKeySet` caches JWKS in memory, and
  on a `kid` miss re-fetches the remote set — the comment cites the spec's
  `RotateSigKeys` section. Unknown-alg JWKs are skipped rather than failing the set
  (issue #490, secp256k1/post-quantum keys). There is an `inflight` single-flight
  dedupe so concurrent misses trigger one fetch. No TTL-based revalidation; rotation
  is miss-driven.
- **verified fact** — **`state` and PKCE are NOT in go-oidc.** It is not an
  authorization-code driver at all: it hands you a `KeySet` + `IDTokenVerifier` +
  `Provider.Claims`, and defers the flow half to `golang.org/x/oauth2`
  (`oauth2.Config.AuthCodeURL`, `Exchange`) plus `Provider.Endpoint()`. `state` is
  x/oauth2's `oauth2.GenerateVerifier`-adjacent territory and is entirely your code
  (generate, store in session, compare). PKCE S256 is x/oauth2's `SetAuthCodeOption`
  (`oauth2.S256ChallengeOption`) — the crypto (`crypto/sha256`, base64url) is yours
  or x/oauth2's, but nothing in go-oidc enforces its presence.
- **verified fact** — scope: go-oidc is the **verification half** (RP/ID-token side)
  plus discovery and userinfo. It is **not** end-to-end auth-code+PKCE; it does not
  run a server or manage redirects/sessions. The zitadel README makes the same
  framing explicit about go-oidc: "go-oidc does only support RP."

**Bottom line for lever**: go-oidc gives discovery + JWKS + rotation + RS256/ES256/…
ID-token verification, and leaves `state`, PKCE wiring, nonce comparison, and
session/redirect handling to you (some via x/oauth2). Cost: **+2 modules
(go-jose/v4, x/oauth2), neither already present**, one of them (go-jose) a real
JOSE stack.

## 2. Comparison table (client libraries; provider+client marked)

Dependency counts resolved from each module's `go.mod` via the proxy; "client"
means relying-party only.

| Library | Role | License | Latest | Deps pulled (non-std, transitive graph) | Maintenance signal | In lever's graph? |
| --- | --- | --- | --- | --- | --- | --- |
| **coreos/go-oidc/v3** (v3.22.0) | client (RP) | Apache-2.0 | v3.22.0, Dec 3 2026 | go-jose/go-jose/v4, x/oauth2 (+compute/metadata, pruned) | 2,520★, 30 open, Google+RedHat maintainers, ~monthly tags | no |
| **zitadel/oidc/v3** (v3.55.1) | **provider + client** | Apache-2.0 | v3.55.1 (v4 also published Nov 2026) | 17 direct requires incl. go-chi, go-jose/v4, google/uuid, gorilla/securecookie, rs/cors, muhlemmer/gu + httpforwarded, zitadel/schema, otel (trace+metric), stretchr/testify, bmatcuk/doublestar, jeremija/gosubmit, google/go-github, golang/mock; + indirect xxhash, go-logr, x/crypto, x/net, yaml/v3 | 1,936★, 48 open, pushed 2026-12-09, very active (282 releases), OIDF-certified RP | partially — go-chi yes, go-jose no |
| **luikyv/go-oidc** | **provider (OP)** + some client | MIT | v0.17.0 | go-jose/v4, google/go-cmp, google/uuid (3 direct, stdlib-leaning) | OIDF-certified (Basic OP, FAPI 1/2) by solo certifier; single-maintainer | no |
| **golang-jwt/jwt** (JWT only) | JWT lib (not OIDC) | MIT | actively released | **zero** external deps (stdlib only) | the de-facto Go JWT lib; **has 2024 CVEs** (see §3) | no |
| **relab/oidc** | — | — | — | — | **could not verify it exists** (see gap) | — |
| **openid-certifier/\*** | — | — | — | — | **could not verify** — GitHub org + module path not resolvable (see gap) | — |

**verified fact** — zitadel/oidc is dramatically heavier: its go.mod lists 17 direct
requires including an OpenTelemetry tracing stack, gorilla/securecookie, rs/cors,
and a testify dependency. It is a full **provider + client** SDK ( zitadel's own
product), not a lean RP library. For a lever that only needs to be an RP, this is
the wrong shape: it would drag in OTel, a web framework's worth of helpers, and
cookie/session machinery.

**verified fact** — luikyv/go-oidc is deliberately small (go-jose/v4 + go-cmp +
uuid) and is an **Authorization Server (OP)**, i.e. the provider side, not an RP
client. It is the mirror image of what lever needs.

**reasonable inference** — the only two entries that are genuinely *lean RP client +
discovery + verification* libraries are **go-oidc/v3** and **hand-rolled stdlib**.
Everything else is either a provider SDK (zitadel, luikyv) or a plain JWT lib
(golang-jwt) that still leaves discovery/JWKS/PKCE/state to you.

### Gaps on #2 (named honestly)

- **`github.com/relab/oidc` — cannot verify existence.** GitHub returns 404 for the
  repo, `pkg.go.dev/github.com/relab/oidc` returns 404, and the Go module proxy
  returns 404 for `@v/list`. `relab` is a real org (goxos, hotstuff, gorums —
  consensus/Paxos, MIT) but I found **no OIDC module** under it. **speculation** —
  the name in the card may be a mis-transcription; I could not find any 2025-2026
  newcomer at that path.
- **`github.com/openid-certifier/*` — cannot resolve.** The `openid-certifier` GitHub
  org is 404; `certifier`, `oidcc`, `occertifier` module paths all 404 on the proxy
  and pkg.go.dev. The related `openid-certification` org exists (oidctest,
  conformance-suite) but hosts test tooling, not a client library. **gap** — I could
  not confirm any Go OIDC client library under the "openid-certifier" name; if the
  card means the OIDF *certifier test tool* it is a conformance harness, not a
  dependency for an RP.
- **2025-2026 newcomers**: the strongest real signals I found are wrapper libraries
  that *themselves depend on go-oidc* rather than replace it — e.g.
  `vAudience/go-vai-oidc` (public deps: go-oidc/v3, chi, x/oauth2) and
  `infodancer/oidclient` ("experimental… consider coreos/go-oidc"). That is
  evidence go-oidc is the substrate, not that a leaner alternative displaced it.
  **speculation** — no verified first-party 2026 library beats go-oidc on
  dependencies for the RP case.

## 3. The hand-rolled option, scoped honestly

The card's scoped flow: fetch `.well-known/openid-configuration`, fetch JWKS, verify
an RS256 ID token (signature, `iss`, `aud`, `exp`, `iat`, `nonce`), build the
authorize URL with `state` + PKCE `S256`.

### What the Go standard library already does correctly

- **verified fact** — `crypto/rsa` (`rsa.VerifyPKCS1v15`), `crypto/ecdsa`,
  `crypto/sha256`, `crypto/subtle.ConstantTimeCompare`, `encoding/base64`
  (`base64.RawURLEncoding`), `encoding/json`, `net/http`, `crypto/rand` are all
  stdlib and correct primitives. RSA PKCS#1 v1.5 verification and ECDSA verification
  are one-liners given a parsed key.
- **verified fact** — base64url decode of the JWT header/payload and the PKCE
  `S256` challenge (`base64.RawURLEncoding.EncodeToString(sha256.Sum256(verifier))`)
  is a few lines of stdlib. `state` is `crypto/rand` bytes + `base64`/hex.
- **reasonable inference** — so the *primitives* for every item in the scoped flow
  are stdlib; nothing cryptographically hard is being re-invented.

### Where hand-rolled is genuinely risky — it is NOT the signature math

- **verified fact** — the risk is **claims-validation and key-rotation edges**, and
  the classic JWT footguns, not RSA/ECDSA arithmetic. Multiple sources converge:
  - The classic traps are `alg:none`, **algorithm confusion** (RS256 token verified
    as HS256 with the public key as the HMAC secret), `kid` injection, missing
    `iss`/`aud`/`exp`/`nonce` checks, and clock-skew handling. These are validation
    and key-selection bugs, not signature-verification bugs.
  - **verified fact** — real CVEs in *popular JWT libraries* (i.e. the "just use a
    library" crowd has had real breaks):
    - **CVE-2024-51744** (`golang-jwt/jwt` v4, fixed in 4.5.1; GHSA-29wx-vh33-7x7r):
      `ParseWithClaims` returned a combined error when a token was *both* expired and
      signature-invalid; a caller checking only `errors.Is(err, ErrTokenExpired)`
      would ignore the embedded `ErrTokenSignatureInvalid` and **accept invalid
      tokens**. Published Nov 4 2024. (NVD/GitLab advisory/cve.org.)
    - **CVE-2022-23540** (`node-jsonwebtoken` ≤8.5.1, fixed 9.0.0): insecure default
      algorithm → **signature-validation bypass** via `alg:none` when no `algorithms`
      list is passed and a falsy key is given.
    - **CVE-2022-23529 / -23541 / -23539** (`jsonwebtoken` ≤8.5.1): RCE via
      attacker-controlled key-retrieval object, and **algorithm/key confusion**
      (asymmetric token verified with symmetric HS256).
    - **CVE-2024-21664 / CVE-2024-28122** (`lestrrat-go/jwx`): nil-deref crash and
      JWE compression-ratio DoS in JWS/JWE parsing.
  - **reasonable inference** — the pattern across 2022–2024: the failures are in
    *validation policy and error handling*, exactly the parts a hand-rolled verifier
    must get right and a library is *supposed* to encode. That cuts both ways: it is
    the argument for a library, but the CVEs are all in *validation policy*, which a
    disciplined stdlib implementation with an explicit algorithm allow-list also
    encodes.
- **verified fact** — go-oidc itself pushes this burden onto the caller in specific
  ways: it does not check `nonce` (caller's job), it warns `RemoteKeySet.VerifySignature`
  "MUST NOT call directly… skips critical validations such as 'alg'", and its
  SECURITY.md explicitly declines to treat some stricter validations as
  vulnerabilities (the "azp" issue). So even with go-oidc, `nonce`, `state`, PKCE,
  and the authorize-URL construction are yours.
- **reasonable inference** — the honest hand-rolled risk ranking, smallest to
  largest: (1) signature math — low risk, stdlib is correct; (2) claims checks
  (`iss`/`aud`/`exp`/`iat`/`nonce`) — medium, mechanical but easy to skip one;
  (3) algorithm allow-listing / `kid`-scoped key selection / rotation-on-miss —
  where the real CVEs live and where a subtle bug is silent. **speculation** — a
  careful RS256-only, allow-listed, miss-triggered-refetch implementation is
  genuinely small and auditable; the danger is drift, not the initial code.
- **verified fact** — real repos ship exactly this hand-rolled stdlib RP and say so:
  - `OpenTodoApp/opentodo` `internal/oidc`: "using only the standard library:
    discovery, the authorization-code flow with PKCE, identity-token verification
    (RS256, PS256, ES256, EdDSA)."
  - `econumo/econumo` `internal/infra/oidc`: "implements the relying-party side of
    OpenID Connect with the standard library."
  - `sift` `internal/oidc`: "small, dependency-free OpenID Connect relying party…
    without pulling in a third-party library."
  - `dockwell` `internal/oidc`: "checks ID tokens with Go's standard library alone,
    so the agent build links no new module."
  - `deepteams/akerdock` `internal/oidc`: in-house RS256 check, PKCE S256 on every
    flow, "none and HMAC confusions die in one place."

## 4. Multi-provider discovery

- **verified fact** — go-oidc's shape is **one `Provider` per issuer**:
  `NewProvider(ctx, issuerURL)` does discovery and lazily creates one
  `RemoteKeySet` bound to that provider's `jwks_uri` (`p.commonRemoteKeySet`). To
  support N issuers you hold **N `*Provider` values**, each with its own JWKS cache
  and its own single-flight fetch. There is no built-in multi-issuer router.
- **verified fact** — per-provider cost: one discovery GET (once, at startup), one
  `RemoteKeySet` (a mutex + cached keys + an inflight slot), and a miss-triggered
  re-fetch on unknown `kid`. Keys are cached and rotation is **miss-driven, not
  TTL-driven** (no background revalidation). Concurrency-safe (`sync.RWMutex`).
- **reasonable inference** — that is cheap: N providers ≈ N small structs, all
  stdlib-concurrent, no goroutines spawned until a `kid` miss. For a handful of
  issuers this is a non-event; the per-provider state is tiny.
- **verified fact** — YAML-list-of-issuers precedent exists in the wild:
  - **dex** `connectors:` is literally a YAML **list of providers**, each with
    `type: oidc`, `id`, `name`, `config.issuer`, `clientID`, `clientSecret`,
    `redirectURI` (dexidp.io/docs/connectors/oidc; `examples/config-dev.yaml`).
    Multiple upstream OIDC issuers = multiple list entries.
  - **oauth2-proxy** `--extra-jwt-issuers` / `oidc_issuer_url` supports secondary
    issuers (`issuer=clientID` comma-separated); docs at
    oauth2-proxy.github.io. **oauth2-proxy's go.mod depends on
    `coreos/go-oidc/v3 v3.21.0`** — verified fact — i.e. the canonical multi-provider
    gateway is built on exactly the library in question.
- **reasonable inference** — a lever config shaped as a YAML list of
  `{issuer, client_id, client_secret, redirect_uri}` (dex-style) maps 1:1 onto "one
  `oidc.Provider` + one `RemoteKeySet` per entry." **speculation** — I did not find
  a *lever-specific* config precedent; dex and oauth2-proxy are the citable models.

## 5. Where the package would live

- **verified fact** — the constraint: `internal/auth` imports nothing of ours and
  has zero deps today; ARCHITECTURE.md's rule is one-way
  (`cmd → server → auth/notify/ratelimit → store`, `config` a leaf), and the card
  forbids dragging a dependency into `auth` without writing the reason down.
- **verified fact** — strong precedent for putting an OIDC **client** in its own
  package, several of them citing the *exact* dependency-isolation reason lever
  cares about:
  - **`apohor/rivolt` `internal/oidc`** — pkg.go.dev doc: "Package oidc adds an OIDC
    sign-in path alongside the static operator credential in `internal/auth`… Adding
    a third issuer in the same package would couple every code path to the OIDC
    dependency chain (go-oidc, go-jose, golang.org/x/oauth2). Keeping OIDC out here
    means a self-host build that doesn't enable OIDC pays zero runtime cost."
    Routes mount at `/oidc/{provider}/start|callback`. **This is the closest
    precedent to lever's situation** — an auth package kept clean, OIDC isolated.
  - **`Silo-Server/silo-plugin-auth-oidc` `internal/oidc`** — "small OpenID Connect
    relying-party client… It knows nothing about Silo accounts."
  - **`gardenlinux/feos` `internal/oidc`** — RP holding discovery doc + key set +
    code exchange + userinfo + logout; separate from the auth surface.
  - **`grafana/grafana`** — OIDC/OAuth lives in `pkg/login/social` (and
    `pkg/services/authn/clients`), not in a generic "auth" package; the social
    connectors are their own package tree.
  - **`dexidp/dex`** — `connector/` (one package per provider type, incl. `oidc/`)
    separate from `server/` and `storage/`.
  - **`oauth2-proxy`** — `pkg/providers/oidc/` separate from the rest.
- **reasonable inference** — the consistent real-world pattern is: **OIDC client =
  its own package** (`internal/oidc`, `pkg/oidc`, or `internal/<app>/oidc`), sitting
  beside `auth`, wired in by the composition root (`cmd`/`server`), so that (a) the
  dependency lands in a dedicated module surface, and (b) `auth` stays dependency-free.
  That maps cleanly onto lever's rule: a new `internal/oidc` (or `internal/authoidc`)
  package that `server` imports, leaving `auth` untouched. **speculation** — I did
  not verify lever's exact intended seam; ARCHITECTURE.md says `server` is the
  injection point via `server.Deps`, which is where such a package would be wired.

## Explicit statements the card asked for (no pick)

- **Smallest-dependency option**: **hand-rolled stdlib** — zero new modules (verified
  fact: the four cited repos ship it stdlib-only). Runner-up **go-oidc/v3** —
  +2 modules (go-jose/v4, x/oauth2), one real JOSE tree. Everything else is larger
  (zitadel ~17+ direct requires; luikyv is an OP not an RP).
- **Safest option (as the evidence frames it)**: **a maintained library** — the
  2022–2024 CVE record (golang-jwt CVE-2024-51744, jsonwebtoken CVE-2022-23529/-23540,
  jwx CVE-2024-21664/-28122) is the documented case that validation policy breaks
  even in popular libs, and the "do not roll your own JWT verification" guidance is
  near-universal. **reasonable inference** — safest = go-oidc/v3 for the
  verification half (battle-tested, rotated-JWKS handled, 2,000+ importers), *with*
  the caveat that `nonce`/`state`/PKCE remain the caller's regardless. The
  hand-rolled option is defensible only if the algorithm allow-list, `iss`/`aud`/
  `exp`/`nonce` checks, and miss-triggered rotation are all encoded and tested —
  which is itself the argument a library makes for you.

**These two facts pull in opposite directions and the report deliberately does not
resolve them — that is the synthesis's job.**

## Gaps (named)

1. **`relab/oidc`** — could not verify it exists (GitHub/pkg.go.dev/proxy all 404).
   Possibly a mis-transcribed name; no 2025-2026 newcomer found at that path.
2. **`openid-certifier/*`** — could not resolve any Go client library under that
   org/module name; the resolvable `openid-certification` org hosts test tooling
   (oidctest, conformance-suite), not an RP dependency.
3. **Issue-response latency / bus factor** for go-oidc — not measured; "actively
   maintained" rests on release cadence + maintainer identity, not triage speed.
4. **Binary-size delta** of go-jose vs hand-rolled — not measured (no build done);
   the "zero runtime cost" claims above are the repos' own doc comments, not my
   measurement.
5. **`iat` validation** — go-oidc does not check `iat` freshness; I noted it but did
   not find an authoritative secondary source on whether that matters for lever's
   threat model.
6. **No lever-specific multi-provider config precedent** found; dex/oauth2-proxy are
   cited as the models, not lever's own.