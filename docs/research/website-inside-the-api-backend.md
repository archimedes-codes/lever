# The Go-served website inside lever's API backend

> **Citation banner (added 2026-12-14):** `file.go:NNN` citations in this report are to the tree as at its research date. Since then `internal/auth/pairing.go` was split into `pairing.go` + `service.go` (the `PairingService` symbols now live in `service.go`); cite the symbol, not the line. Line citations into other files may also have drifted.

Research angle for the OIDC human front door card (`tsk_f66fe848`). Reports evidence with
confidence labels — **[VF]** verified fact (source read or measurement run), **[RI]** reasonable
inference, **[S]** speculation — and does not decide anything across angles.

The owner's input that frames this report: **lever serves its own website** — Go templates, one
binary, no separate frontend repo. lever today is a pure JSON API.

---

## 0. In-tree baseline (measured, not invented)

`find . -name '*.go' -not -path './.git/*' | xargs wc -l | sort -n | tail` on this worktree at
`0bbb940` gives **17 354 total lines**. Largest files: `internal/auth/pairing_service_test.go`
599, `internal/config/config_test.go` 596, `internal/server/claim_budget_test.go` 594,
`internal/auth/pairing.go` 574, `internal/server/handlers_devices_test.go` 571.

**[VF] Nothing in the tree is over 600 lines today.** The ceiling is respected but barely, and
in tests. `internal/server` totals **5 373 lines across 23 files**; its largest production file
is `server.go` at 305. `routes.go` is 177.

---

## 1. `html/template` in practice, and the stdlib boundary

### What it gives

- **Contextual auto-escaping.** At parse time each action is rewritten to add the escaping its
  position demands — `<a href="/search?q={{.}}">{{.}}</a>` becomes `{{. | urlescaper |
  attrescaper}}` for the attribute and `{{. | htmlescaper}}` for the text. Disallowed URL
  schemes render as `#ZgotmplZ`. **[VF]** — pkg.go.dev/html/template, "Contexts" and "A fuller
  picture".
- **Typed strings.** `template.HTML`, `template.JS`, `template.URL`, `template.CSS` mark trusted
  content exempt from escaping; the package doc says `html/template` "should be used instead of
  `text/template` whenever the output is HTML". **[VF]** — same page, "Typed Strings".
- **`template.ParseFS(fsys, patterns...)` parses directly from an `embed.FS`.** The `embed` doc
  itself says `FS` "can be used with any package that understands file systems, including …
  `html/template`". **[VF]** — pkg.go.dev/embed. lever already relies on this mechanism:
  `internal/store/migrations/runner.go:28` has `//go:embed *.sql`. **[VF]**

### What it does not give

- **No layout or component system.** The only composition primitives are `{{define}}` /
  `{{template}}` and `{{block}}`. A "base layout" is a hand-rolled convention: a `layout.html`
  defining `{{block "content"}}`, plus per-page files, **parsed together per page** into one
  `*template.Template` and executed by name. This is universally hand-rolled in the ecosystem;
  libraries exist precisely because the stdlib lacks it (`kataras/blocks`, `noelukwa/tempest`
  both describe themselves as filling this gap on top of `html/template`). **[VF]** for the
  primitives — pkg.go.dev/html/template documents only define/template/block; **[RI]** for "no
  first-party layout system".
- **Two documented footguns.** (a) Parsing *all* templates into one tree makes same-named
  `{{define "content"}}` blocks in different pages silently overwrite each other; the fix is one
  `ParseFS(base, page)` per page (golang/go#56409 and two StackOverflow questions document
  this). (b) Pattern order matters when names collide across files. **[VF]** that these are
  reported failure modes; their severity in lever's three-page site is **[RI]** — three pages,
  easy to avoid.

### Real repos, cited layout

- **`tailscale/golink`** — the closest analogue to lever's shape (chi + stdlib templates +
  embed, small multi-page site). `tmpl/base.html`, `tmpl/home.html`, `tmpl/detail.html`,
  `tmpl/help.html`, `tmpl/delete.html`, `tmpl/search.html`, `tmpl/success.html` at repo root.
  One `//go:embed static tmpl/*.html tmpl/*.xml` → `embeddedFS` (`golink.go:88-89`), and
  `newTemplate(files...)` = `template.New(files[0]).Funcs(funcs).ParseFS(embeddedFS,
  "tmpl/base.html", "tmpl/<page>.html")` — **layout parsed first, page second, one Template per
  page** (`golink.go:557-570`). Handlers execute `s.detailTmpl.ExecuteTemplate(w, "detail.html",
  data)`. All in package `main`. **[VF]**
- **`go-shiori/shiori`** — API and HTML in **separate packages**: `internal/webserver/` holds
  `handler-api.go`, `handler-api-ext.go`, `handler.go` (web handlers + session validation);
  `internal/http/templates/templates.go` holds the render seam (`SetupTemplates` →
  `template.New("html").ParseFS(fs, globs...)`; `RenderTemplate(w, name, data)`). The HTML lives
  in `internal/view/` with its own `embed.go`: `//go:embed *.html` → `var Templates embed.FS`,
  plus a second embed for statics. Templates are full pages, not base+page, and shiori uses
  **custom delimiters `$$...$$`** (`leftTemplateDelim = "$$"`) — a deliberate choice, since `{{`
  can appear in CSS/JS payloads. **[VF]**
- **`troglobit/go-templates`** — chi + PAM auth + `templates/layout.html` with
  `{{define "content"}}`, pages define the block, `loadTemplates()` parses layout + each page
  into a map, `//go:embed templates` and `//go:embed static`; single `main.go`. Also demonstrates
  content negotiation by request type: `if r.Header.Get("HX-Request") == "true" { templateName =
  "content" }` — HTMX gets the fragment, a browser gets the layout. **[VF]**

**Summary of the ecosystem answer:** templates live next to the code that owns them (not a
repo-root convention — golink is root because it is package `main`; shiori puts HTML under
`internal/view`), one embed var per package, one parse-per-page of base+page, single
self-contained binary. **No repo checked uses a template-inheritance framework; all hand-roll
base+block.** **[VF]** for the five repos checked.

---

## 2. CSRF — what `SameSite=Lax` does and does not do

A form-based site cannot avoid this, and the mint-a-code action is a state-changing POST from a
browser session.

### Spec-level behaviour of Lax

- **RFC 6265bis:** with `SameSite=Lax` the cookie is sent with same-site requests "with
  cross-site top-level navigations, as described in Section 5.6.7.1"; a missing `SameSite`
  attribute is subject to a default enforcement mode equivalent to Lax. **[VF]** —
  datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis
- Therefore **Lax does NOT protect**:
  - (a) any state change reachable by cross-site **top-level GET** — a link or redirect carries
    the cookie;
  - (b) anything from a **sibling subdomain** — SameSite compares *sites* (registrable domain +
    scheme), so `evil.lever.example` → `lever.example` is same-site and the cookie rides;
  - (c) XSS, which OWASP states defeats *all* CSRF mitigations.
  **[VF]** — MDN CSRF article; Portswigger "Bypassing SameSite restrictions"; OWASP CSRF
  Prevention Cheat Sheet ("XSS can defeat all CSRF mitigation techniques"; "be careful to NOT
  set a cookie specifically for a domain … all subdomains will share the cookie").

### The "2-minute rule" is not Safari — a correction

It is **Chromium's "Lax+POST"** mitigation: cookies **set without a `SameSite` attribute**
(Lax-by-default) created ≤2 minutes ago *are* sent on top-level cross-site POSTs. The Chromium
FAQ calls it "purely a temporary solution and will be removed"; rfc6265bis §5.6.7.2
("Lax-allowing-unsafe") permits a UA-chosen duration and "2 minutes seems reasonable".
**An explicitly set `SameSite=Lax` does not get this exemption.** **[VF]** —
chromium.org/updates/same-site/faq; rfc6265bis §5.6.7.2 text via Mozilla bug 2057749;
textslashplain.com.

Safari's story is different: Safari 12/iOS 12 treated `None` as `Strict` (WebKit bug 198181),
and Safari's ITP blocks all third-party cookies outright ("There are no exceptions" —
webkit.org/tracking-prevention). **[VF]** **No evidence of a Safari 2-minute `None` exemption
was found; the premise appears to conflate Chromium's Lax+POST with Safari.** **[RI, flagged as
a correction]**

### Fetch Metadata

`Sec-Fetch-Site` ∈ {`same-origin`, `same-site`, `cross-site`, `none`}; it is a forbidden header
(JS cannot set it), but it is **only sent to potentially trustworthy URLs** (HTTPS/localhost) —
plain-HTTP origins never receive it. **[VF]** — W3C fetch-metadata spec; MDN.

### What real Go services do

- **`gorilla/csrf`** — HMAC-signed double-submit: `securecookie.New(authKey, nil)` signs the
  token cookie (`csrf.go`), compared against a submitted form field/header. `SameSite` is an
  option, default blank "to maintain backwards compatibility, however, Strict is recommended";
  since v1.7.0 the default became `SameSiteLaxMode` **for the CSRF cookie itself**. Tokens are
  per-request masked (BREACH mitigation — MilMove ADR 0032 gives exactly this justification).
  **[VF]**
- **`coder/coder`** — `nosurf` wrapped as middleware with `SameSite: http.SameSiteLaxMode,
  Secure: …` on the base cookie (`coderd/httpmw/csrf.go`, v0.27.3) — token *and* SameSite
  together. **[VF]**
- **`pomerium`** — a gorilla/csrf fork (`github.com/pomerium/csrf`) with
  `SameSite(SameSiteLaxMode)` plus explicit `UnsafePaths` for OAuth callback routes that RFC
  6749 §10.12 forces to GET (`authenticate/handlers.go`). **[VF]**
- **`ubccr/mokey`** — `golang.org/x/net/xsrftoken.Generate/ValidToken` stored in the session,
  compared to an `X-CSRF-Token` header on non-safe methods (`server/csrf.go`, v0.6.6). **[VF]**
- **`tailscale/golink`** — the most instructive: **replaced** xsrftoken with `Sec-Fetch-Site`
  validation in April 2025 (commit `a1ce1eb`), then **reverted nine days later** (commit
  `3e2c22d`): *"Unfortunately Sec-Fetch-Site headers are not sent over plaintext HTTP making
  this unsuitable for non-TLS deployments."* The revert restores
  `<input type="hidden" name="xsrf" value="{{ .XSRF }}" />` in `tmpl/home.html`, `detail.html`,
  `delete.html`. Verified the revert is real: raw `main`'s `golink.go` still contains the
  xsrftoken `Sec-Golink` constants and no `Sec-Fetch-Site`. **[VF]**
- **`caddy`** — its admin API hand-rolls `checkOrigin`: rejects requests whose `Origin` header is
  missing or not in the allowed set (root `admin.go`, ~line 983). An Origin-allowlist
  middleware, no tokens. **[VF]**

### The stdlib answer — `http.CrossOriginProtection`, verified present

**`golang.org/x/csrf` does not exist** (pkg.go.dev → 404, verified). `golang.org/x/net/xsrftoken`
exists but is legacy — SHA-1-based, "marked to update in the past but left unresolved"
(go.dev/issue/75932).

**Since Go 1.25 the stdlib has `http.CrossOriginProtection`** — verified in the actual source
(`golang/go` tag `go1.25.0`, `src/net/http/csrf.go`): it rejects non-safe methods when
`Sec-Fetch-Site` says cross-origin, falls back to comparing `Origin` hostname vs `Host`
(fail-open for pre-2023 browsers), allows requests with neither header ("assumed to be …
non-browser requests"), lets GET/HEAD/OPTIONS through, answers 403 on failure, and exposes
`Handler()` / `Check()` / `AddTrustedOrigin` / `AddInsecureBypassPattern`. OWASP's cheat sheet
now names it as the built-in option: "Starting from 1.25 … Go developers can rely on the
built-in `CrossOriginProtection`".

**lever is on `go 1.27.4`** (`go.mod`, verified in this worktree) and the local toolchain reports
`go1.27.5`, so this is available with **zero new dependencies**. **[VF]**

### Verdict for a mint-a-code POST **[RI]**

A signed session cookie with explicit `SameSite=Lax; Secure; HttpOnly` blocks the classic
cross-site form POST — the cookie is simply not attached — so the *canonical* attack is dead.
What remains: state-changing GETs (avoid by construction — POST-only mint), sibling-subdomain
compromise (out of lever's control), and browsers/clients that send no `Sec-Fetch-Site`.

A token is *not strictly required* by the spec-level analysis if Lax is set explicitly and every
mutating route is POST. But lever's own posture argues for defence in depth, and the cheapest
compliant option is stdlib `CrossOriginProtection` on the web routes — with golink's
plaintext-HTTP caveat applied: the `Sec-Fetch-Site` leg needs HTTPS, the `Origin`-vs-`Host`
fallback partially covers plain HTTP, and per the source it fails open on old browsers.

**If lever ever serves the site over plain HTTP as a hard requirement, that undercuts both
SameSite-adjacent protections and Fetch Metadata, and a real token (gorilla/csrf-style or a
hand-rolled HMAC double-submit) is the honest answer.**

---

## 3. Where the HTML lives, given the dependency rule and the 600-line rule

### In-tree seams (verified quotes)

- `ARCHITECTURE.md` ownership table: "`internal/server` — Owns: The chi router, middleware,
  handlers (including the two device self-management routes), **JSON responses**." HTML responses
  are not in that list, and the "Deliberately does not own" column for `server` says "Business
  rules; persistence" — so HTML views are a **new subject**, not a forbidden one. **[VF]**
- `AGENTS.md`: "`internal/server/` — chi router, middleware, HTTP handlers"; dependency direction
  "`cmd` → `server` → features (`auth`, `notify`) → `store`". A `web/` or `ui/` package slots
  between `server` and features, or is consumed by `server`. **The rule as written does not name
  HTML anywhere.** **[VF]**

### Precedents

- **shiori** — separate packages: `internal/webserver` (web + API handlers),
  `internal/http/templates` (render seam), `internal/view` (HTML + embed). The HTML package
  imports nothing of the handler packages; handlers import the render package. One direction.
  **[VF]**
- **golink** — one package (`main`): `tmpl/` + embed + handlers, no split at all, single
  ~1300-line `golink.go`. **[VF]**
- **troglobit/go-templates** — single `main.go` + `templates/`. **[VF]**
- **caddy** serves an API and an admin UI from one binary, but the UI is a separately built asset
  tree, not Go templates — not a templates precedent. **[RI]**

### File-size consequence, estimated from the tree's own numbers **[RI]**

- **Templates:** layout + 3 pages (signin, devices, mint) + probably an error/flash partial ≈ 5
  `.html` files — not Go, not counted against the Go rule, though "one subject per file" applies
  in spirit.
- **Go production code**, following the tree's own `handlers_<subject>.go` convention: `web.go`
  (embed + parse-per-page + render helper, ~60–90 lines, mirroring shiori's `templates.go` at 48
  lines); `handlers_web_auth.go`, `handlers_web_devices.go`, `handlers_web_mint.go` (~60–120
  lines each, against existing handler files: `handlers_devices.go` is 197,
  `handlers_pairing.go` is 287 including a long design comment); plus session-cookie code
  (~80–150, cf. `claim_budget.go` at 170). Route wiring is either lines added to `routes.go`
  (**177 lines today — fine**) or a `routeWeb` method in the same file per the existing pattern.
- **Tests** mirror production per `AGENTS.md`: ~3–4 `_test.go` files at 150–300 lines each
  (existing handler tests run 161–571).
- **Total: roughly 7–10 new Go files, each well under 300 lines, ~800–1 400 lines net.** No
  single file approaches 600 under any plausible split. **The 600-line rule does not force
  anything.**
- **The real question is package placement, not file size.** Putting web handlers in
  `internal/server` grows that package from 23 files / 5 373 lines to ~30+ / 6 500+, mixing two
  response contracts inside the package whose `respond.go` doc says its "contract is one
  Content-Type for every route". **[VF]** for the quote and the counts. A separate `internal/web`
  package (shiori's shape) keeps the JSON contract claim intact and gives the embed + render
  seam its own home. **[RI]**

---

## 4. Forms vs JSON (`fetch`) for the website's own actions

### What real services do

- **golink** — plain `<form method="POST" action="/">` with a hidden xsrf field; the server
  renders a full page or redirects. No fetch. **[VF]**
- **shiori** — the HTML shell is Vue; all mutations go through `/api/*` JSON endpoints
  (`ApiGetBookmarks` etc.), i.e. template-renders-the-shell + fetch. But shiori's shell needed
  Vue, an `api.js` client and custom `$$` delimiters — it is effectively a SPA hosted by Go.
  **[VF]**
- **troglobit/go-templates** — plain forms, optionally HTMX-upgraded (`HX-Request` → fragment
  instead of layout). **[VF]**
- The broader SSR pattern is progressive enhancement: native form POST + redirect (PRG, 303),
  optionally intercepted by fetch/htmx for in-place updates; content negotiation on
  `Accept`/`Content-Type`/a custom header when one endpoint serves both. **[VF]** — htmx.org
  docs ("hx-boost … degrades gracefully").

### The trade-off specific to lever **[RI]**

lever already has `respondJSON`/`respondError` and a **JSON-only 404/405 convention** — verified
in `respond.go` ("every route — the 404 and the 405 included — answers in JSON so a client can
parse any response without sniffing") and `routes.go` (`r.NotFound(notFoundHandler)`, comment:
"JSON, because this is a JSON API"). A browser hitting `/devices` with a typo, or a page
requesting a missing asset, renders raw `{"error":"route not found"}` as page text. That is a
real UX bug for a site and it is **baked into the current contract**.

- A `fetch`-posts-JSON design reuses `respondJSON`/`respondError` unchanged (no new response
  shape), but requires JS for every action (no-JS = dead site), needs CSRF via header (fine —
  custom headers are same-origin-policy-protected per OWASP), and drags the JSON 404/405
  convention into the site as visible JSON.
- A plain-form design gets a no-JS site and HTML errors, but introduces a second Content-Type
  into `internal/server`'s contract and needs PRG redirects.
- **Middle path with precedent:** forms POST natively; the *same* handler branches on
  `Accept: application/json` or `HX-Request` to answer `respondJSON` (troglobit's HX-Request
  branch). **[VF]** that the pattern exists and is used; **[RI]** that it fits lever's three
  low-interactivity pages. For sign-in / list+revoke / mint, plain forms + redirect is the
  smallest thing that works, and none of the pages need client state.

---

## 5. CSP and the rest of the response headers

### What the middleware libraries do

- **`unrolled/secure`** sets, from its README: `Strict-Transport-Security`, `X-Frame-Options`,
  `X-Content-Type-Options: nosniff`, `X-XSS-Protection: 1; mode=block`, and
  `Content-Security-Policy` (with `$NONCE` template support replaced per request, retrievable via
  `Nonce()`), plus a `cspbuilder` for structured policies. Stdlib-only. **[VF]**
- **`X-XSS-Protection: 1; mode=block` is deprecated and counter-indicated.** Chrome removed the
  XSS auditor in v78; OWASP WSTG says flag it and use CSP; MDN marks the header
  deprecated/non-standard. **If lever uses such a library it should disable that header, not
  inherit it.** **[VF]** — MDN; OWASP WSTG 14-Additional Browser Security Controls.
- `gofiber/middleware` is Fiber-specific and irrelevant to a chi stack. **[VF]**
- Hand-rolling the non-CSP set is trivial and matches lever's existing style — `requestID` in
  `middleware.go` is exactly this shape (read, set header, next). **[RI]**

### An inline-free CSP for these pages **[RI]**, on top of **[VF]** spec facts

```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self';
  img-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
```

— provided CSS/JS are files served from lever's own origin (embed a `static/` `embed.FS` and
serve via `http.FileServer(http.FS(...))`, the golink/shiori pattern, verified in both). MDN: a
`default-src`/`script-src` policy blocks inline `<script>`, inline event handlers and
`javascript:` URLs unless `'unsafe-inline'`/nonce/hash is present — so "inline-free" means **no
`onclick=` in templates and no `<script>` blocks**; golink's HTMX lives in a static JS file,
which is the model. Plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or CSP
`frame-ancestors`), HSTS if served over HTTPS. **[VF]** — MDN CSP pages.

### Interactions with lever's existing middleware

- **`chimw.Compress(5, "application/json")`** in `buildMiddlewareChain` (`middleware.go`) —
  chi's Compress has a default compressible list that *includes* `text/html`, **but the explicit
  type list overrides it**. With only `"application/json"` passed, **HTML responses will not be
  compressed**. chi's Compress doc also warns: "make sure to set the Content-Type header on your
  response otherwise this middleware will not compress" — templates set it via
  `ExecuteTemplate`. So HTML pages silently skip gzip until the type list is widened. **[VF]** —
  chi v5.2.3 `middleware/compress.go:16-36`.
- **The request-id middleware** sets `X-Request-ID` on every response including pages — no
  conflict with CSP. And it lands in `requestLogger`, which logs `URL.Path`, never
  `RequestURI` — good, because a CSRF token must not ride in a query string (OWASP: "A CSRF
  token must not be leaked in the server logs or in the URL"). **[VF]** both halves.
- **The `recoverer`** answers panics with `respondError` → **JSON 500 on an HTML page**: a
  panicking page renders `{"error":"internal error"}` in the browser. Real, small, and a direct
  consequence of the shared middleware chain. **[VF]** the code path; **[RI]** the severity.
- `chimw.GetHead` and the throttle apply to page routes fine. Nothing in the chain sets or strips
  security headers today (grep: no `Content-Security-Policy` / `X-Frame` anywhere in the tree).
  **[VF]**

---

## 6. Collisions with rules already in the tree — adversarial

Quote first, verdict second. No softening.

1. **"JSON responses" is the owned contract, and the 404/405 are part of it.**
   `ARCHITECTURE.md`: `internal/server` owns "… JSON responses." `respond.go`: "every route — the
   404 and the 405 included — answers in JSON so a client can parse any response without
   sniffing". `respondRetryAfter`'s comment: "no third body shape is added to a package whose
   contract is one Content-Type for every route, the 404 and the 405 included." `routes.go`:
   "JSON, because **this is a JSON API**".
   **This is a real collision, and the largest one.** A website needs `text/html` for pages, HTML
   for 404/405/500, and a panic path that doesn't spray JSON. The rule as written does not forbid
   HTML — it never mentions a website — but the *contract language* is emphatic and the
   router-level `NotFound`/`MethodNotAllowed` are global. Either the website gets its own router
   surface (separate package, own NotFound — shiori's shape), or these comments become lies. Do
   not "add a Content-Type parameter to `respondJSON`"; that is appending to a contract, exactly
   the failure mode `AGENTS.md` warns about. **[VF]** quotes; **[RI]** resolution.

2. **The mint auth premise is documented as circular, and the website changes the premise
   without changing the doc.** `ARCHITECTURE.md` "Seams left open on purpose": "`POST
   /v1/pairing/code` — still a 501, because minting a code needs an authenticated caller and
   there is no writer for `users` and **no OIDC yet** (ADR 0001)". `handlers_seams.go`: "no route
   in lever is authenticated, and the only credential that exists is a device token — circular
   for the first device… Wiring this route up unauthenticated would let anyone mint a code that
   yields a device token."
   And ADR 0001 says the opposite about *where* the front door lives: "Users do not sign up to
   lever and do not have passwords: identity is federated (OIDC) and **provisioned by the
   website, which is a separate product from this backend**", and "The website, OIDC and signup
   are **out of scope**".
   **The owner's "lever serves its own website" decision contradicts ADR 0001's separation of
   website and backend unless that ADR is amended.** That is a real collision with a durable
   decision, not with a style rule. `AGENTS.md` says durable decisions go in `docs/decisions/`,
   so the amendment path exists — but the collision must be said plainly. **[VF]** quotes.

3. **`CONTEXT.md` vocabulary.** It bans "sign in" for the *claim* action ("_Avoid_: redeem,
   exchange, **authorise, sign in**") and bans "session" for device tokens ("_Avoid_: access
   token, API key, **session**"). A website with a sign-in page and session cookies will be full
   of exactly these words. The bans are scoped to the pairing/device-token concepts, so a
   human-session cookie is arguably a new domain term `CONTEXT.md` must name — but if the website
   code says "sign in" and "session" without the glossary distinguishing them from the banned
   usages, an agent following `CONTEXT.md` will read the code as violating the glossary. The rule
   does not forbid the website; it does forbid the vocabulary the website needs, until the
   glossary grows. **[VF]** quotes; **[RI]** fix.

4. **"The server must run with no Postgres and no SMTP configured"** (`AGENTS.md`) — the website
   inherits this: sign-in and my-devices pages must render (degraded, 503-style) with
   `Deps.Devices`/`Pairing` nil, exactly as the API routes do today. Not a collision — the rule
   *covers* it and the website must obey it. But a naive web handler that nil-derefs
   `Deps.Devices` while rendering "my devices" would break "Every card keeps that property true".
   **[VF]** rule; **[RI]** failure mode.

5. **The 600-line rule: no collision, per §3's counts.** The website adds files, not a giant
   one — provided it doesn't land as one `handlers_web.go` pile, which "one subject per file"
   would forbid anyway ("`email.go`, `log.go`, `slack.go` — not `notifier.go` holding every
   channel"). Note the tree's headroom is thin: five files already sit at 571–599 lines, so the
   next test added beside `handlers_devices_test.go` (571) or `claim_budget_test.go` (594) trips
   the tripwire — unrelated to the website, but true. **[VF]** measurements.

6. **Dependency rule mechanics.** A new `internal/web` package importing `internal/store` /
   `internal/auth` seams keeps "`cmd` → `server` → features → `store`" one-way only if `server`
   does not import `web` **and** `web` does not import `server`; mounting via `cmd/lever` (which
   already "reach[es] both `store` … and `server`") is the cleanest fit to the documented graph.
   A `web` package importing `server` for `respondJSON` would invert nothing formally but would
   weld the two response contracts together at compile time — the exact coupling §6.1 says to
   avoid. **[VF]** rule; **[RI]** design.

7. **Third-party-dependency friction** (not a rule, but a strain). gorilla/csrf, nosurf and
   unrolled/secure are all new direct deps; lever's `go.mod` carries exactly three and comments
   itself about *why* each earns its place — `golang.org/x/time` needed a paragraph of defence
   (`go.mod:8-13`). Stdlib `CrossOriginProtection` (Go 1.25, available at lever's 1.27.4) and
   hand-rolled header middleware add **zero** deps and match that bar; a new dependency here
   would have to justify itself against that comment culture. **[VF]** go.mod comment; **[RI]**
   bar.

---

## Gaps

- **Caddy's admin UI**: `admin.go` exists and hand-rolls `checkOrigin`, but the UI is a
  separately built asset tree; the embedding/serving path was not traced. Cited only for the
  Origin-check precedent.
- **miniflux**: its templates layout could not be fetched; not cited.
- **The Safari 2-minute `None` exemption** could not be sourced. The 2-minute rule that *was*
  found and verified is Chromium's Lax+POST for SameSite-*unset* cookies. If the premise came
  from a specific source, it was not located.
- **rfc6265bis §5.6.7.1/§5.6.7.2** were quoted via search-result excerpts and a Mozilla bug, not
  a direct read of the datatracker HTML. Section numbering is as-of draft-22 (Dec 2025) and may
  shift.
- **§3's file-count estimates** are inference from per-file medians in this tree, not a written
  design. Treat them as order-of-magnitude.
- **`templ`, htmx-as-a-dependency and asset pipelines** (esbuild/Tailwind) were not evaluated —
  out of scope per the stdlib-only premise. But golink's `tailwind.config.js`/`yarn.lock` shows
  even minimal Go sites sometimes carry a JS build; lever would need to decide whether its CSS
  is hand-written.
- **No measurement of the gzip behaviour** for HTML under the current `Compress` call — the
  conclusion is read from chi's source, not observed on a live response.

No subagents dispatched, no synthesis across angles.