// Package web — the response contract for HTML, stated once.
//
// The response contract for HTML, stated once: the embedded template tree, the
// Content-Type this package writes for every PAGE, the security headers every
// response carries, and the minimal HTML bodies the fixed messages answer with.
//
// "EVERY PAGE" IS NOT "EVERY RESPONSE", AND THE DISTINCTION IS TOTAL SYNC'S. The
// package's vocabulary is text/html for pages and fixed messages, plus non-HTML
// responses that are not pages — the same-origin .js assets, a download of the
// caller's own ciphertext, and the wrapped-key delivery JSON. All are named below,
// where they are written.
//
// EMBEDDING IS NOT MERELY CONVENIENT, IT IS THE ONLY OPTION. The Dockerfile
// uses gcr.io/distroless/static-debian12:nonroot and says "lever writes nothing
// to disk today", so a runtime file read would break the image. The in-tree
// precedent is internal/store/migrations/runner.go (//go:embed *.sql + an
// unexported embed.FS, read through exported functions that wrap every error).
// NOTE THAT template.ParseFS IS NOT USED ANYWHERE IN THIS TREE TODAY, so the
// parse-per-page pattern below is a new one for lever — borrowed from
// tailscale/golink, which parses one tree per page for the reason renderPage
// gives.
//
// ONE TEMPLATE TREE PER PAGE, NEVER ALL PAGES INTO ONE. html/template gives no
// layout system — {{define}}/{{template}}/{{block}} is the whole vocabulary —
// and parsing every page into one tree lets same-named content blocks silently
// overwrite each other. The shape that avoids it: layout first, page second,
// one *template.Template per page. TestSameNamedBlockDoesNotOverwriteAcrossPages
// is the behavioural pin.
//
// THE COLLISION THIS PACKAGE CANNOT FIX (recorded here, per the task text):
// lever's API contract is emphatic that every /v1 route answers JSON, so a
// browser hitting a mistyped /v1/... path sees {"error":"route not found"} as
// page text, and internal/server's recoverer answers a panicking HTML page with
// JSON. This task cannot fix the recoverer from inside internal/web; the
// API-contract card owns that resolution.
//
// THE SINGLE-CONTRACT CLAIM ABOVE IS NARROWED, AND THE NARROWING IS PART OF THE
// FILE'S CONTRACT RATHER THAN A CONCESSION. text/html; charset=utf-8 is what this
// package answers with for every PAGE and every fixed message — the 404 and the
// 503 included — and it is still the reason internal/web exists as its own
// package beside internal/server, whose contract is one Content-Type for every
// route. It is no longer the package's WHOLE vocabulary: total sync added
// non-HTML responses, and none is a page.
//
//   - text/css; charset=utf-8 — static/app.css, the shared public theme.
//   - application/javascript; charset=utf-8 — static/sync.js and
//     static/sync-dom.js, the two same-origin JavaScript assets, which exist because the
//     browser decrypts the records and `script-src 'self'` forbids doing that
//     inline.
//   - application/jsonl; charset=utf-8 — GET /sync/export, a download of the
//     caller's OWN CIPHERTEXT, saved to the caller's own disk.
//   - application/json; charset=utf-8 — GET /sync/vault-key's SUCCESS body, the
//     wrapped vault key delivered to the signed-in human's own browser. Its fixed
//     error arms answer the package's HTML messages, not JSON.
//
// All are named where they are written (javascriptContentType, jsonlContentType,
// vaultKeyJSONContentType, and the stylesheet's explicit CSS type) and are pinned
// by the tests beside them. What still
// holds without change: nothing this package writes is JSON served as an API, no
// response is untyped, and no plaintext body is ever written — the export carries
// ciphertext only, and the delivery carries the wrapped key, which the server
// cannot open.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"sync"
	"time"
)

// templatesFS is the embedded template tree. Every page is a file under
// templates/, and base.html is the shared layout every page is parsed over.
//
//go:embed templates/*.html
var templatesFS embed.FS

// staticFS is the embedded asset tree: the JavaScript used by the browser sync
// surface and the shared website stylesheet.
//
// IT IS A SECOND EMBED AND IT IS THE ONLY OPTION, for the reason the file header
// gives of the first one. The Dockerfile is
// gcr.io/distroless/static-debian12:nonroot and "lever writes nothing to disk
// today", so a runtime file read would break the image — the assets are compiled
// in and served from memory exactly as the templates are.
//
// WHY A SEPARATE PATTERN RATHER THAN ONE `templates/*` DIRECTIVE:
// `//go:embed templates/*.html` matches only templates. The static embed keeps
// assets in their own tree and their own allowlisted reader. Two patterns, two
// embed.FS values, two readers.
//
// WHY THE BROWSER DECRYPTS AT ALL, WHICH IS WHY THIS FILE EXISTS. Under E2EE the
// server holds ciphertext and cannot open it, so the only party that can render a
// record for its owner is the owner's browser — which means lever has to serve a
// .js, and `script-src 'self'` in securityHeaders is what makes it have to be an
// external same-origin file rather than an inline block.
//
//go:embed static/*
var staticFS embed.FS

// staticAssetSyncJS, staticAssetSyncDOM and staticCSSPath are the assets this
// package serves. Their public paths are declared in routes.go.
//
// IT IS A CONSTANT ALLOWLIST ON PURPOSE. writeStaticAsset matches the request's
// path against this set and answers 404 for everything else, so an asset is
// reached by an exact comparison and never by resolving a request against a
// directory — which is what makes a traversal attempt a 404 rather than a
// question. A handler that served whatever file a path named would turn
// `/static/..%2frender.go` into a file read; an allowlist of known assets has no
// such surface, and adding another asset is a deliberate edit to this list rather
// than a new route line nobody counts.
var staticAssets = map[string]string{
	staticPath:    "static/sync.js",
	staticDOMPath: "static/sync-dom.js",
	staticCSSPath: "static/app.css",
}

// htmlTemplateCache holds one parsed tree per page, built on first render.
//
// The pages are fixed at compile time (the embed directive above), so the cache
// is built lazily under a mutex and then read-only; a page that fails to parse
// is a programming error, and the error is returned to the caller rather than
// panicking in a request goroutine.
var htmlTemplateCache sync.Map // page name -> *template.Template

// pageData is the data every page renders against.
//
// It is a struct of plain values rather than a package-private map so a template
// author can see exactly what is available. Human carries the signed-in
// principal and NOTHING THAT AUTHENTICATES (session.go's Human doc), so a page
// that renders it cannot leak a session id.
type pageData struct {
	// Human is the signed-in principal, zero when the route is unauthenticated.
	Human Human
	// Providers is the login page's provider list: display name and label per
	// entry, in configuration order.
	Providers []providerView
	// Devices is the devices page's list, newest first.
	Devices []Device
	// Presence is the devices page's Reachable column: the live presence leases for
	// the same human, in the registry's own order (see PresenceReader.LiveForUser),
	// matched to a row by DeviceID.
	//
	// IT IS A SLICE AND A NIL ONE IS THE NORMAL CASE, so every use of it in
	// templates/devices.html sits inside an {{if}} guard — for the reason Sync's
	// doc gives about its own pointer: TestEveryTemplateParses renders a ZERO
	// pageData over every page in its list, and an unguarded {{range}} over a field
	// a handler did not fill is exactly the panic that test exists to catch.
	//
	// THE COLUMN IS HEADED "REACHABLE" AND IT CARRIES NO STATE-CLAIMING WORD. A lease
	// says "there is recent evidence", never "proof of absence", and a column that
	// claimed a state would go blank on that laptop's dead battery — the exact lie the
	// lease exists to avoid. devicesReachableHeading in handlers_devices.go is where
	// the rule is written down, and the banned-word list lives in the test rather
	// than in a comment so nothing in the tree has to spell a banned word out.
	Presence []Presence
	// ReachableHeading is the Reachable column's header text, and it is a FIELD
	// rather than a literal in the template so the vocabulary rule lives in ONE
	// place: handlers_devices.go's devicesReachableHeading constant, which is also
	// what the tests assert against. A zero pageData renders it empty, and the
	// template's guard drops the whole column, so this field cannot produce a header
	// with no body under it.
	ReachableHeading string
	// Now is the clock the Reachable column measures its evidence against, so every
	// relative time on one page is relative to one instant rather than to however
	// long the render took. The handler fills it; a zero value renders every lease
	// as expired, which is the safe direction for a column that refuses to claim
	// reachability it cannot see.
	Now time.Time
	// Settings is the settings view's metadata: the last push and the version.
	// It carries NO document — settings_view.go's header is why — so a template
	// rendering it cannot leak user JSON into HTML.
	Settings SettingsStatus
	// Preferences is the notification-preferences page's per-channel metadata: one
	// ChannelStatus per channel, in the fixed order the adapter returns. It carries
	// NO credential — notification_preferences.go's header is why: no address, no
	// ciphertext, no plaintext, no token, no URL, no user key — so a template
	// rendering it cannot leak a bearer secret into HTML. It is a SLICE and a nil
	// one is the normal case on a zero pageData, so every use of it in
	// notification_preferences.html sits inside an {{if}} guard — for the reason
	// Sync's doc gives about its own pointer: TestEveryTemplateParses renders a
	// ZERO pageData over every page in its list, and an unguarded {{range}} over a
	// field a handler did not fill is exactly the panic that test exists to catch.
	Preferences []ChannelStatus
	// Sync is the total-sync browser surface's manifest, and it is a POINTER for a
	// reason a template author has to know about: a nil *SyncManifest is a legal
	// value of this field, and {{range .Sync.Records}} outside a {{if .Sync}} guard
	// panics on it. TestEveryTemplateParses renders a ZERO pageData over every page
	// in its list, so sync.html's guard is what keeps that test green rather than a
	// convention.
	//
	// It is a per-page view type inside the shared struct, which is the shape
	// Providers []providerView and Devices []Device already set: one struct for
	// every page, one field per page's own view. It carries METADATA ONLY — record
	// ids, sealed sizes, versions, timestamps — and no ciphertext and no plaintext;
	// sync_view.go's header is why, and the sealed blobs reach the browser through
	// the export route rather than through this field.
	Sync *SyncManifest
	// Code is the plaintext pairing code, rendered ONCE on the mint page and
	// never persisted. Empty when no code has been minted this request.
	Code string
	// Error is a fixed client-visible message, never a wrapped error's text.
	Error string
	// BaseURL is the externally reachable URL, used for the callback path the
	// provider is sent back to.
	BaseURL string
	// ActiveNav identifies the current signed-in destination ("devices", "mint",
	// "sync", "settings", "notifications") so base.html marks the active pill in
	// the navigation rail. Populated automatically by renderPage when empty.
	ActiveNav string
}

// providerView is one row of the login page: the display name a human reads and
// the label the start route is keyed on.
type providerView struct {
	// Label is the configured provider namespace.
	Label string
	// Name is the operator-facing display name, falling back to the label.
	Name string
}

// reachableCell renders ONE device's Reachable cell from the page's presence list.
//
// IT IS A TEMPLATE FUNCTION AND NOT A METHOD, and that is forced rather than chosen:
// the value html/template has in a {{range .Devices}} row is a web.Device, which
// deliberately carries no presence, and a method would have to live on the type that
// owns the join. registerFuncs is what puts it in scope.
//
// THE ANSWER IS BINARY AND THE QUESTION COMES FROM THE TYPE. A device with a lease
// that has not expired is reachable and the cell shows when the evidence runs out; a
// device with NO lease, a lease already past its expiry, or a page with no presence
// list at all renders EMPTY. The test is `p.Reachable(now)` and not a comparison
// written here, because presence_reader.go's Reachable is the one home for the
// boundary and two spellings of it are free to drift — internal/presence states the
// rule for its own isLiveAt.
//
// A cell never renders a stale timestamp, because a past expiry is not a reading of
// the device — it is the absence of one — and a cell that showed it would be the
// "proof of absence" the Reachable heading exists to refuse.
//
// The relative form is "in 45s" / "in 3m" / "in 2h" / "in 3d", floored up to the next
// whole unit so a value can never render as "in 0s" for a lease that is still live.
// Coarser units than that would make two devices with different remaining evidence
// look identical, which is the one thing this column is for.
//
// now is the third argument rather than time.Now() so a test drives it, on
// presence.Registry's stated ground: the difference between a test that proves the
// boundary and one that sleeps.
func reachableCell(presence []Presence, deviceID string, now time.Time) string {
	for _, p := range presence {
		if p.DeviceID != deviceID {
			continue
		}
		if !p.Reachable(now) {
			// The lease is no longer evidence, and the question is ASKED OF THE TYPE
			// RATHER THAN RE-SPELLED HERE: Presence.Reachable is the one home for the
			// boundary, on internal/presence's isLiveAt ground ("the only way to
			// guarantee that is to have exactly one of them"). This branch used to
			// compute the remaining duration itself and test `remaining <= 0`, which
			// is the same predicate inverted — and the duration it needed is only
			// computed once the answer says the lease is live.
			return ""
		}
		return "in " + relativeDuration(p.ExpiresAt.Sub(now))
	}
	return ""
}

// relativeDuration renders a positive duration at the coarest unit that is still at
// least one of it, so the string is never "in 0s" and never sub-second precision.
func relativeDuration(d time.Duration) string {
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd", (d+time.Hour-1)/time.Hour/24)
	case d >= time.Hour:
		return fmt.Sprintf("%dh", (d+time.Minute-1)/time.Minute/60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm", (d+time.Second-1)/time.Second/60)
	default:
		return fmt.Sprintf("%ds", (d+time.Millisecond-1)/time.Millisecond/1000)
	}
}

// renderPage renders one embedded page over its own base tree.
//
// The tree is base.html FIRST and the page SECOND, parsed per page and cached:
// html/template has no layout system, and a shared tree would let same-named
// blocks overwrite each other across pages. The error is wrapped and carries no
// template body — a template error names a file and a line, which is safe to
// log and unsafe to render.
// activeNavForPage maps one embedded page template name to its navigation-rail
// key so every signed-in view highlights its active pill without each handler
// repeating the literal.
func activeNavForPage(page string) string {
	switch page {
	case "devices.html":
		return "devices"
	case "mint.html":
		return "mint"
	case "sync.html":
		return "sync"
	case "settings.html":
		return "settings"
	case "notification_preferences.html":
		return "notifications"
	default:
		return ""
	}
}

func renderPage(page string, data pageData) (string, error) {
	if data.ActiveNav == "" {
		data.ActiveNav = activeNavForPage(page)
	}
	tmpl, err := pageTemplate(page)
	if err != nil {
		return "", fmt.Errorf("web: render %s: %w", page, err)
	}
	var out strings.Builder
	if err := tmpl.Execute(&out, data); err != nil {
		return "", fmt.Errorf("web: execute %s: %w", page, err)
	}
	return out.String(), nil
}

// pageTemplate returns the parsed tree for one page, building and caching it on
// first use.
//
// THE FUNCTION MAP IS BUILT HERE AND NOT AT PARSE TIME, and the reason is that a
// *template.Template is a value with a method rather than a shared setting: a func
// registered on one tree is invisible to the next. One tree per page means one
// registration per page, and registering it in the one place every tree is built is
// what stops a future page from parsing cleanly and then failing at execute.
func pageTemplate(page string) (*template.Template, error) {
	if cached, ok := htmlTemplateCache.Load(page); ok {
		return cached.(*template.Template), nil
	}
	// Layout first, page second: the page's {{define "content"}} REPLACES the
	// base's placeholder, which is the whole layout mechanism html/template has.
	tmpl, err := template.New("base.html").Funcs(pageTemplateFuncs()).
		ParseFS(templatesFS, "templates/base.html", "templates/"+page)
	if err != nil {
		return nil, fmt.Errorf("web: parse %s: %w", page, err)
	}
	actual, _ := htmlTemplateCache.LoadOrStore(page, tmpl)
	return actual.(*template.Template), nil
}

// pageTemplateFuncs returns the helpers every page's tree is parsed with.
//
// IT IS A MAP BUILT FRESH PER CALL rather than one shared value, because
// template.FuncMap is a mutable map and handing the same one to two Parse calls would
// be two trees aliasing one map that a later edit could mutate under either.
func pageTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		// reachableCell renders one device's Reachable cell; its doc is where the
		// blank-instead-of-stale rule is written down.
		"reachableCell": reachableCell,
	}
}

// renderPageResponse renders one page and writes it with the Content-Type every
// PAGE in this package answers with.
//
// The body is rendered BEFORE any header is written, so a template failure
// produces a clean 500 rather than a half-written response carrying
// text/html and a truncated body — the same marshalling-before-headers rule
// internal/server/respond.go follows for JSON.
//
// syncExportHandler's writeExport follows the same rule for the one response here
// whose body is not a rendered template, and for a sharper reason: a failure
// half-way through a DOWNLOAD leaves a file on the user's disk that looks like a
// snapshot.
func renderPageResponse(w http.ResponseWriter, page string, data pageData) error {
	body, err := renderPage(page, data)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", htmlContentType)
	_, err = fmt.Fprint(w, body)
	return err
}

// securityHeaders is the small middleware every web response passes through, in
// lever's existing requestID read-set-next style (internal/server/middleware.go).
//
// The header set is the task's, and X-XSS-Protection is deliberately ABSENT:
// the header is deprecated and counter-indicated — Chrome removed the XSS
// auditor in v78 and MDN marks it deprecated — so emitting it would be a
// regression, not a defence. (unrolled/secure advertises it; that dependency is
// not added.)
//
// The Content-Security-Policy allows no INLINE scripts, and that sentence is
// still true and now carries more work than it used to. Every page but one is
// server-rendered HTML with no <script> at all; sync.html carries exactly two,
// `<script src=".../static/sync.js" defer>` and
// `<script src=".../static/sync-dom.js" defer>`, and `script-src 'self'` ALLOWS
// external same-origin files while forbidding an inline block and inline event
// handlers. So the policy did NOT change when the browser surface landed — it is
// the reason the browser surface had to be external .js files, and loosening it
// to admit an inline script would be the first regression this feature could
// make. default-src 'self' plus the explicit script-src/object-src/frame-ancestors/
// base-uri/form-action lines is the conservative reading of "no inline scripts"
// — form-action 'self' matters because the mint and revoke forms post back here.
//
// Note what is NOT added for the assets: no `script-src 'self' https:` or a hash,
// no `connect-src`. The assets are same-origin, and the scripts fetch the export
// and vault-key routes same-origin too, so default-src 'self' already covers it.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// notFoundPage answers an unmatched path with a fixed HTML message. It is a
// 404 in HTML, not JSON: every PAGE this package writes answers
// text/html; charset=utf-8 — the 404 and the 503 included — and the /v1 JSON
// contract is internal/server's. The non-HTML responses are the stylesheet, the
// JavaScript assets, the ciphertext download and the wrapped-key delivery;
// none is a page.
func notFoundPage(w http.ResponseWriter, _ *http.Request) {
	respondHTML(w, http.StatusNotFound, "page not found")
}

// writeStaticAsset writes one of the embedded static assets, and answers 404 for
// anything that is not in the allowlist.
//
// WHY AN EXACT COMPARISON AND NOT A DIRECTORY READ. The request's path is looked
// up in staticAssets and nothing else is resolved: there is no path parameter on
// the route and no filepath.Join here, so "/static/..%2frender.go" does not name
// a file to open, it names a path that is not one of the allowlisted constants.
// An embed.FS would answer that question too, but only after a traversal has been
// parsed, and a package whose whole static surface is a known set of assets has
// no reason to build a resolver.
//
// WHY THE CACHE CONTROL IS WHAT IT IS. `public, max-age=300` because the assets
// are identical for every browser and change only when lever is redeployed, and
// 300 seconds rather than a year because the filenames carry no content hash — a
// long max-age on an unhashed URL is a page that runs stale assets after an
// upgrade. Five minutes is the cost of an upgrade landing.
//
// THE CONTENT TYPE IS SET BEFORE THE FIRST WRITE and nosniff is on every response
// including this one (securityHeaders), so the explicit type is what makes the
// browser accept the asset rather than refusing it.
func contentTypeForStaticAsset(path string) string {
	if path == staticCSSPath {
		return "text/css; charset=utf-8"
	}
	return javascriptContentType
}

func writeStaticAsset(w http.ResponseWriter, r *http.Request) {
	embeddedPath, ok := staticAssets[r.URL.Path]
	if !ok {
		respondHTML(w, http.StatusNotFound, syncStaticMessage)
		return
	}
	body, err := staticFS.ReadFile(embeddedPath)
	if err != nil {
		// The asset is compiled in, so this is a build failure rather than a
		// request-time one — but it is answered rather than panicked on, per
		// AGENTS.md's no-panic rule. The error names an embedded path, which is
		// safe to log and unsafe to render.
		respondHTML(w, http.StatusInternalServerError, syncStaticMessage)
		return
	}
	w.Header().Set("Content-Type", contentTypeForStaticAsset(r.URL.Path))
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	// The status line is already sent, so a failed write has no useful response
	// left to make; respondHTML says the same of its own body.
	_, _ = w.Write(body)
}
