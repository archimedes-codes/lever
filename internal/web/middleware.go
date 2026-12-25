// Package web — the HTTP edge of the human session.
//
// The HTTP edge of the human session: the middleware a browser passes through,
// the CSRF defence mounted on the state-changing routes, and the
// fixed HTML messages those two answer with.
//
// The session itself — the row, the service, the cookie — lives in session.go.
// This is a separate subject for AGENTS.md's one-subject-per-file rule even
// though the package is three files long.
package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// The client-visible messages, all fixed literals.
//
// None is ever a wrapped error's text: a wrapped error can carry SQL, a file
// path, a host or a connection string, and these responses go to a browser.
const (
	// sessionUnavailableMessage answers a nil SessionStore, a failed lookup, and
	// a prod deployment over plaintext. ONE constant for all three is
	// deliberate: the fact is the same — lever cannot check, or cannot check
	// safely, right now — and the taxonomy the repo holds to is that a real
	// handler with a missing collaborator answers 503 rather than a plausible
	// fake.
	sessionUnavailableMessage = "sign-in is unavailable: lever cannot check your session right now"
	// notSignedInMessage answers a browser with no valid session.
	notSignedInMessage = "you are not signed in"
	// sessionMisconfiguredMessage answers an empty loginPath, which is a server
	// bug rather than a client fact.
	sessionMisconfiguredMessage = "lever is misconfigured: no login route is set"
)

// htmlContentType is what this package answers with for every PAGE and every
// fixed message. It is the whole reason internal/web exists as its own package:
// internal/server's contract is one Content-Type for every route, the 404 and the
// 405 included, and a browser-facing front door answers text/html. See ADR 0003.
//
// IT IS NOT THE PACKAGE'S WHOLE VOCABULARY ANY MORE, AND THE ADDITIONS ARE
// NAMED HERE SO THIS COMMENT CANNOT MISLEAD. The package's non-HTML responses are:
//
//   - text/css; charset=utf-8 — the public static/app.css theme used by every page.
//   - javascriptContentType (application/javascript; charset=utf-8) — the two
//     same-origin .js assets, static/sync.js and static/sync-dom.js, which exist
//     because the browser decrypts the records and `script-src 'self'` forbids
//     doing that inline.
//   - jsonlContentType (application/jsonl; charset=utf-8) — GET /sync/export, a
//     download of the caller's OWN CIPHERTEXT, saved to the caller's own disk.
//   - vaultKeyJSONContentType (application/json; charset=utf-8) — GET
//     /sync/vault-key's SUCCESS body, the wrapped vault key delivered to the
//     signed-in human's own browser. The route's fixed error arms answer the
//     package's HTML messages, not JSON.
//
// What did NOT change: no response is untyped, nothing here is JSON served as an
// API (that stays internal/server's /v1 contract), and no plaintext body is ever
// written. The content types live in handlers_sync.go and
// handlers_sync_vault_delivery.go and are pinned by
// TestExportSetsContentDispositionAndJSONLinesContentType,
// TestTheStaticAssetIsServedAndNothingElseIs and the delivery route's own tests.
const htmlContentType = "text/html; charset=utf-8"

// contextKeyHuman is the key a Human travels under. The type is unexported so
// no other package can collide with it.
type contextKeyHuman int

// humanKey is the single context key used for the Human value.
const humanKey contextKeyHuman = 0

// RequireHumanSession returns middleware that authenticates a browser from its
// session cookie and puts the Human on the request context.
//
// The 401-versus-503 split is the point of this function, and the two are never
// conflated: "lever cannot check" and "you are not signed in" are different
// facts, exactly as auth.RequireDeviceToken's split already says.
//
//   - 503 when no SessionStore is configured, when the lookup could not be
//     performed, or when this deployment may not issue a session at all (prod
//     over plaintext). The handler is real and the collaborator is missing,
//     which is lever's established 503 case. The check is the FIRST statement:
//     no body is read and no cookie is parsed before it.
//   - Unauthenticated requests: an HTML GET navigation receives a 302 redirect
//     to loginPath; API and non-browser requests receive a 401 with a Location
//     header. A missing, malformed, unknown, or expired session is answered
//     identically within each response class so a session-id guesser learns
//     nothing.
//   - 500 when loginPath is empty, because that is a misconfigured server rather
//     than a client fact, and a redirect to "" would be a loop.
//
// The session id is never logged and never echoed back. A handler reads the
// authenticated principal with HumanFrom.
func RequireHumanSession(svc *SessionService, loginPath string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// First statement, before anything else: a deployment with no
			// database must not spend a request's worth of work to answer 503.
			if !svc.IsConfigured() || !svc.canIssueSessions() {
				respondHTML(w, http.StatusServiceUnavailable, sessionUnavailableMessage)
				return
			}

			if loginPath == "" {
				respondHTML(w, http.StatusInternalServerError, sessionMisconfiguredMessage)
				return
			}

			sessionID, ok := sessionCookie(r)
			if !ok {
				redirectToLogin(w, r, loginPath)
				return
			}

			human, err := svc.Authenticate(r.Context(), sessionID)
			switch {
			case errors.Is(err, ErrNoSession):
				redirectToLogin(w, r, loginPath)
			case err != nil:
				// The credential may be fine; we just cannot check it. Do not
				// tell the browser it is signed out, and do not log the id.
				respondHTML(w, http.StatusServiceUnavailable, sessionUnavailableMessage)
			default:
				ctx := context.WithValue(r.Context(), humanKey, human)
				next.ServeHTTP(w, r.WithContext(ctx))
			}
		})
	}
}

// canIssueSessions reports whether this deployment may hand out a session
// cookie at all: anything but production over a non-https base URL. It is
// checked before a request is parsed because the answer is a 503 rather than a
// redirect, and a redirect to a login that can never succeed is a loop.
func (s *SessionService) canIssueSessions() bool {
	return s == nil || !s.isProd() || baseURLIsSecure(s.cfg.BaseURL)
}

// sessionCookie reads the session id out of the request, reporting whether a
// usable one was present.
//
// A missing cookie and a malformed one are the same answer — both mean "go and
// sign in" — because neither says anything about which sessions exist.
//
// Both names are read, the __Host- prefixed one first, because the two are used
// by different deployments: a browser that ever held a dev cookie over http
// would not have it replaced by the https-prefixed one at the cutover, and
// ignoring it would sign the human out. Reading both is not a weakening — the
// attributes are the same set either way, and the value still has to be a
// well-formed session id to be accepted.
func sessionCookie(r *http.Request) (string, bool) {
	for _, name := range []string{hostCookiePrefix + SessionCookieName, SessionCookieName} {
		cookie, err := r.Cookie(name)
		if err != nil {
			continue
		}
		if validSessionID(cookie.Value) {
			return cookie.Value, true
		}
	}
	return "", false
}

// redirectToLogin answers an unauthenticated request. HTML page navigations get
// a real 302 so browsers follow it; API and non-browser clients keep the
// existing 401 contract. Accept is content negotiation, not an authorization
// decision: the credential check has already failed in both cases.
func redirectToLogin(w http.ResponseWriter, r *http.Request, loginPath string) {
	if r.Method == http.MethodGet && acceptsHTML(r.Header.Get("Accept")) {
		http.Redirect(w, r, loginPath, http.StatusFound)
		return
	}
	w.Header().Set("Location", loginPath)
	respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
}

// acceptsHTML reports whether the request explicitly accepts an HTML response.
// A missing or wildcard Accept header is not treated as HTML so curl and
// existing API clients retain the 401 response. A media range with q=0 is not
// acceptable (RFC 9110 section 12.4.2), so it cannot trigger a browser redirect.
func acceptsHTML(accept string) bool {
	for _, mediaRange := range strings.Split(accept, ",") {
		parts := strings.Split(mediaRange, ";")
		mediaType := strings.TrimSpace(parts[0])
		if !strings.EqualFold(mediaType, "text/html") && !strings.EqualFold(mediaType, "application/xhtml+xml") {
			continue
		}
		acceptable := true
		for _, parameter := range parts[1:] {
			name, value, found := strings.Cut(parameter, "=")
			if found && strings.EqualFold(strings.TrimSpace(name), "q") {
				quality, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
				if err != nil || quality <= 0 {
					acceptable = false
				}
			}
		}
		if acceptable {
			return true
		}
	}
	return false
}

// respondHTML writes a fixed message as a small themed HTML body.
//
// The body is deliberately tiny and carries no user input, no session id and no
// error text: this package renders HTML, so a message interpolated into it
// would be an injection as well as a leak. The status and the message are both
// fixed by this file.
func respondHTML(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", htmlContentType)
	w.WriteHeader(status)
	// The status line is already sent, so a failed write has no useful response
	// left to make; the client sees a short body and retries. Keep the fixed
	// message in the same themed shell as rendered pages, using a relative asset
	// URL so this response does not depend on request Host or proxy headers.
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"theme-color\" content=\"#ece6f2\" media=\"(prefers-color-scheme: light)\"><meta name=\"theme-color\" content=\"#111017\" media=\"(prefers-color-scheme: dark)\"><title>%d · lever</title><link rel=\"stylesheet\" href=\"/static/app.css\"></head><body class=\"public-shell\"><main class=\"message-page\"><section class=\"message-card card-accent\" role=\"alert\"><p class=\"eyebrow\">lever · Archimedes</p><h1>%d</h1><p>%s</p></section></main></body></html>\n", status, status, message)
}

// CrossOriginProtection is the CSRF defence for the routes that change state.
//
// It is the Go 1.25+ stdlib type, so it costs zero dependencies. From
// `go doc net/http.CrossOriginProtection`: it rejects non-safe CROSS-ORIGIN
// requests, detecting them "with the Sec-Fetch-Site header … or by comparing the
// hostname of the Origin header with the Host header"; GET, HEAD and OPTIONS are
// always allowed; and "requests without Sec-Fetch-Site or Origin headers are
// currently assumed to be either same-origin or non-browser requests, and are
// allowed."
//
// THAT LAST SENTENCE IS THE CAVEAT, STATED BY THE STDLIB ITSELF, AND IT IS REAL:
//
//   - A non-browser client sends neither header and is always admitted. Correct
//     for a curl, useless against a forged form from an old browser. This is a
//     defence for BROWSERS, not an authentication control, and nothing in lever
//     may be described as one on its account.
//   - golink replaced xsrftoken with Sec-Fetch-Site validation in April 2025 and
//     REVERTED NINE DAYS LATER: "Sec-Fetch-Site headers are not sent over
//     plaintext HTTP making this unsuitable for non-TLS deployments." Fetch
//     Metadata is only sent to potentially trustworthy URLs.
//   - So: over HTTPS the stdlib protection is sufficient. Over plain HTTP the
//     Origin-versus-Host leg partially covers it and FAILS OPEN on old browsers.
//     lever's dev server is plain HTTP, so this is a limitation of development
//     rather than of the deployment that matters — but it is a limitation, and it
//     is written here rather than waved away.
//
// MOUNTED, ON THE THREE STATE-CHANGING ROUTES AND ON NO OTHER. They are
// POST /devices/revoke, POST /mint and POST /settings/reset — all three
// registered by this package's route table, and all three carry this middleware
// through r.With(...) beside RequireHumanSession, never in place of an
// authorisation check. (It shipped here, in internal/web, because these routes
// do; the sentence this comment used to carry — "a later card mounts the value
// on routes that do not exist yet" — described the tree before the website
// landed.) Do NOT reach for golang.org/x/net/xsrftoken, which is legacy and
// SHA-1-based; golang.org/x/csrf does not exist.
type CrossOriginProtection = http.CrossOriginProtection

// NewCrossOriginProtection returns the protection lever mounts on
// its state-changing routes.
//
// trustedOrigins are additional origins a request may come from, and the base
// URL is the origin lever already knows about, so the caller passes it in rather
// than this package guessing a hostname. An origin that cannot be added is
// reported in the returned error rather than swallowed: a silently-untrusted
// origin would turn every legitimate form submission into a 403, and that is a
// wiring bug an operator should hear about at boot.
//
// AddInsecureBypassPattern is deliberately NOT called here. It exists for
// endpoints that cannot send an Origin — a webhook receiver, say — and mounting
// one is a decision for the card that owns those routes, not a default.
func NewCrossOriginProtection(baseURL string, trustedOrigins ...string) (*CrossOriginProtection, error) {
	protection := http.NewCrossOriginProtection()

	var firstErr error
	origins := append([]string{originOf(baseURL)}, trustedOrigins...)
	for _, origin := range origins {
		if origin == "" {
			continue
		}
		if err := protection.AddTrustedOrigin(origin); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("web: trust origin %q: %w", origin, err)
		}
	}
	return protection, firstErr
}

// originOf reduces a URL to the "scheme://host[:port]" form AddTrustedOrigin
// wants, or "" when the URL carries no usable origin. An empty LEVER_BASE_URL
// therefore contributes nothing rather than an origin of "://", which the stdlib
// would reject.
func originOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// CrossOriginMiddleware returns a func(http.Handler) http.Handler for the route
// table to mount, so the route table does not have to know that the stdlib type
// is mounted with .Handler rather than being itself a middleware.
//
// IT IS MOUNTED ON THREE ROUTES TODAY, by this package's own route table: the
// revoke, the mint, and the settings reset. It is exported rather than called
// only from inside because the composition root hands the built protection over
// through WebsiteConfig, and the wrapper is what turns a nil one into a visible
// 503 rather than a pass-through.
//
// A nil protection answers 503 rather than passing everything through: a route
// wired to a defence that was never constructed would be a plausible fake, which
// is the one thing this repo's taxonomy forbids.
func CrossOriginMiddleware(protection *CrossOriginProtection) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if protection == nil {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				respondHTML(w, http.StatusServiceUnavailable, sessionUnavailableMessage)
			})
		}
		return protection.Handler(next)
	}
}
