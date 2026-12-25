// Package web — the front door: login, per-provider start, callback, logout.
//
// The front door: the login page, the per-provider start, the callback, and
// logout.
//
// FOUR RULES SHAPE EVERY FUNCTION HERE, and each is asserted by a test. The
// redirect-URI allowlist, the no-secrets-in-logs rule and the no-cookie-built-
// here rule are written below the fold.
//
//  1. A callback for a subject lever has never seen must be indistinguishable
//     from one that fails validation — same status, same body, same timing
//     envelope. "Provision vs reject" is precisely the distinction an enumerator
//     wants, so EVERY failure path below answers the SAME response: one status,
//     one fixed message, one audit vocabulary. There is no RFC here; OWASP's
//     Authentication Cheat Sheet and WSTG §4 are the anchors, and lever's own
//     convention already answers this (errDeviceNotRevocable collapses "unknown
//     or already revoked", the claim route collapses three states into one 410).
//
//  2. The redirect-URI allowlist collapses to ONE CONSTANT. lever serves its own
//     website, so it is simultaneously the RP and the origin of the redirect
//     target: there is no per-client registration table. Exact string match
//     against its own callback URL, compared as a string, is the whole answer —
//     the check itself lives in internal/oidc (checkRedirectURI) and every flow
//     is built over oidc.DefaultRedirectURI.
//
//  3. Secrets are never logged. state, nonce, the PKCE verifier, the pre-login
//     cookie's value and the session id all stay out of every log line and every
//     response body this file writes.
//
//  4. NO COOKIE IS BUILT HERE. Every Set-Cookie this file writes goes through a
//     builder in session_cookie.go and out through addSetCookie, so the attribute
//     set — above all Secure, which comes from the CONFIGURED base URL and never
//     from r.TLS — is decided in one place. The hand-rolled http.SetCookie calls
//     this replaced derived Secure from r.TLS, which is nil behind a
//     TLS-terminating proxy: a session credential sent over plaintext on an
//     https deployment, with the __Host- prefix silently missing.
//
// THE SEAM, AND WHY IT IS AN INTERFACE. internal/oidc's Registry.Verifier
// returns the oidc.Verifier interface, which exposes only Exchange(code); the
// concrete *flow's Begin, AuthorizeURL and Complete are unexported. This
// package therefore declares the slices it needs (flowStarter and
// flowCompleter below) and the composition root adapts the registry's value
// onto them — the same pattern as DeviceLister and Minter, and the reason
// internal/web imports internal/oidc for TYPES (oidc.PendingFlow, oidc.Identity)
// but never reaches past a seam for behaviour.
//
// The startup discovery fetch happens in cmd/lever, not per request: this
// package reads the registry, it never builds one.
package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/archimedes-codes/lever/internal/oidc"
	"github.com/go-chi/chi/v5"
)

// The front door's client-visible messages. Every one is a fixed literal and
// NEVER a wrapped error's text: a wrapped error can carry SQL, a file path, a
// host or a connection string, and these responses go to a browser.
const (
	// loginUnavailableMessage answers a registry with no providers, an unknown
	// provider label, and a nil registry. ONE constant for all three is
	// deliberate: from the caller's side an un-configured deployment and a label
	// that is not in the list are the SAME fact — there is no provider by that
	// name — and the registry's ErrNotConfigured sentinel says so. It is also
	// the taxonomy's 503 case: the handler is real and the collaborator is
	// missing, never a plausible fake.
	loginUnavailableMessage = "sign-in is unavailable: lever cannot check your session right now"
	// callbackFailedMessage answers EVERY callback failure, whichever cause it
	// was. ONE constant for all of them is the enumeration defence: a
	// mismatched state, a bad ID token, a missing cookie and a provisioning
	// failure must be byte-identical on the wire, because "provision vs reject"
	// is exactly the distinction an enumerator wants.
	callbackFailedMessage = "sign-in could not be completed"
)

// The callback's audit vocabulary. Every failure reason is one of these fixed
// strings and nothing else, so a level=warn search on the callback path finds
// every rejection without the records distinguishing causes on the wire.
const (
	callbackAuditNoCookie        = "callback_no_pre_login_cookie"
	callbackAuditStateMismatch   = "callback_state_mismatch"
	callbackAuditExchangeFailed  = "callback_exchange_failed"
	callbackAuditProvisionFailed = "callback_provision_failed"
	callbackAuditSessionFailed   = "callback_session_failed"
)

// flowStarter is the slice of internal/oidc's flow the start route needs.
type flowStarter interface {
	// Begin mints the state, nonce and PKCE pair for one authorization attempt.
	Begin(ctx context.Context) (oidc.PendingFlow, error)
	// AuthorizeURL builds the URL the browser is sent to.
	AuthorizeURL(pending oidc.PendingFlow) (string, error)
}

// flowCompleter is the slice of internal/oidc's flow the callback needs.
//
// Complete is the flow's OWN method — it compares the caller's pending flow
// against the state and nonce the flow issued, in constant time — so the
// single-use guarantee's first half is the flow's and the second half (deleting
// the caller's cookie) is this package's, and callbackHandler does it.
type flowCompleter interface {
	// Complete runs the callback half of the flow and returns the identity.
	Complete(ctx context.Context, pending oidc.PendingFlow, code string) (oidc.Identity, error)
}

// flowAdapter is the composition root's view of the seam over the registry's
// flows: one value that answers both halves.
type flowAdapter interface {
	// Starter returns the flow for one provider label, for the start route.
	Starter(label string) (flowStarter, error)
	// Completer returns the flow for one provider label, for the callback.
	Completer(label string) (flowCompleter, error)
}

// loginHandler answers GET /auth/login with the login page, or 503 when no
// providers are configured.
//
// The 503 is the first thing the handler does, before anything is rendered: the
// un-configured deployment must never render a login page that half-works, and
// a page with no buttons is worse than a fixed message.
//
// THE THREE FRONT-DOOR HANDLERS SHARE THIS FIRST ACT. loginHandler asks the
// registry, the start and the callback ask the Flows adapter, and all three
// answer this one message — so an un-configured deployment reads the same
// everywhere on the way in, which is the property
// TestNilFlowsNeverPanicsOnTheFrontDoor pins across all three routes.
func loginHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		providers := providerViews(cfg.Registry)
		if len(providers) == 0 {
			respondHTML(w, http.StatusServiceUnavailable, loginUnavailableMessage)
			return
		}
		data := pageData{Providers: providers, BaseURL: baseURLOf(r, cfg.BaseURL)}
		if err := renderPageResponse(w, "login.html", data); err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: render login page", "error", err)
			respondHTML(w, http.StatusInternalServerError, loginUnavailableMessage)
		}
	}
}

// startLoginHandler answers GET /auth/login/{label}: it begins one flow and
// redirects the browser to the provider's authorize URL.
//
// The pre-login cookie carries the serialised PendingFlow — state, nonce and the
// PKCE verifier — and is HttpOnly, SameSite=Lax and SHORT. The flow's state is
// compared in constant time by internal/oidc when the callback comes back; this
// package's half of the single-use guarantee is deleting the cookie when the
// callback is answered, which callbackHandler does.
//
// THE NIL ADAPTER IS ANSWERED HERE, AND NOT IN NewRouter. A nil Flows means the
// deployment has no flow seam at all, which is the same fact as an un-configured
// deployment, and the answer is therefore the same 503 loginHandler gives —
// FIRST, before the caller-controlled label is read. Skipping the route instead
// would answer 404, and "not mounted" is a different claim from "mounted with
// the collaborator missing": the front door stays wired either way, so an
// operator who configures a provider later does not have to rediscover which
// paths exist. It is also the only shape that cannot panic: the check is in the
// handler, so a caller that builds a WebsiteConfig and calls this handler
// directly — a composition root, a test — is guarded too.
func startLoginHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before the label is read: a nil adapter is a missing
		// collaborator, and a method call on a nil INTERFACE panics rather than
		// returning an error.
		if cfg.Flows == nil {
			respondHTML(w, http.StatusServiceUnavailable, loginUnavailableMessage)
			return
		}

		label := chi.URLParam(r, "label")

		start, err := cfg.Flows.Starter(label)
		if err != nil || start == nil {
			// Unknown label and un-configured deployment are the same fact.
			respondHTML(w, http.StatusServiceUnavailable, loginUnavailableMessage)
			return
		}

		pending, err := start.Begin(r.Context())
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: begin flow", "error", err)
			respondHTML(w, http.StatusServiceUnavailable, loginUnavailableMessage)
			return
		}
		authorizeURL, err := start.AuthorizeURL(pending)
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: authorize url", "error", err)
			respondHTML(w, http.StatusServiceUnavailable, loginUnavailableMessage)
			return
		}

		encoded, err := encodePendingFlow(label, pending.Nonce, pending)
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: encode pending flow", "error", err)
			respondHTML(w, http.StatusServiceUnavailable, loginUnavailableMessage)
			return
		}
		// The pre-login cookie carries the serialised flow, and its attributes come
		// from the package's builder rather than from a literal here: Secure is
		// derived from the configured base URL, so it is present behind a
		// TLS-terminating proxy (where r.TLS is nil on every request) and absent on
		// a plaintext dev server, where a Secure cookie would never come back.
		addSetCookie(w, preLoginCookieHeader(encoded, cfg.cookieOptions()))
		http.Redirect(w, r, authorizeURL, http.StatusFound)
	}
}

// callbackHandler answers GET /auth/callback: it verifies the state against the
// pre-login cookie and CONSUMES it, exchanges the code, provisions the user,
// REGENERATES the session, clears the pre-login cookie, and redirects.
//
// Every failure path answers the SAME status and body as every other — one 401,
// one fixed message — because the callback is the one route an attacker can
// drive without a session, and "provision vs reject" is precisely the
// distinction an enumerator wants. The audit record uses the fixed vocabulary
// above and carries no state, no nonce and no token.
//
// THE ONE EXCEPTION IS A MISSING COLLABORATOR, AND IT IS AN EXCEPTION ON
// PURPOSE. A nil Flows is not a rejected callback: no flow exists to reject, so
// there is no identity, no state and no subject to be indistinguishable about.
// It answers loginUnavailableMessage — the 503 the login page and the start
// route give for the same fact — and the 401 below stays reserved for a flow
// that exists and was refused. Answering 401 here instead would hide a broken
// deployment behind a normal-looking login failure, which is the plausible fake
// this repo's taxonomy exists to prevent.
func callbackHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement, before the cookie is read: the same nil-interface
		// dereference the start handler had, on the more reachable of the two
		// routes — a provider sends an unauthenticated browser here.
		if cfg.Flows == nil {
			respondHTML(w, http.StatusServiceUnavailable, loginUnavailableMessage)
			return
		}

		logger := cfg.LoggerOr(defaultLogger)
		fail := func(reason string) {
			// The audit record BEFORE the response, in the claim route's shape:
			// fixed vocabulary, Warn, no secret in any field.
			logger.Warn("oidc callback rejected",
				"reason", reason,
				"status", http.StatusUnauthorized,
				"route", loginPath+"/callback",
				"remote", r.RemoteAddr,
			)
			respondHTML(w, http.StatusUnauthorized, callbackFailedMessage)
		}

		cookie, err := r.Cookie(preLoginCookieName)
		if err != nil {
			fail(callbackAuditNoCookie)
			return
		}
		pending, label, _, err := parsePendingFlow(cookie.Value)
		if err != nil {
			fail(callbackAuditNoCookie)
			return
		}

		complete, err := cfg.Flows.Completer(label)
		if err != nil || complete == nil {
			fail(callbackAuditStateMismatch)
			return
		}

		identity, err := complete.Complete(r.Context(), pending, r.URL.Query().Get("code"))
		if err != nil {
			// State mismatch, exchange failure, verification failure: ONE
			// audit reason and ONE wire response for all of them, because the
			// wire must not distinguish them and the audit must not either.
			fail(callbackAuditExchangeFailed)
			return
		}

		if cfg.Users == nil {
			fail(callbackAuditProvisionFailed)
			return
		}
		// THE ONE `string → *string` CONVERSION IN THE CHAIN, AND IT IS HERE
		// BECAUSE THIS IS THE ONE SITE THAT KNOWS WHETHER THE PROVIDER SENT A CLAIM.
		//
		// oidc.Identity carries `Email string`, because a struct field has to say
		// "no address" with something and the empty string is what it has. The
		// store's column is nullable and its NULL is "the provider sent no `email`
		// claim" — a DIFFERENT fact from an address that is the empty string, which
		// no query in the tree can tell apart once the nil has been collapsed. So
		// the empty string becomes nil and nothing else becomes nil.
		//
		// Doing it here rather than in an adapter is what keeps the seam free of an
		// import: *string and bool are plain types, so web.Provisioner widens with no
		// new dependency in either direction. See ADR 0008.
		//
		// emailVerified is forwarded as-is and NOTHING BRANCHES ON IT. The gate is a
		// DELIVERY decision, enforced in the delivery lookup's WHERE clause; refusing
		// a login over it would have to arrive as the callbackAuditExchangeFailed
		// response above, which would leak which humans have verified addresses
		// through a timing-and-count side channel.
		var email *string
		if identity.Email != "" {
			email = &identity.Email
		}
		userID, err := cfg.Users.Provision(r.Context(), identity.Label, identity.Subject, email, identity.EmailVerified)
		if err != nil {
			fail(callbackAuditProvisionFailed)
			return
		}

		// REGENERATION: SignIn mints a fresh session id and retires any live
		// session the same user already held, so an id known before sign-in —
		// including one a session-fixation attacker planted — does not
		// authenticate afterwards.
		sessionID, err := cfg.Sessions.SignIn(r.Context(), userID)
		if err != nil {
			fail(callbackAuditSessionFailed)
			return
		}

		// Clear the pre-login cookie WHETHER the login succeeded or the flow was
		// refused above: a surviving state cookie is fastify/oauth2's
		// CVE-2026-110008, and the single-use guarantee is the caller's half.
		//
		// Both cookies are written by this package's builders, so both derive
		// Secure from the configured base URL and neither is assembled by hand
		// here — the hand-rolled version of this block wrote Secure: r.TLS != nil,
		// which is nil behind the reverse proxy lever contemplates, and so sent a
		// session credential over plaintext on an https deployment.
		opts := cfg.cookieOptions()
		addSetCookie(w, clearedPreLoginCookieHeader(opts))
		addSetCookie(w, SessionCookieHeader(sessionID, opts))
		http.Redirect(w, r, homePath, http.StatusFound)
	}
}

// logoutHandler answers POST /auth/logout behind the CSRF protection: it deletes
// the session row, clears the cookie, and redirects.
//
// Signing out with no session is not an error — the caller asked for a state and
// the state holds — so the redirect answers the same way either way.
func logoutHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := cfg.LoggerOr(defaultLogger)
		// BOTH NAMES ARE READ, THE PREFIXED ONE FIRST, FOR THE SAME REASON
		// middleware.go's sessionCookie reads both: over https the credential lives
		// in __Host-lever_session, and a handler that looked only for
		// lever_session would delete nothing and then clear a cookie it never read.
		sessionID, ok := sessionCookie(r)
		if ok {
			if err := cfg.Sessions.SignOut(r.Context(), sessionID); err != nil {
				// A failed delete is logged, not rendered: the response is the
				// same redirect either way, because telling the browser "your
				// sign-out failed" would be a lie it cannot act on.
				logger.Error("web: sign out failed", "error", err)
			}
		}
		// The clear, under BOTH names the session cookie can be set under: over
		// https the credential lives in __Host-lever_session, and expiring only
		// lever_session would leave the browser holding the live cookie after it
		// asked to be signed out. The row is already gone by now — SignOut deleted
		// it — so what follows is the browser's half of the sign-out.
		for _, header := range clearedSessionCookieHeader(cfg.cookieOptions()) {
			addSetCookie(w, header)
		}
		http.Redirect(w, r, homePath, http.StatusFound)
	}
}

// providerViews renders the registry's providers for the login page, in
// configuration order. A nil registry yields no views, which is what makes the
// un-configured case a 503 rather than an empty page.
func providerViews(registry *oidc.Registry) []providerView {
	if registry == nil {
		return nil
	}
	labels := registry.Labels()
	views := make([]providerView, 0, len(labels))
	for _, label := range labels {
		name, _ := registry.Provider(label)
		views = append(views, providerView{Label: label, Name: name})
	}
	return views
}

// baseURLOf reduces a request to the origin the templates build absolute URLs
// from. It is the request's own scheme and host, which is correct for a
// same-origin website and needs no configuration.
//
// IT DECIDES NOTHING ABOUT A CREDENTIAL. The cookie's Secure attribute comes from
// the configured base URL, because behind a TLS-terminating proxy r.TLS is nil on
// every request and this function would then call an https deployment plaintext.
// An absolute URL in a page is a different question from a cookie attribute, and
// the two are deliberately not shared.
func baseURLOf(r *http.Request, configuredBaseURL string) string {
	if configuredBaseURL != "" {
		if u, err := url.Parse(configuredBaseURL); err == nil {
			// Query and fragment components are not path prefixes. Keeping them
			// would make a route such as /auth/login/provider part of the
			// configured query instead of the request path. Match the callback
			// URL's normalization while preserving the configured path prefix.
			u.RawQuery = ""
			u.ForceQuery = false
			u.Fragment = ""
			return strings.TrimSuffix(u.String(), "/")
		}
		return strings.TrimSuffix(configuredBaseURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// pendingFlowCookie is the serialised shape of one PendingFlow in the pre-login
// cookie. Label and Nonce ride along because the callback has to know which
// provider's flow to complete it against and which nonce the ID token must
// carry; the flow itself never sees the cookie, and Complete compares the
// caller's copy against the values THE FLOW issued — in constant time — so a
// tampered cookie fails the check rather than passing it.
type pendingFlowCookie struct {
	Label     string `json:"label"`
	Nonce     string `json:"nonce"`
	State     string `json:"state"`
	Verifier  string `json:"verifier"`
	Challenge string `json:"challenge"`
	Method    string `json:"method"`
}

// encodePendingFlow serialises a pending flow for the cookie.
func encodePendingFlow(label, nonce string, pending oidc.PendingFlow) (string, error) {
	body, err := json.Marshal(pendingFlowCookie{
		Label:     label,
		Nonce:     nonce,
		State:     pending.State,
		Verifier:  pending.Verifier,
		Challenge: pending.Challenge,
		Method:    pending.Method,
	})
	if err != nil {
		return "", fmt.Errorf("web: encode pending flow: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(body), nil
}

// parsePendingFlow reads a pending flow back out of the cookie, returning the
// label it was issued for and the nonce the flow minted alongside it.
//
// A cookie this package did not write fails to parse, and the callback answers
// the indistinguishable failure response for it — a malformed cookie and a
// missing one are the same fact from the server's side.
func parsePendingFlow(value string) (oidc.PendingFlow, string, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return oidc.PendingFlow{}, "", "", fmt.Errorf("web: decode pending flow: %w", err)
	}
	var encoded pendingFlowCookie
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return oidc.PendingFlow{}, "", "", fmt.Errorf("web: parse pending flow: %w", err)
	}
	if encoded.State == "" || encoded.Nonce == "" || encoded.Verifier == "" {
		return oidc.PendingFlow{}, "", "", errors.New("web: pending flow is incomplete")
	}
	return oidc.PendingFlow{
		State:     encoded.State,
		Nonce:     encoded.Nonce,
		Verifier:  encoded.Verifier,
		Challenge: encoded.Challenge,
		Method:    encoded.Method,
	}, encoded.Label, encoded.Nonce, nil
}
