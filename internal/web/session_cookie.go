// Package web — the cookies this package writes, built in exactly one place each.
//
// The cookies this package writes, built in exactly one place each.
//
// WHY THIS IS A SEPARATE FILE. session.go holds the human session — the row, the
// service, the mint and the revocation — and the cookie is a different subject:
// it is the one place a credential leaves this process, and everything below is
// the whole of it. It was extracted rather than appended to for AGENTS.md's
// file-size rule, which session.go had already reached.
//
// WHY THE BUILDER IS NOT A METHOD ON *SessionService. The attribute set has to be
// reachable from the handlers WITHOUT a store, a database or a service in sight,
// and it has to be testable on its own. It is a value in, a string out.
//
// WHY THE HEADER IS A STRING AND NOT AN *http.Cookie. A pre-rendered Set-Cookie
// value has to be written with w.Header().Add, because http.SetCookie takes a
// *http.Cookie and re-serialises it. addSetCookie below is the one place that
// write happens; every caller here goes through a builder, and no handler builds
// a cookie by hand.
package web

import (
	"net/http"
	"strings"
	"time"
)

// CookieOptions is what every cookie in this package is built from, and it is a
// value rather than a *SessionService so the attribute set can be tested and
// reused without a service, a store or a database in sight.
//
// The handlers get one out of their own WebsiteConfig through cookieOptions.
type CookieOptions struct {
	// BaseURL is the externally reachable URL of this instance, which is
	// LEVER_BASE_URL. Its scheme is the only thing that decides Secure.
	BaseURL string
	// Env is the deployment environment.
	Env string
	// TTL becomes Max-Age. It is an optimisation: the server refuses an expired
	// row regardless of what the browser does with its cookie.
	TTL time.Duration
}

// preLoginCookieHeader renders the Set-Cookie value for the pre-login cookie.
//
// IT IS A SECOND BUILDER, NOT SessionCookieHeader WITH ARGUMENTS, AND THE
// DIFFERENCES ARE WHY:
//
//   - The NAME is fixed. A __Host- prefix would be wrong twice over: the prefix
//     is a hardening of ONE credential's name, and lever_pre_login is not the
//     session cookie. The middleware reads both session names and no pre-login
//     name, so prefixing here would break the read side.
//   - THE LIFETIME IS A CONSTANT, not the session TTL. A login attempt that is
//     never completed must not leave a credential lying about for a session's
//     lifetime, and a real login takes seconds, not minutes.
//   - Max-Age is the one attribute an EXPIRED cookie needs. Clearing a cookie is
//     expiring it, and http.Cookie.String() drops Max-Age when it is zero, so a
//     clear rendered as MaxAge: 0 would be a Set-Cookie that changes nothing.
//     MaxAge: -1 is how a clear is written here, in clearedPreLoginCookieHeader
//     and in expireCookie, and it is the only non-positive Max-Age any builder
//     in this file passes.
//
// WHAT IS SHARED, AND IT IS THE PART THAT MATTERS: Secure comes from the
// CONFIGURED BASE URL rather than from the request's TLS state, and everything
// else — HttpOnly, SameSite=Lax, Path=/, no Domain — is the same hardening the
// session cookie carries. The pre-login cookie holds the PKCE verifier, which is
// a credential for the duration of one login.
//
// A rendered empty string means the cookie was refused, and the caller writes
// nothing: the safe direction is a login that has to happen again, never a
// credential sent with attributes this package cannot vouch for.
func preLoginCookieHeader(value string, opts CookieOptions) string {
	return buildCookieHeader(&http.Cookie{
		Name:     preLoginCookieName,
		Value:    value,
		Path:     "/",
		Secure:   baseURLIsSecure(opts.BaseURL),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   preLoginTTL,
	})
}

// clearedPreLoginCookieHeader renders the Set-Cookie value that EXPIRES the
// pre-login cookie. The callback writes it whether the login succeeded or was
// refused: a surviving state cookie is fastify/oauth2's CVE-2026-110008, and the
// single-use guarantee's second half is this package's.
func clearedPreLoginCookieHeader(opts CookieOptions) string {
	return buildCookieHeader(&http.Cookie{
		Name:     preLoginCookieName,
		Path:     "/",
		Secure:   baseURLIsSecure(opts.BaseURL),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// clearedSessionCookieHeader renders the Set-Cookie value that EXPIRES the
// session cookie, under BOTH names it can be set under.
//
// BOTH, AND NOT THE ONE THE DEPLOYMENT CURRENTLY USES, IS THE POINT. The session
// cookie's name depends on the base URL's scheme — __Host-lever_session over
// https, lever_session over plaintext — and a browser can hold either: it held
// the dev cookie before the deployment moved behind TLS, and
// middleware.go's sessionCookie reads both names so that browser is not signed
// out at the cutover. A clear that names only the current one leaves the other
// live in the browser, and the human is still signed in after asking to be signed
// out. Two expired cookies cost nothing and the read side ignores an unknown one.
//
// The row itself is revoked by SessionService.SignOut, which deletes it; this
// header is only the browser's half of signing out.
func clearedSessionCookieHeader(opts CookieOptions) []string {
	return []string{
		expireCookie(SessionCookieName, opts),
		expireCookie(hostCookiePrefix+SessionCookieName, opts),
	}
}

// expireCookie renders a Set-Cookie that expires one named cookie, with the same
// hardening the set carries.
func expireCookie(name string, opts CookieOptions) string {
	return buildCookieHeader(&http.Cookie{
		Name:     name,
		Path:     "/",
		Secure:   baseURLIsSecure(opts.BaseURL),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// SessionCookieHeader renders the Set-Cookie value for a signed-in browser.
//
// IT IS THE ONLY PLACE THE SESSION COOKIE IS BUILT, and the handlers are what
// make that true rather than what the doc claims: callbackHandler writes the
// session cookie through this function and its clears through
// clearedSessionCookieHeader, and nothing in the package calls http.SetCookie.
// The attribute set is the card's load-bearing facts and every one of them is
// asserted by a test — on the builder AND on the response a handler wrote, which
// is the pair that caught the hand-rolled cookie this replaced:
//
//   - HttpOnly: a script must not be able to read the credential.
//   - Secure: ONLY when BaseURL's scheme is https, and NOT from r.TLS. Behind a
//     TLS-terminating reverse proxy r.TLS is nil on every request, so deriving
//     it from the request writes a session credential over plaintext on an https
//     deployment. The same reason runs the other way for a local dev server on
//     http, which would otherwise never send the cookie back and make login
//     appear to hang.
//   - __Host- prefix when Secure is set: it forbids Domain and forces Path=/,
//     which is ASVS v4 V3.4.4's L1 rule. The dev-http path therefore uses the
//     UNPREFIXED name, because a __Host- cookie is rejected outright over
//     plaintext — and that branch is tested too.
//   - SameSite=Lax, never Strict, for the reason in the package doc.
//   - Path=/, and NO Domain: a domain cookie is shared with sibling subdomains,
//     which is one more audience for a credential that has one.
//   - Max-Age from TTL, and ALWAYS present for a positive TTL: a TTL that
//     truncates to zero whole seconds would otherwise drop the attribute and
//     leave a browser-session cookie whose row outlives it.
//
// A rendered empty string means the cookie was refused. The caller writes nothing
// in that case, which is the safe direction: a missing cookie is a login that has
// to happen again, never a credential sent with the wrong attributes.
func SessionCookieHeader(sessionID string, opts CookieOptions) string {
	cookie := &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessionID,
		Path:     "/",
		Secure:   baseURLIsSecure(opts.BaseURL),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	if cookie.Secure {
		cookie.Name = hostCookiePrefix + SessionCookieName
	}
	if opts.TTL > 0 {
		cookie.MaxAge = maxCookieMaxAge(int(opts.TTL / time.Second))
	}
	return buildCookieHeader(cookie)
}

// buildCookieHeader serialises one cookie into a Set-Cookie value, refusing a
// name or value the stdlib could not encode rather than emitting a header a
// browser would silently drop. It is the seam every builder above goes through,
// which is what makes "one place the cookie is built" a property of the code
// rather than of a comment.
//
// http.Cookie.String() renders Max-Age but never Expires, so the browser's wall
// clock decides nothing here.
func buildCookieHeader(cookie *http.Cookie) string {
	var out strings.Builder
	if !validCookieName(cookie.Name) || !validCookieValue(cookie.Value) {
		return ""
	}
	out.WriteString(cookie.String())
	return out.String()
}

// maxCookieMaxAge floors a Max-Age at one second.
//
// The floor is what a positive TTL owes the wire, and the reason is one sentence
// long: http.Cookie.String() OMITS Max-Age when it is zero, so a TTL that
// truncates to zero whole seconds would render a cookie with no lifetime at all —
// a browser-session cookie whose row outlives it in the database. One second is
// short enough to be invisible next to a session's real lifetime (the server
// refuses an expired row regardless of what the browser does with its cookie) and
// long enough that the cookie is still a bounded one. A NEGATIVE Max-Age, which
// is how a clear is rendered, passes through untouched.
func maxCookieMaxAge(seconds int) int {
	if seconds <= 0 {
		return 1
	}
	return seconds
}

// addSetCookie writes one pre-rendered Set-Cookie value to the response.
//
// IT IS NOT http.SetCookie, and it cannot be: that function takes an *http.Cookie
// and serialises it itself, which would put the attribute decision back in the
// handler. The value is already rendered by a builder, already encoded once by
// net/http, so it is written verbatim — encoding it again here would escape the
// attribute separators and produce a cookie no browser reads.
//
// An empty value writes nothing, which is the builders' refusal reaching the wire
// as "no cookie" rather than as a malformed header.
func addSetCookie(w http.ResponseWriter, header string) {
	if header == "" {
		return
	}
	w.Header().Add("Set-Cookie", header)
}

// validCookieName reports whether s is a cookie name net/http will serialise:
// at least one character, none of them a control, space, or separator.
func validCookieName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune("();:@?=,\"", r) {
			return false
		}
	}
	return true
}

// validCookieValue reports whether s is a cookie value net/http will serialise.
// The session id is hex, so this is a guard rather than a routine check.
func validCookieValue(s string) bool {
	for _, r := range s {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune(";\",\\", r) {
			return false
		}
	}
	return true
}
