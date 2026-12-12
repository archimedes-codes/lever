// The cookie attribute set as the FRONT DOOR's own routes write it.
//
// WHY THIS FILE EXISTS BESIDE oidc_handlers_test.go: the hardened builder is
// asserted in isolation there (TestCookieAttributes in middleware_test.go), but a
// builder nobody calls on a production path proves nothing about the cookie a
// browser actually receives. Every production write of a session or pre-login
// cookie is in this package's handlers, so every assertion below reads the
// RESPONSE a handler wrote — the raw Set-Cookie value out of an httptest recorder
// — and never the builder in isolation.
//
// THE CASE THIS FILE WAS WRITTEN FOR. The callback built its cookie by hand with
// Secure: r.TLS != nil, which is nil behind the TLS-terminating reverse proxy
// lever contemplates: the session credential then goes out WITHOUT Secure on an
// https deployment, and the __Host- prefix ASVS v4 V3.4.4 requires is never
// emitted at all. The configured base URL is the source of truth for Secure, so
// these tests drive the handler with an https base URL and a request that carries
// no TLS at all — the shape of a request as the proxy hands it to lever.
package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

const (
	// cookieTestDevBaseURL is the dev deployment's base URL: plaintext, so the
	// Secure attribute must be absent and the __Host- prefix must NOT be used.
	cookieTestDevBaseURL = "http://127.0.0.1:1"
	// cookieTestProdBaseURL is the https deployment's base URL.
	cookieTestProdBaseURL = "https://lever.example.com"
	// cookieTestSubSecondTTL is a positive TTL that TRUNCATES to zero seconds.
	// It is the case the whole defect turned on: http.Cookie.String() omits
	// Max-Age when Max-Age is zero, which silently turns a bounded cookie into a
	// browser-session cookie while the database row outlives it.
	cookieTestSubSecondTTL = 500 * time.Millisecond
)

// cookieFixture drives the front door far enough to produce a REAL callback
// response: the flow is started for real against the fixture IdP and the
// callback is then completed with the state and code the fixture knows.
type cookieFixture struct {
	rec     *httptest.ResponseRecorder
	request *http.Request
	cookies []*http.Cookie
	session string
}

// runCookieLogin starts a flow and completes the callback over it, returning the
// callback's own response. The session service is the one the assertions are
// about: its BaseURL is what must decide Secure, and its TTL is what must
// decide Max-Age.
func runCookieLogin(t *testing.T, router http.Handler) cookieFixture {
	t.Helper()

	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, loginPath+"/"+fixtureLabel, nil))
	if start.Code != http.StatusFound {
		t.Fatalf("start = %d, want 302 (body %q)", start.Code, start.Body.String())
	}
	startCookies := parseSetCookies(t, start)
	state := pendingStateFrom(t, startCookies)
	nonce := pendingNonceFrom(t, startCookies)
	if state == "" || nonce == "" {
		t.Fatal("the start route issued no state or nonce")
	}
	fixtureSetNonce(t, nonce)

	req := httptest.NewRequest(http.MethodGet,
		loginPath+"/callback?code="+fixtureAuthCode+"&state="+state, nil)
	for i := range startCookies {
		req.AddCookie(startCookies[i])
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("callback = %d, want 302 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != homePath {
		t.Errorf("callback Location = %q, want %q", got, homePath)
	}

	// The id the browser was handed is read out of the response rather than
	// re-minted, so every assertion below is about the cookie the handler wrote.
	fx := cookieFixture{rec: rec, request: req, cookies: parseSetCookies(t, rec)}
	for _, cookie := range fx.cookies {
		if cookie.Name == hostCookiePrefix+SessionCookieName || cookie.Name == SessionCookieName {
			fx.session = cookie.Value
		}
	}
	if fx.session == "" {
		t.Fatal("the callback set no session cookie under either name")
	}
	if !validSessionID(fx.session) {
		t.Fatalf("the session cookie's value %q is not a session id this service mints", fx.session)
	}
	return fx
}

// newCookieLoginRouter builds a router over a REAL session service and the
// fixture IdP, with the base URL and TTL under test.
func newCookieLoginRouter(t *testing.T, baseURL string, ttl time.Duration, env string) (*SessionService, http.Handler) {
	t.Helper()
	sessions := NewSessionService(newFakeSessionStore(), SessionConfig{
		TTL:     ttl,
		BaseURL: baseURL,
		Env:     env,
	})
	if sessions == nil {
		t.Fatal("NewSessionService refused a valid config")
	}
	return sessions, NewRouter(WebsiteConfig{
		Registry: fixtureRegistry(t),
		Sessions: sessions,
		Users:    newFakeUserStore(),
		Devices:  newFakeDeviceLister("user-1"),
	})
}

// rawSetCookie finds the raw Set-Cookie value for one cookie name in a response.
//
// It reads rec.Header() rather than Result().Cookies() on purpose: the parsed
// form cannot distinguish a missing Max-Age from a zero one, and the
// sub-second-TTL case is exactly that distinction.
func rawSetCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) string {
	t.Helper()
	for _, header := range rec.Header().Values("Set-Cookie") {
		cookie := strings.TrimSpace(strings.Split(header, ";")[0])
		if cookieName, _, ok := strings.Cut(cookie, "="); ok && cookieName == name {
			return header
		}
	}
	t.Fatalf("no Set-Cookie for %q among %v", name, rec.Header().Values("Set-Cookie"))
	return ""
}

// cookieNames returns the names of every cookie a response sets, in order.
func cookieNames(rec *httptest.ResponseRecorder) []string {
	names := make([]string, 0, len(rec.Header().Values("Set-Cookie")))
	for _, header := range rec.Header().Values("Set-Cookie") {
		if name, _, ok := strings.Cut(strings.TrimSpace(strings.Split(header, ";")[0]), "="); ok {
			names = append(names, name)
		}
	}
	return names
}

// assertHardenedCookie is the load-bearing attribute set, read off a response
// rather than off the builder: Path=/, SameSite=Lax, HttpOnly, no Domain, and
// the Secure/__Host- pair tied to the base URL's scheme.
func assertHardenedCookie(t *testing.T, header, wantName string) {
	t.Helper()

	if !strings.HasPrefix(header, wantName+"=") {
		t.Errorf("Set-Cookie = %q, want it to start with %q", header, wantName)
	}
	assertCookieAttr(t, header, "Path", "/")
	assertCookieAttr(t, header, "SameSite", "Lax")
	assertCookieFlag(t, header, "HttpOnly")

	if _, ok := cookieAttr(header, "Domain"); ok {
		t.Errorf("Set-Cookie = %q, want no Domain attribute: a domain cookie is shared with sibling subdomains", header)
	}
	// Never Strict: the OIDC callback is a cross-site top-level GET, and Strict
	// would drop the cookie on the way in and break login.
	if sameSite, _ := cookieAttr(header, "SameSite"); strings.EqualFold(sameSite, "Strict") {
		t.Errorf("SameSite = %q, want Lax: Strict breaks login", sameSite)
	}
}

// TestCallbackSessionCookieCarriesTheHardenedAttributesOverHTTPS is the test the
// defect needed: the CALLBACK's own response, driven with an https base URL and
// a request that carries no TLS — the shape a TLS-terminating proxy hands lever.
//
// r.TLS is nil here and must stay irrelevant: Secure comes from the configured
// base URL, so the credential is never written without the attribute on an https
// deployment, and the __Host- prefix ASVS v4 V3.4.4 requires is emitted with it.
func TestCallbackSessionCookieCarriesTheHardenedAttributesOverHTTPS(t *testing.T) {
	_, router := newCookieLoginRouter(t, cookieTestProdBaseURL, time.Hour, config.EnvProd)

	fx := runCookieLogin(t, router)

	// The request the callback was served on carried no TLS: Secure must not be
	// derived from it.
	if fx.request.TLS != nil {
		t.Fatal("the test request carries TLS; this case is about a proxy-terminated https deployment")
	}

	name := hostCookiePrefix + SessionCookieName
	header := rawSetCookie(t, fx.rec, name)
	assertHardenedCookie(t, header, name)

	if !hasCookieAttr(header, "Secure") {
		t.Errorf("Set-Cookie = %q, want Secure: LEVER_BASE_URL is https, and behind a TLS-terminating proxy r.TLS is nil on every request", header)
	}
	if strings.Contains(strings.ToLower(header), "expires=") {
		t.Errorf("Set-Cookie = %q, want Max-Age only: a browser's wall clock must never decide a credential's lifetime", header)
	}
	assertCookieAttr(t, header, "Max-Age", "3600")

	// And the session cookie is written ONCE: two Set-Cookie headers for one
	// credential are two cookies for the browser to keep, and the dev-named one
	// would be the one an https deployment leaves lying about.
	if names := cookieNames(fx.rec); countOf(names, hostCookiePrefix+SessionCookieName) != 1 || countOf(names, SessionCookieName) != 0 {
		t.Errorf("the callback set the session cookie as %v, want exactly one %q", names, hostCookiePrefix+SessionCookieName)
	}
}

// TestCallbackSessionCookieOverDevHTTPHasNoSecureAndNoHostPrefix is the other
// branch, and the reason it is a branch: a __Host- cookie is rejected outright
// over plaintext, so the dev path has to use the unprefixed name or login would
// appear to hang on a local server.
func TestCallbackSessionCookieOverDevHTTPHasNoSecureAndNoHostPrefix(t *testing.T) {
	_, router := newCookieLoginRouter(t, cookieTestDevBaseURL, time.Hour, config.EnvDev)

	fx := runCookieLogin(t, router)

	name := SessionCookieName
	header := rawSetCookie(t, fx.rec, name)
	assertHardenedCookie(t, header, name)

	if hasCookieAttr(header, "Secure") {
		t.Errorf("Set-Cookie = %q, want no Secure over plaintext http: the browser would drop the cookie and login would appear to hang", header)
	}
	if strings.HasPrefix(header, hostCookiePrefix) {
		t.Errorf("Set-Cookie = %q, want the unprefixed name: a __Host- cookie is rejected outright over plaintext", header)
	}
	assertCookieAttr(t, header, "Max-Age", "3600")
}

// TestCallbackSessionCookieCarriesAPositiveMaxAgeAtEveryTTL is the zero-Max-Age
// half of the defect. http.Cookie.String() OMITS Max-Age when it is zero, so a
// TTL that truncates to zero seconds produces a cookie with no lifetime at all —
// a browser-session cookie whose row outlives it in the database.
//
// The default TTL is config's own default (24h) and is asserted to land on 86400;
// the sub-second TTL is the case that used to fall off the wire entirely.
func TestCallbackSessionCookieCarriesAPositiveMaxAgeAtEveryTTL(t *testing.T) {
	cases := []struct {
		name string
		ttl  time.Duration
		want string
	}{
		{"the default TTL is a whole day", 24 * time.Hour, "86400"},
		{"an hour is an hour", time.Hour, "3600"},
		{"a minute is 60 seconds", time.Minute, "60"},
		// A sub-second TTL truncates to zero whole seconds, and a zero Max-Age
		// would be dropped by net/http and read as "delete this cookie": the floor
		// is one second, which is still a bounded cookie.
		{"a sub-second TTL still carries a Max-Age", cookieTestSubSecondTTL, "1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, router := newCookieLoginRouter(t, cookieTestProdBaseURL, tc.ttl, config.EnvProd)
			fx := runCookieLogin(t, router)

			header := rawSetCookie(t, fx.rec, hostCookiePrefix+SessionCookieName)
			got, ok := cookieAttr(header, "Max-Age")
			if !ok {
				t.Fatalf("Set-Cookie = %q, want a Max-Age attribute: a cookie with no Max-Age is a browser-session cookie whose row outlives it", header)
			}
			if got != tc.want {
				t.Errorf("Max-Age = %q, want %q", got, tc.want)
			}
			if strings.HasPrefix(header, hostCookiePrefix+SessionCookieName+"=;") {
				t.Errorf("Set-Cookie = %q, want a value: the cookie carries the plaintext id", header)
			}
		})
	}
}

// TestCallbackClearsThePreLoginCookieWithTheHardenedAttributes is the second
// cookie on the callback's response: the single-use guarantee's browser half.
// It is cleared, so the attribute set that matters is the one that makes a
// browser REPLACE the cookie the start set — Secure, Path and SameSite all have
// to agree with it or the clear is dropped and the state cookie survives.
func TestCallbackClearsThePreLoginCookieWithTheHardenedAttributes(t *testing.T) {
	t.Run("over https", func(t *testing.T) {
		_, router := newCookieLoginRouter(t, cookieTestProdBaseURL, time.Hour, config.EnvProd)
		fx := runCookieLogin(t, router)

		header := rawSetCookie(t, fx.rec, preLoginCookieName)
		assertHardenedCookie(t, header, preLoginCookieName)
		if !hasCookieAttr(header, "Secure") {
			t.Errorf("Set-Cookie = %q, want Secure: the pre-login credential derives it from the configured base URL too", header)
		}
		assertClearedCookie(t, header)
	})

	t.Run("over dev http", func(t *testing.T) {
		_, router := newCookieLoginRouter(t, cookieTestDevBaseURL, time.Hour, config.EnvDev)
		fx := runCookieLogin(t, router)

		header := rawSetCookie(t, fx.rec, preLoginCookieName)
		assertHardenedCookie(t, header, preLoginCookieName)
		if hasCookieAttr(header, "Secure") {
			t.Errorf("Set-Cookie = %q, want no Secure over plaintext http", header)
		}
		assertClearedCookie(t, header)
	})
}

// TestStartSetsThePreLoginCookieWithTheHardenedAttributes: the start route writes
// the pre-login credential, and it reads Secure from the configured base URL for
// the same reason the callback does.
func TestStartSetsThePreLoginCookieWithTheHardenedAttributes(t *testing.T) {
	cases := []struct {
		name       string
		baseURL    string
		env        string
		wantSecure bool
	}{
		{name: "over https", baseURL: cookieTestProdBaseURL, env: config.EnvProd, wantSecure: true},
		{name: "over dev http", baseURL: cookieTestDevBaseURL, env: config.EnvDev, wantSecure: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, router := newCookieLoginRouter(t, tc.baseURL, time.Hour, tc.env)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginPath+"/"+fixtureLabel, nil))
			if rec.Code != http.StatusFound {
				t.Fatalf("start = %d, want 302 (body %q)", rec.Code, rec.Body.String())
			}

			header := rawSetCookie(t, rec, preLoginCookieName)
			assertHardenedCookie(t, header, preLoginCookieName)
			if got := hasCookieAttr(header, "Secure"); got != tc.wantSecure {
				t.Errorf("Secure present = %v, want %v (Set-Cookie = %q)", got, tc.wantSecure, header)
			}
			// SHORT, and always present: a login attempt that is never completed
			// must not leave a credential lying about for a session's lifetime.
			maxAge, ok := cookieAttr(header, "Max-Age")
			if !ok {
				t.Fatalf("Set-Cookie = %q, want a Max-Age", header)
			}
			if seconds := parseCookieMaxAge(t, maxAge); seconds <= 0 || seconds > 600 {
				t.Errorf("Max-Age = %d, want a short positive window (pre-loginTTL is %d)", seconds, preLoginTTL)
			}
			assertCookieAttr(t, header, "Max-Age", strconv.Itoa(preLoginTTL))
		})
	}
}

// TestLogoutClearsTheNameTheSessionCookieWasSetUnder is the functional half of
// the defect: over https the session cookie's name is __Host-lever_session, and a
// clear that names lever_session leaves the browser holding the live credential.
// The user would still be signed in after signing out.
func TestLogoutClearsTheNameTheSessionCookieWasSetUnder(t *testing.T) {
	cases := []struct {
		name       string
		baseURL    string
		env        string
		wantSecure bool
	}{
		{name: "over https", baseURL: cookieTestProdBaseURL, env: config.EnvProd, wantSecure: true},
		{name: "over dev http", baseURL: cookieTestDevBaseURL, env: config.EnvDev, wantSecure: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sessions, _ := newCookieLoginRouter(t, tc.baseURL, time.Hour, tc.env)
			// Built fresh rather than reused from the helper: logout is behind the
			// CSRF protection, which this router mounts.
			router := NewRouter(WebsiteConfig{
				Registry:   fixtureRegistry(t),
				Sessions:   sessions,
				Users:      newFakeUserStore(),
				Devices:    newFakeDeviceLister("user-1"),
				Protection: mustProtection(t),
			})

			// Sign in through the real front door, so the cookie under test is
			// the one a browser would hold, and drive logout with the same cookie.
			fx := runCookieLogin(t, router)

			req := httptest.NewRequest(http.MethodPost, logoutPath, nil)
			for _, cookie := range fx.cookies {
				req.AddCookie(cookie)
			}
			req.Header.Set("Origin", tc.baseURL)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusFound {
				t.Fatalf("POST %s = %d, want 302 (body %q)", logoutPath, rec.Code, rec.Body.String())
			}
			// The row is gone either way; what matters here is the COOKIE.
			if _, err := sessions.Authenticate(req.Context(), fx.session); !errors.Is(err, ErrNoSession) {
				t.Errorf("the session row survived logout: Authenticate answered %v, want ErrNoSession", err)
			}

			// The name the callback set the session cookie under is cleared, with
			// the same attribute set — over https that name is __Host-lever_session,
			// and a clear naming lever_session leaves the browser holding a live
			// credential after it asked to be signed out.
			set := cookieNameSet(cookieNames(fx.rec), SessionCookieName)
			if len(set) == 0 {
				t.Fatal("the callback set no session cookie, so there is nothing for logout to clear")
			}
			cleared := cookieNameSet(cookieNames(rec), SessionCookieName)
			for _, name := range set {
				header := rawSetCookie(t, rec, name)
				assertClearedCookie(t, header)
				assertHardenedCookie(t, header, name)
				if got := hasCookieAttr(header, "Secure"); got != tc.wantSecure {
					t.Errorf("Set-Cookie = %q, Secure present = %v, want %v: the clear is built from the same base URL as the set", header, got, tc.wantSecure)
				}
			}
			// Every name the credential could be under is cleared, including the
			// one this deployment does not currently write: a browser that held the
			// dev cookie before the deployment moved behind TLS still holds it.
			for _, name := range bothSessionCookieNames() {
				header := rawSetCookie(t, rec, name)
				assertClearedCookie(t, header)
				if !contains(cleared, name) {
					t.Errorf("logout cleared %v, want %q expired too", cleared, name)
				}
			}
		})
	}
}

// TestSessionCookieRoundTripsInBothModes is the round trip the two names exist
// for: a cookie written by the front door is a cookie the middleware reads, over
// dev http and over https alike. middleware.go reads both names for exactly this
// reason — a browser that held a dev cookie must not be signed out at the cutover
// — and this is the test that proves the write side agrees with the read side.
func TestSessionCookieRoundTripsInBothModes(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		env     string
	}{
		{name: "dev http", baseURL: cookieTestDevBaseURL, env: config.EnvDev},
		{name: "https", baseURL: cookieTestProdBaseURL, env: config.EnvProd},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, router := newCookieLoginRouter(t, tc.baseURL, time.Hour, tc.env)
			fx := runCookieLogin(t, router)

			// The browser replays exactly what the callback handed it.
			req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
			for _, cookie := range fx.cookies {
				if cookie.Name == SessionCookieName || cookie.Name == hostCookiePrefix+SessionCookieName {
					req.AddCookie(cookie)
				}
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s with the cookie the callback set = %d, want 200 (body %q)",
					devicesPath, rec.Code, rec.Body.String())
			}
		})
	}
}

// ---- helpers ---------------------------------------------------------------

// assertClearedCookie asserts a cookie was expired rather than merely rewritten:
// a non-positive Max-Age, or an Expires date, because a Set-Cookie with no
// lifetime attribute at all does not clear anything.
func assertClearedCookie(t *testing.T, header string) {
	t.Helper()
	if maxAge, ok := cookieAttr(header, "Max-Age"); ok {
		if seconds := parseCookieMaxAge(t, maxAge); seconds > 0 {
			t.Errorf("Set-Cookie = %q, want an expired cookie: Max-Age = %d is a live window", header, seconds)
		}
		return
	}
	if _, ok := cookieAttr(header, "Expires"); !ok {
		t.Errorf("Set-Cookie = %q, want Max-Age=-1 or an Expires date in the past: a Set-Cookie with no lifetime attribute does not clear anything", header)
	}
}

// parseCookieMaxAge reads a Max-Age value, failing the test on a non-numeric one.
func parseCookieMaxAge(t *testing.T, value string) int {
	t.Helper()
	seconds, err := strconv.Atoi(value)
	if err != nil {
		t.Fatalf("Max-Age = %q, want a number of seconds", value)
	}
	return seconds
}

// cookieNameSet reduces the session-cookie names in a response to the set of
// names that carry a session credential, prefixed or not.
func cookieNameSet(names []string, sessionName string) []string {
	found := make([]string, 0, 2)
	for _, name := range names {
		if name == sessionName || name == hostCookiePrefix+sessionName {
			found = append(found, name)
		}
	}
	return found
}

// countOf counts how many times name appears in names.
func countOf(names []string, name string) int {
	count := 0
	for _, candidate := range names {
		if candidate == name {
			count++
		}
	}
	return count
}

// bothSessionCookieNames returns the two names a session credential can live
// under, the way middleware.go's sessionCookie reads them.
func bothSessionCookieNames() []string {
	return []string{hostCookiePrefix + SessionCookieName, SessionCookieName}
}

// contains reports whether names holds name.
func contains(names []string, name string) bool {
	for _, candidate := range names {
		if candidate == name {
			return true
		}
	}
	return false
}
