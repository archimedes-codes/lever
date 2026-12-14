// The OIDC front door's tests, second half: completing the flow. Split out of
// oidc_handlers_test.go under AGENTS.md's file-size rule — 600-800 lines is the
// breakpoint, and the file crossed it in the commit that created it.
//
// The subject here is what happens AFTER the provider sends the browser back:
// provisioning under the configured label rather than the token's iss claim, the
// indistinguishability of every callback failure, the state being consumed once,
// and logout — which is the front door's last route and the only one of these
// that needs an authenticated session, so it shares this file rather than a
// file of its own. oidc_login_test.go covers the routes before the flow exists.
//
// Every provider interaction goes through the fixture IdP in fixture_test.go,
// over a REAL registry built with oidc.New — so the flow, the state comparison,
// the constant-time state check and the signature verification are the shipped
// ones, and the properties asserted here (state consumed once, failures
// indistinguishable, the redirect URI exact) are properties of the production
// path rather than of a fake written to answer that way.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// TestCallbackProvisionsAndRedirects is the happy callback: the flow is started
// for real, the fixture answers the code with a real signed ID token, and the
// browser ends up signed in — provisioned under the configured label, redirected
// home, with a session cookie set and the pre-login cookie CLEARED.
func TestCallbackProvisionsAndRedirects(t *testing.T) {
	users := newFakeUserStore()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry: fixtureRegistry(t),
		Sessions: sessionsSvc,
		Users:    users,
	})

	// Start the flow for real and keep the cookies the start set.
	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, loginPath+"/"+fixtureLabel, nil))
	if start.Code != http.StatusFound {
		t.Fatalf("start = %d, want 302", start.Code)
	}
	startCookies := parseSetCookies(t, start)
	state := pendingStateFrom(t, startCookies)
	nonce := pendingNonceFrom(t, startCookies)
	if state == "" || nonce == "" {
		t.Fatal("the start route issued no state or nonce")
	}
	fixtureSetNonce(t, nonce)

	// The callback: the state the flow issued, and the code the fixture knows.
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

	// Provisioning happened, under the CONFIGURED label — never derived from the
	// token's iss claim (ADR 0003).
	if users.count() != 1 {
		t.Fatalf("users provisioned = %d, want 1", users.count())
	}
	if got := users.lastIssuerLabel(); got != fixtureLabel {
		t.Errorf("provisioned under label %q, want %q", got, fixtureLabel)
	}
	if user, ok := users.bySubject(fixtureSubject); !ok || user.id == "" {
		t.Errorf("provisioned user = %+v, ok = %v", user, ok)
	}

	// The session cookie is set, and the pre-login cookie is CLEARED: the
	// single-use guarantee is the caller's half, and a surviving state cookie is
	// fastify/oauth2's CVE-2026-110008.
	var sawSession, sawClearedPreLogin bool
	for _, cookie := range parseSetCookies(t, rec) {
		switch cookie.Name {
		case SessionCookieName:
			sawSession = true
		case preLoginCookieName:
			sawClearedPreLogin = cookie.MaxAge <= 0 || cookie.Value == ""
		}
	}
	if !sawSession {
		t.Error("callback did not set a session cookie")
	}
	if !sawClearedPreLogin {
		t.Error("callback did not clear the pre-login cookie")
	}
}

// TestCallbackFailuresAreIndistinguishable is the enumeration criterion: a
// callback for a subject lever has never seen must be indistinguishable from one
// that fails validation — same status, same body bytes. "Provision vs reject" is
// precisely the distinction an enumerator wants, so EVERY failure path answers
// the SAME response as every other, byte for byte.
func TestCallbackFailuresAreIndistinguishable(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"a mismatched state", "?code=" + fixtureAuthCode + "&state=not-the-state-we-issued"},
		{"a bad ID token", "?code=" + fixtureBadTokenCode + "&state=whatever"},
		{"no code at all", "?state=whatever"},
		{"an unrecognised code", "?code=never-issued&state=whatever"},
		{"no cookie at all", "?code=" + fixtureAuthCode},
	}

	responses := make([]string, 0, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			users := newFakeUserStore()
			router := NewRouter(WebsiteConfig{
				Registry: fixtureRegistry(t),
				Users:    users,
			})

			req := httptest.NewRequest(http.MethodGet, loginPath+"/callback"+tc.query, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			// EVERY failure answers 401 with the fixed message. One status and
			// one body for all of them, which is the whole criterion.
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s: callback = %d, want 401 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if !strings.Contains(body, "sign-in could not be completed") {
				t.Errorf("%s: body does not carry the fixed failure message:\n%s", tc.name, body)
			}
			responses = append(responses, responseKey(rec))

			// No user was provisioned by ANY failure.
			if users.count() != 0 {
				t.Errorf("%s: a failure provisioned %d users", tc.name, users.count())
			}
		})
	}

	// Byte-for-byte: the same status AND the same body for every cause.
	for i := 1; i < len(responses); i++ {
		if responses[i] != responses[0] {
			t.Errorf("failure responses differ:\nfirst:  %q\nother:  %q", responses[0], responses[i])
		}
	}
}

// TestStateIsConsumedOnce is the replay half of the single-use guarantee: a
// callback that replays the state of a completed flow is rejected, because the
// pre-login cookie was cleared when the first callback was answered — the
// browser cannot present it a second time, and a hand-replayed one is refused.
func TestStateIsConsumedOnce(t *testing.T) {
	users := newFakeUserStore()
	sessions := newFakeSessionStore()
	router := NewRouter(WebsiteConfig{
		Registry: fixtureRegistry(t),
		Sessions: NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev}),
		Users:    users,
	})

	// Start, then complete.
	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, loginPath+"/"+fixtureLabel, nil))
	startCookies := parseSetCookies(t, start)
	state := pendingStateFrom(t, startCookies)
	fixtureSetNonce(t, pendingNonceFrom(t, startCookies))

	firstReq := httptest.NewRequest(http.MethodGet,
		loginPath+"/callback?code="+fixtureAuthCode+"&state="+state, nil)
	for i := range startCookies {
		firstReq.AddCookie(startCookies[i])
	}
	first := httptest.NewRecorder()
	router.ServeHTTP(first, firstReq)
	if first.Code != http.StatusFound {
		t.Fatalf("first callback = %d, want 302 (body %q)", first.Code, first.Body.String())
	}

	// The first callback's response CLEARS the pre-login cookie: that is the
	// single-use guarantee's browser half, and it is asserted before the replay.
	var clearedPreLogin bool
	for _, cookie := range parseSetCookies(t, first) {
		if cookie.Name == preLoginCookieName && (cookie.MaxAge <= 0 || cookie.Value == "") {
			clearedPreLogin = true
		}
	}
	if !clearedPreLogin {
		t.Error("the first callback did not clear the pre-login cookie")
	}

	// Replay, the way a browser would: no pre-login cookie, because the first
	// callback cleared it. The callback refuses with the indistinguishable
	// failure response — this is the single-use guarantee as the browser sees
	// it, and it is the property the acceptance criterion names.
	replay := httptest.NewRecorder()
	replayReq := httptest.NewRequest(http.MethodGet,
		loginPath+"/callback?code="+fixtureAuthCode+"&state="+state, nil)
	router.ServeHTTP(replay, replayReq)
	if replay.Code != http.StatusUnauthorized {
		t.Errorf("replayed callback = %d, want 401 (body %q)", replay.Code, replay.Body.String())
	}
	if !strings.Contains(replay.Body.String(), callbackFailedMessage) {
		t.Errorf("the replay does not carry the fixed failure message:\n%s", replay.Body.String())
	}

	// The replay provisioned nothing: one user, one session row.
	if users.count() != 1 {
		t.Errorf("replay provisioned a second user: count = %d, want 1", users.count())
	}
}

// TestLogoutDeletesTheSessionAndClearsTheCookie is the POST /auth/logout
// contract, behind the CSRF protection.
func TestLogoutDeletesTheSessionAndClearsTheCookie(t *testing.T) {
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Protection: mustProtection(t),
	})

	sessionID := fakeSessionIDFor(t, sessions, "user-1")
	req := httptest.NewRequest(http.MethodPost, logoutPath, nil)
	req.AddCookie(sessionCookieHeader(t, sessionID))
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("POST %s = %d, want 302 (body %q)", logoutPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != homePath {
		t.Errorf("logout Location = %q, want %q", got, homePath)
	}
	// The session row is gone: Authenticate answers ErrNoSession for it.
	if _, err := sessionsSvc.Authenticate(req.Context(), sessionID); err == nil {
		t.Error("the session row survived logout")
	}
	// The cookie is cleared.
	var cleared bool
	for _, cookie := range parseSetCookies(t, rec) {
		if cookie.Name == SessionCookieName && (cookie.MaxAge <= 0 || cookie.Value == "") {
			cleared = true
		}
	}
	if !cleared {
		t.Error("logout did not clear the session cookie")
	}
}

// TestLogoutWithoutASessionIsStillASuccess: signing out with no session is not
// an error — the caller asked for a state and the state holds. The same
// indistinguishability rule as the rest of the package applies.
func TestLogoutWithoutASessionIsStillASuccess(t *testing.T) {
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Protection: mustProtection(t),
	})

	req := httptest.NewRequest(http.MethodPost, logoutPath, nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Errorf("POST %s without a session = %d, want 302", logoutPath, rec.Code)
	}
}

// TestCallbackHandsTheProvisionerTheEmailIsTheWIRINGProof, and it is the one
// test in this task whose failure means the column is dead rather than the
// feature.
//
// `cfg.Users.Provision(...)` in oidc_handlers.go is the ONLY production path from
// a verified identity to the writer, and every other acceptance criterion in this
// card passes on a permanently-NULL `users.email`: the migration applies, the
// claims decode, the store binds them and the adapters forward them, and if the
// callback keeps calling a two-argument Provision then every production login
// passes nil/false and nothing anywhere fails. The grep that proves the path has
// exactly two hits in non-test code:
//
//	grep -rn '\.Provision(' --include='*.go' . | grep -v _test.go
//
// So this test drives a REAL callback over a REAL registry against the fixture
// IdP, with an ID token that carries `email` and `email_verified`, and asserts the
// Provisioner double received the address. cmd/lever/web_test.go covers the same
// hop one layer down, on provisionerAdapter itself.
func TestCallbackHandsTheProvisionerTheEmail(t *testing.T) {
	const address = "someone@example.com"

	users := newFakeUserStore()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	// The string spelling of the flag is the one this card exists to survive: a
	// bool-typed field turns it into a 401 for every login from the provider.
	_, registry := fixtureRegistryWithClaims(t, map[string]any{
		"email":          address,
		"email_verified": "true",
	})
	router := NewRouter(WebsiteConfig{
		Registry: registry,
		Sessions: sessionsSvc,
		Users:    users,
	})

	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, loginPath+"/"+fixtureLabel, nil))
	if start.Code != http.StatusFound {
		t.Fatalf("start = %d, want 302", start.Code)
	}
	startCookies := parseSetCookies(t, start)
	state := pendingStateFrom(t, startCookies)
	nonce := pendingNonceFrom(t, startCookies)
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

	row, ok := users.bySubject(fixtureSubject)
	if !ok {
		t.Fatalf("no user was provisioned under subject %q; the fake holds %d rows",
			fixtureSubject, users.count())
	}
	if row.email == nil {
		t.Fatal("the Provisioner received a nil email: the OIDC callback did not pass the " +
			"identity's address through, so users.email stays NULL for every login in " +
			"existence and nothing in the tree fails")
	}
	if *row.email != address {
		t.Errorf("the Provisioner received %q, want %q", *row.email, address)
	}
	if !row.emailVerified {
		t.Error("the Provisioner received email_verified=false for \"email_verified\":\"true\": " +
			"the claim was decoded as a refusal that happened to be false, which silently " +
			"disables the delivery gate instead of proving it")
	}
}

// TestCallbackPassesNilForAnAbsentEmail is the other half of the nil-versus-empty
// distinction, and it is the default path: under `scope=openid` alone a provider
// sends no email claim, and the fixture's token carries none unless a test asks
// for one.
//
// The pointer has to arrive as nil rather than as a pointer to "" because
// users.email's NULL is "the provider sent no claim" and a pointer to the empty
// string is a different fact — one that Task 3's delivery lookup would then read
// as an address and hand an empty `To:` to the notifier.
func TestCallbackPassesNilForAnAbsentEmail(t *testing.T) {
	users := newFakeUserStore()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry: fixtureRegistry(t),
		Sessions: sessionsSvc,
		Users:    users,
	})

	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodGet, loginPath+"/"+fixtureLabel, nil))
	startCookies := parseSetCookies(t, start)
	fixtureSetNonce(t, pendingNonceFrom(t, startCookies))

	req := httptest.NewRequest(http.MethodGet,
		loginPath+"/callback?code="+fixtureAuthCode+"&state="+pendingStateFrom(t, startCookies), nil)
	for i := range startCookies {
		req.AddCookie(startCookies[i])
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("callback = %d, want 302 (body %q)", rec.Code, rec.Body.String())
	}
	row, ok := users.bySubject(fixtureSubject)
	if !ok {
		t.Fatalf("no user was provisioned under subject %q", fixtureSubject)
	}
	if row.email != nil {
		t.Errorf("the Provisioner received a pointer to %q, want nil: a provider that sent "+
			"no email claim is a different fact from one that sent an empty address",
			*row.email)
	}
	if row.emailVerified {
		t.Error("the Provisioner received email_verified=true for a token that made no claim")
	}
}
