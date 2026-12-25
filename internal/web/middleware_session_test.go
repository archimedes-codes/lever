// The HTTP half of the human session: the RequireHumanSession middleware and the
// 401-versus-503 split it exists to hold, plus the HumanFrom context lookup the
// middleware is the only writer of. Split out of middleware_test.go under
// AGENTS.md's file-size rule — 600-800 lines is the breakpoint, and the file
// crossed it in the commit that created it.
//
// The cookie's attributes are a different subject and live in
// session_cookie_test.go; the cross-origin defence this middleware does NOT
// implement lives in middleware_xorigin_test.go; the service-level tests under
// the middleware live in session_test.go, over the fake in
// session_fake_store_test.go.
package web

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// the no-leak tests read. A nil logger would mean slog.Default, which writes to
// stderr and is why the tests supply one.
func newTestMiddleware(t *testing.T) (*SessionService, *fakeSessionStore, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fake := newFakeSessionStore()
	return NewSessionService(fake, SessionConfig{TTL: time.Hour}, WithLogger(logger)), fake, &logs
}

// serve runs req through middleware wrapping next and returns the recorder.
func serve(t *testing.T, mw func(http.Handler) http.Handler, req *http.Request, next http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	mw(next).ServeHTTP(rec, req)
	return rec
}

// okHandler answers 200 so a test can tell "the middleware let it through" from
// "the middleware answered".
func okHandler(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

// TestBrowserPageNavigationRedirectsToLogin pins the browser-navigation answer:
// a real redirect that a browser follows to the login page, rather than a 401
// with a Location header that browsers do not act on.
func TestBrowserPageNavigationRedirectsToLogin(t *testing.T) {
	svc, _, _ := newTestMiddleware(t)

	for _, accept := range []string{
		"text/html",
		"application/json, text/html;q=0.9",
		"application/xhtml+xml",
	} {
		req := httptest.NewRequest(http.MethodGet, "/account", nil)
		req.Header.Set("Accept", accept)
		rec := serve(t, RequireHumanSession(svc, "/login"), req, http.HandlerFunc(okHandler))

		if rec.Code != http.StatusFound {
			t.Errorf("Accept %q: status = %d, want 302 Found so the browser follows the redirect", accept, rec.Code)
		}
		if got := rec.Header().Get("Location"); got != "/login" {
			t.Errorf("Accept %q: Location = %q, want /login", accept, got)
		}
	}
}

// TestZeroQualityHTMLDoesNotRedirect pins RFC 9110's q=0 exclusion: an API
// client that explicitly rejects HTML must retain the existing 401 response,
// even when another accepted media range is present.
func TestZeroQualityHTMLDoesNotRedirect(t *testing.T) {
	svc, _, _ := newTestMiddleware(t)

	for _, accept := range []string{
		"application/json, text/html;q=0",
		"text/html;q=0.0, application/json",
		"application/xhtml+xml;q=0",
		"text/html;q=invalid",
	} {
		req := httptest.NewRequest(http.MethodGet, "/account", nil)
		req.Header.Set("Accept", accept)
		rec := serve(t, RequireHumanSession(svc, "/login"), req, http.HandlerFunc(okHandler))

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Accept %q: status = %d, want 401", accept, rec.Code)
		}
		if got := rec.Header().Get("Location"); got != "/login" {
			t.Errorf("Accept %q: Location = %q, want /login", accept, got)
		}
	}
}

// TestNoCookieIs401WithARedirect pins the non-browser API answer: a 401 and a
// Location pointing at the login page. This contract is intentionally separate
// from browser page navigation, which must use a real redirect.
func TestNoCookieIs401WithARedirect(t *testing.T) {
	svc, _, _ := newTestMiddleware(t)

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req.Header.Set("Accept", "*/*")
	rec := serve(t, RequireHumanSession(svc, "/login"), req, http.HandlerFunc(okHandler))

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/login" {
		t.Errorf("Location = %q, want /login", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("Content-Type = %q, want text/html: this package answers HTML, not JSON (ADR 0003)", got)
	}
}

// TestUnknownCookieIs401 is the forged-or-stale-cookie answer, and it is the
// SAME response as a missing cookie: a browser must not be able to tell "lever
// does not know this id" from "lever saw no id at all".
func TestUnknownCookieIs401(t *testing.T) {
	svc, _, _ := newTestMiddleware(t)

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: strings.Repeat("89", sessionIDBytes)})
	rec := serve(t, RequireHumanSession(svc, "/login"), req, http.HandlerFunc(okHandler))

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/login" {
		t.Errorf("Location = %q, want /login", got)
	}
}

// TestExpiredCookieIs401IsTheSameAsAnUnknownOne closes the loop through HTTP:
// the indistinguishability the service promises is the indistinguishability the
// browser sees, so a session-id guesser learns nothing from the status.
func TestExpiredCookieIs401IsTheSameAsAnUnknownOne(t *testing.T) {
	svc, fake, _ := newTestMiddleware(t)

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if err := fake.InsertSession(t.Context(), id, "user-1", time.Now().Add(-time.Nanosecond)); err != nil {
		t.Fatalf("InsertSession() returned an unexpected error: %v", err)
	}

	expired := httptest.NewRequest(http.MethodGet, "/account", nil)
	expired.AddCookie(&http.Cookie{Name: SessionCookieName, Value: id})
	unknown := httptest.NewRequest(http.MethodGet, "/account", nil)
	unknown.AddCookie(&http.Cookie{Name: SessionCookieName, Value: strings.Repeat("ab", sessionIDBytes)})

	mw := RequireHumanSession(svc, "/login")
	expiredRec := serve(t, mw, expired, http.HandlerFunc(okHandler))
	unknownRec := serve(t, mw, unknown, http.HandlerFunc(okHandler))

	if expiredRec.Code != http.StatusUnauthorized || unknownRec.Code != http.StatusUnauthorized {
		t.Errorf("statuses = %d and %d, want 401 and 401", expiredRec.Code, unknownRec.Code)
	}
	if expiredRec.Body.String() != unknownRec.Body.String() {
		t.Errorf("an expired session and an unknown one answered differently:\n%s\nvs\n%s", expiredRec.Body, unknownRec.Body)
	}
	if expiredRec.Header().Get("Location") != unknownRec.Header().Get("Location") {
		t.Error("an expired session and an unknown one redirected somewhere different")
	}
}

// TestValidCookieReachesTheHandlerWithAHuman is the signed-in path, and the
// Human it puts on the context is what a handler reads with HumanFrom.
func TestValidCookieReachesTheHandlerWithAHuman(t *testing.T) {
	svc, _, _ := newTestMiddleware(t)

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}

	var (
		gotHuman  Human
		gotSawIt  bool
		reachedOK bool
	)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHuman, gotSawIt = HumanFrom(r.Context())
		reachedOK = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: id})
	rec := serve(t, RequireHumanSession(svc, "/login"), req, next)

	if !reachedOK {
		t.Fatal("the next handler was never reached")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if !gotSawIt {
		t.Fatal("HumanFrom found no Human in the request context, want one injected")
	}
	if gotHuman.ID != "user-1" {
		t.Errorf("Human.ID = %q, want user-1", gotHuman.ID)
	}
	// Identity only: the session id the cookie carried is deliberately NOT on the
	// Human, so a handler cannot log it by accident.
	if gotHuman != (Human{ID: "user-1"}) {
		t.Errorf("Human = %+v, want Human{ID: user-1} and nothing else", gotHuman)
	}
}

// TestNilStoreIs503Not401 is the taxonomy test the task calls out by name: a
// deployment with no database configured must not tell a signed-in human "you
// are not signed in", because the handler is real and the collaborator is
// missing. Those are different facts.
func TestNilStoreIs503Not401(t *testing.T) {
	unconfigured := NewSessionService(nil, SessionConfig{TTL: time.Hour})

	// The no-cookie case is checked too: a 503 must win even when the request
	// carries nothing at all, because "lever cannot check" is decided before
	// "you have no credential" is.
	noCookie := httptest.NewRequest(http.MethodGet, "/account", nil)
	noCookieRec := serve(t, RequireHumanSession(unconfigured, "/login"), noCookie, http.HandlerFunc(okHandler))
	if noCookieRec.Code != http.StatusServiceUnavailable {
		t.Errorf("status with no cookie = %d, want 503", noCookieRec.Code)
	}
	if loc := noCookieRec.Header().Get("Location"); loc != "" {
		t.Errorf("Location = %q, want none: a 503 is not a redirect to login", loc)
	}

	// And with a cookie that would authenticate if there were anything to
	// authenticate against.
	id, err := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour}).SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: id})
	rec := serve(t, RequireHumanSession(unconfigured, "/login"), req, http.HandlerFunc(okHandler))

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 (never 401)", rec.Code)
	}
	if rec.Code == http.StatusUnauthorized {
		t.Error("a nil SessionStore answered 401; the 503/401 split is wrong")
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Errorf("Location = %q, want none", loc)
	}
}

// TestStoreFailureIs503Not401 is the same split one layer in: the store is
// configured but the check could not be performed, which is "lever cannot
// check", not "you are not signed in".
func TestStoreFailureIs503Not401(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc := NewSessionService(&failingSessionStore{}, SessionConfig{TTL: time.Hour}, WithLogger(logger))

	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: strings.Repeat("cd", sessionIDBytes)})
	rec := serve(t, RequireHumanSession(svc, "/login"), req, http.HandlerFunc(okHandler))

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Errorf("Location = %q, want none: a store failure is not a login redirect", loc)
	}
}

// TestSessionServiceNeverLogsACredentialThroughHTTP is the same no-leak property
// as the service's, driven through the middleware: an authenticated request, an
// unauthenticated one, an expired one and a refused-in-prod one, all with the
// logger at Debug.
func TestSessionServiceNeverLogsACredentialThroughHTTP(t *testing.T) {
	svc, fake, logs := newTestMiddleware(t)

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if err := fake.InsertSession(t.Context(), id, "user-1", time.Now().Add(-time.Nanosecond)); err != nil {
		t.Fatalf("InsertSession() returned an unexpected error: %v", err)
	}

	mw := RequireHumanSession(svc, "/login")
	for _, tc := range []struct {
		name  string
		value string
	}{
		{name: "valid", value: id},
		{name: "expired", value: strings.Repeat("ef", sessionIDBytes)},
		{name: "unknown", value: strings.Repeat("01", sessionIDBytes)},
		{name: "empty", value: ""},
	} {
		req := httptest.NewRequest(http.MethodGet, "/account", nil)
		if tc.value != "" {
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tc.value})
		}
		serve(t, mw, req, http.HandlerFunc(okHandler))
	}

	recorded := logs.String()
	if recorded == "" {
		t.Fatal("the middleware wrote no log records at all; this test would pass vacuously")
	}
	if strings.Contains(recorded, id) {
		t.Error("a log record contains the session id; a session id is a live credential until it expires")
	}
	if strings.Contains(recorded, sessionKey(id)) {
		t.Error("a log record contains the hash of the session id")
	}
	// The request id and the user id are the two things an operator may log, so
	// check the record is useful rather than silent.
	if !strings.Contains(recorded, "user_id") {
		t.Errorf("no log record carries the user id an operator needs:\n%s", recorded)
	}
}

// TestHumanFromOnAnEmptyContext mirrors auth.DeviceFrom's own test: nothing on a
// bare context, and the zero Human back.
func TestHumanFromOnAnEmptyContext(t *testing.T) {
	h, ok := HumanFrom(context.Background())
	if ok {
		t.Error("HumanFrom(context.Background()) = ok, want false")
	}
	if h != (Human{}) {
		t.Errorf("HumanFrom returned %+v, want the zero Human", h)
	}
}

// TestHumanFromRejectsAHumanWithNoID is the defensive branch auth.DeviceFrom
// also keeps, and the reason it stays on a route in the protected group: a
// handler that silently proceeded with a zero Human would query for the empty
// user id and answer a question about a user that does not exist.
func TestHumanFromRejectsAHumanWithNoID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req = req.WithContext(context.WithValue(req.Context(), humanKey, Human{}))
	if _, ok := HumanFrom(req.Context()); ok {
		t.Error("HumanFrom accepted a Human with no ID")
	}
}

// TestRequireHumanSessionRejectsAnEmptyLoginPath is a construction guard: an
// empty Location would produce a redirect to the current URL, which is a loop.
func TestRequireHumanSessionRejectsAnEmptyLoginPath(t *testing.T) {
	svc, _, _ := newTestMiddleware(t)

	mw := RequireHumanSession(svc, "")
	if mw == nil {
		t.Fatal("RequireHumanSession(svc, \"\") returned nil, want middleware that answers 500")
	}
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	rec := serve(t, mw, req, http.HandlerFunc(okHandler))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500: a misconfigured login path is a server bug, not a client one", rec.Code)
	}
}
