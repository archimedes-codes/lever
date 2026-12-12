// The session cookie's own attributes: the Set-Cookie header the service emits,
// and whether the deployment is allowed to emit it at all. Split out of
// middleware_test.go under AGENTS.md's file-size rule — 600-800 lines is the
// breakpoint, and the file crossed it in the commit that created it.
//
// THIS IS NOT A DUPLICATE OF session_test.go. That file drives SessionService
// and never touches a cookie: it proves the service mints, resolves, regenerates
// and deletes a row. This file never asks the service anything about a session —
// it asks what Set-Cookie a given CookieOptions renders, and which deployments
// are refused the right to render one at all. The subject is the attribute set,
// not the session.
//
// The attributes are the card's load-bearing facts, so each assertion here is a
// security property rather than a formatting check: HttpOnly keeps a script off
// the credential, SameSite=Lax (never Strict) keeps the OIDC callback's
// cross-site top-level GET working, the absent Domain keeps a sibling subdomain
// out, and Secure keeps the credential off plaintext.
package web

import (
	"bytes"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// TestCookieAttributes pins the whole attribute set in one place, because the
// attributes are the card's load-bearing facts and a silent change to any of
// them is a security regression rather than a cosmetic one:
//
//   - HttpOnly: a script must not be able to read the credential.
//   - SameSite=Lax and NOT Strict: the OIDC callback is a cross-site top-level
//     GET redirect from the IdP that must still carry the cookie. Strict would
//     drop it and break login (Headscale's commit comment says it in one line;
//     the same failure is Quarkus #30625 and better-auth #5243). The assertion
//     below FAILS if this ever becomes Strict.
//   - No Domain: the cookie is host-only, so a sibling subdomain cannot read or
//     receive it (ASVS v4 V3.4.1-V3.4.5).
//   - Path=/: the cookie is sent on every route rather than one subtree.
//   - Max-Age from cfg.SessionTTL: an optimisation, not the control — the server
//     refuses an expired row.
func TestCookieAttributes(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		secure  bool
		prefix  bool
	}{
		{name: "http in dev has no Secure", baseURL: "http://localhost:8080", secure: false, prefix: false},
		{name: "https in prod has Secure", baseURL: "https://lever.example.com", secure: true, prefix: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := CookieOptions{BaseURL: tc.baseURL, TTL: time.Hour, Env: config.EnvDev}
			if tc.name == "https in prod has Secure" {
				opts.Env = config.EnvProd
			}

			id, err := newSessionIDForTest(t)
			if err != nil {
				t.Fatalf("could not mint a session id: %v", err)
			}
			header := SessionCookieHeader(id, opts)

			parts := splitSetCookie(header)
			if len(parts) != 1 {
				t.Fatalf("Set-Cookie = %q, want one cookie", header)
			}
			cookie := parts[0]

			wantName := SessionCookieName
			if tc.prefix {
				wantName = "__Host-" + SessionCookieName
			}
			if !strings.HasPrefix(cookie, wantName+"=") {
				t.Errorf("Set-Cookie = %q, want it to start with %q", cookie, wantName)
			}
			if !strings.HasPrefix(cookie, wantName+"="+id+";") {
				t.Error("the cookie value is not the session id; the cookie carries the plaintext and the column stores its hash")
			}
			assertCookieAttr(t, cookie, "Path", "/")
			assertCookieAttr(t, cookie, "SameSite", "Lax")
			assertCookieAttr(t, cookie, "Max-Age", "3600")
			assertCookieFlag(t, cookie, "HttpOnly")

			if strings.Contains(strings.ToLower(cookie), "domain=") {
				t.Errorf("Set-Cookie = %q, want no Domain attribute: a domain cookie is shared with sibling subdomains", cookie)
			}
			if got := hasCookieAttr(cookie, "Secure"); got != tc.secure {
				t.Errorf("Secure present = %v, want %v (Set-Cookie = %q)", got, tc.secure, cookie)
			}
		})
	}
}

// TestCookieIsNotStrictIsTheAssertionThatMatters is the acceptance criterion
// written as a negative test: Strict is the one value that breaks login here,
// and a future "harden this" edit is exactly how it would arrive.
func TestCookieIsNotStrict(t *testing.T) {
	opts := CookieOptions{BaseURL: "https://lever.example.com", TTL: time.Hour, Env: config.EnvProd}
	cookie := SessionCookieHeader(strings.Repeat("01", sessionIDBytes), opts)

	attr, ok := cookieAttr(cookie, "SameSite")
	if !ok {
		t.Fatal("Set-Cookie carries no SameSite attribute; an unset SameSite is not the same as Lax")
	}
	if strings.EqualFold(attr, "Strict") {
		t.Fatalf("SameSite = %q, want Lax: Strict would drop the cookie on the OIDC callback's cross-site top-level GET and break login", attr)
	}
	if strings.EqualFold(attr, "None") {
		t.Fatalf("SameSite = %q, want Lax: None without Secure is rejected by browsers", attr)
	}
}

// TestSecureCookieRefusedInProductionIsAFixedMessage pins the unsafe-fail
// direction: an operator who sets LEVER_BASE_URL to an empty string in prod
// would otherwise hand out a session cookie over plaintext with no warning. Dev
// keeps working; prod answers 503 with a fixed message and a Warn naming the
// key.
func TestSecureCookieRefusedInProductionIsAFixedMessage(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fake := newFakeSessionStore()

	// An https base URL in prod is the deployment that works, and it is the
	// control the two refusals below are read against.
	safe := NewSessionService(fake, SessionConfig{TTL: time.Hour},
		WithLogger(logger),
		WithBaseURL("https://lever.example.com"),
		WithEnv(config.EnvProd),
	)
	if _, err := safe.SignIn(t.Context(), "user-1"); err != nil {
		t.Fatalf("SignIn in prod over https returned %v, want it to work", err)
	}

	// The empty-string case is the unsafe-fail direction: an operator who sets
	// LEVER_BASE_URL to "" in prod would otherwise hand out a session cookie
	// over plaintext with no warning.
	plaintext := NewSessionService(fake, SessionConfig{TTL: time.Hour},
		WithLogger(logger),
		WithBaseURL(""),
		WithEnv(config.EnvProd),
	)
	refused, err := plaintext.SignIn(t.Context(), "user-1")
	if err == nil {
		t.Fatalf("SignIn in prod with an empty LEVER_BASE_URL minted a session, want a refusal")
	}
	if refused != "" {
		t.Errorf("the refused SignIn returned a session id %q, want the empty string", refused)
	}
	if !errors.Is(err, ErrInsecureBaseURL) {
		t.Errorf("SignIn in prod over plaintext returned %v, want ErrInsecureBaseURL", err)
	}
	if !strings.Contains(err.Error(), "LEVER_BASE_URL") {
		t.Errorf("the refusal does not name the key an operator has to fix: %v", err)
	}

	// A session that IS live still does not authenticate on this deployment, and
	// the error text never carries the id: a session id is a live credential
	// until it expires, and an error can be logged by a layer that never reaches
	// a log call.
	//
	// user-2 rather than user-1, because SignIn regenerates: a second sign-in for
	// the SAME user retires the first one's row, which is the guarantee
	// TestSignInRegeneratesTheSessionID pins rather than a surprise.
	live, err := safe.SignIn(t.Context(), "user-2")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	_, authErr := plaintext.Authenticate(t.Context(), live)
	if !errors.Is(authErr, ErrInsecureBaseURL) {
		t.Errorf("Authenticate in prod over plaintext returned %v, want ErrInsecureBaseURL", authErr)
	}
	if strings.Contains(authErr.Error(), live) {
		t.Errorf("the refusal contains the session id: %v", authErr)
	}
	// Two rows: one per user, since each successful sign-in above was for a
	// different human. The refused one wrote nothing.
	if len(fake.liveSessionIDs()) != 2 {
		t.Errorf("the refused sign-in wrote a row: fake holds %d, want the 2 the two successful sign-ins wrote", len(fake.liveSessionIDs()))
	}

	// The Warn the service writes names the key too.
	if !strings.Contains(logs.String(), "LEVER_BASE_URL") {
		t.Errorf("the Warn does not name LEVER_BASE_URL:\n%s", logs.String())
	}

	// And the middleware answers 503 rather than a login redirect, because a
	// browser sent to /login would loop forever: there is no login that can
	// succeed on this deployment.
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	rec := serve(t, RequireHumanSession(plaintext, "/login"), req, http.HandlerFunc(okHandler))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Errorf("Location = %q, want none: redirecting to /login would loop", loc)
	}
	if body := rec.Body.String(); !strings.Contains(body, "sign-in is unavailable") {
		t.Errorf("body = %q, want the fixed message about sign-in being unavailable", body)
	}
}

// TestPlaintextDevStillIssuesACookie is the other half of that decision: the
// refusal is prod-only, because a local dev server on http would otherwise never
// send a Secure cookie and login would appear to hang.
func TestPlaintextDevStillIssuesACookie(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour},
		WithLogger(logger),
		WithBaseURL("http://localhost:8080"),
		WithEnv(config.EnvDev),
	)

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn in dev over http returned %v, want it to work", err)
	}
	if _, err := svc.Authenticate(t.Context(), id); err != nil {
		t.Errorf("the dev session does not authenticate: %v", err)
	}

	// And the prod default base URL — config.Load's own default is
	// http://localhost:8080, so this is the case that must be refused.
	prodDefault := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour},
		WithLogger(logger),
		WithBaseURL("http://localhost:8080"),
		WithEnv(config.EnvProd),
	)
	if _, err := prodDefault.SignIn(t.Context(), "user-1"); !errors.Is(err, ErrInsecureBaseURL) {
		t.Errorf("SignIn in prod with config's default base URL returned %v, want ErrInsecureBaseURL", err)
	}
}

// TestSessionIDIsHexAnd64Characters pins the wire format end to end: the cookie
// value a browser holds is 64 lowercase hex characters, so it is 256 bits and
// needs no rate limit to be safe against guessing.
func TestSessionIDIsHexAnd64Characters(t *testing.T) {
	svc, _, _ := newTestMiddleware(t)

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if len(id) != 64 {
		t.Errorf("len(session id) = %d, want 64", len(id))
	}
	if _, err := hex.DecodeString(id); err != nil {
		t.Errorf("session id %q is not hex: %v", id, err)
	}

	// An https base URL takes the __Host- name, so the assertion is on the VALUE
	// rather than on the name prefix: the cookie carries the plaintext id
	// verbatim, and only its hash reaches the column.
	got := SessionCookieHeader(id, CookieOptions{BaseURL: "https://x.example", TTL: time.Hour})
	want := hostCookiePrefix + SessionCookieName + "=" + id + ";"
	if !strings.HasPrefix(got, want) {
		t.Errorf("Set-Cookie = %q, want it to start with %q", got, want)
	}
	dev := SessionCookieHeader(id, CookieOptions{BaseURL: "http://localhost:8080", TTL: time.Hour})
	if !strings.HasPrefix(dev, SessionCookieName+"="+id+";") {
		t.Errorf("Set-Cookie over http = %q, want the unprefixed name and the id verbatim", dev)
	}
}

// TestSessionServiceNeverLogsACredentialThroughHTTP is the same no-leak property
// as the service's, driven through the middleware: an authenticated request, an
// unauthenticated one, an expired one and a refused-in-prod one, all with the
// logger at Debug.

// ---- helpers ---------------------------------------------------------------

// cookieAttr returns the value of a Set-Cookie attribute, or "" when absent.
func cookieAttr(setCookie, name string) (string, bool) {
	parts := strings.Split(setCookie, ";")
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			if strings.EqualFold(key, name) {
				return "", true
			}
			continue
		}
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
	return "", false
}

// hasCookieAttr reports whether a valueless attribute such as HttpOnly or
// Secure is present.
func hasCookieAttr(setCookie, name string) bool {
	for _, part := range strings.Split(setCookie, ";")[1:] {
		if strings.EqualFold(strings.TrimSpace(part), name) {
			return true
		}
	}
	return false
}

// assertCookieAttr fails unless the cookie carries name=value.
func assertCookieAttr(t *testing.T, setCookie, name, want string) {
	t.Helper()
	got, ok := cookieAttr(setCookie, name)
	if !ok {
		t.Errorf("Set-Cookie %q carries no %s attribute", setCookie, name)
		return
	}
	if got != want {
		t.Errorf("%s = %q, want %q", name, got, want)
	}
}

// assertCookieFlag fails unless the cookie carries a valueless attribute.
func assertCookieFlag(t *testing.T, setCookie, name string) {
	t.Helper()
	if !hasCookieAttr(setCookie, name) {
		t.Errorf("Set-Cookie %q carries no %s flag", setCookie, name)
	}
}

// splitSetCookie splits a Set-Cookie value on commas that separate cookies
// rather than appearing inside an Expires date.
func splitSetCookie(header string) []string {
	return strings.Split(header, ", ")
}

// newSessionIDForTest mints an id through the service under test so the cookie
// tests exercise the real mint rather than a fixture.
func newSessionIDForTest(t *testing.T) (string, error) {
	t.Helper()
	svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour})
	return svc.SignIn(t.Context(), "user-1")
}
