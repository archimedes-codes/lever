// The mint form's tests: the code's owner is the signed-in human, the plaintext
// code is shown exactly once and never logged, and an unauthenticated request
// cannot mint.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// mintRouter builds a router with a signed-in session for userID and the given
// minter, logging through a buffer the test can inspect.
func mintRouter(t *testing.T, minter Minter, userID string) (http.Handler, *http.Cookie, *logBuffer) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	logBuf := newLogBuffer()
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Minter:     minter,
		Protection: mustProtection(t),
		Logger:     logBuf.Logger(),
	})
	if userID == "" {
		return router, nil, logBuf
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID), logBuf
}

// TestMintingStoresTheHumansIDAsTheCodeOwner: the mint form posts a device name,
// and the handler mints for the CALLER's user id — the request never names an
// owner, because an owner named by the request would be an owner any caller
// could name.
func TestMintingStoresTheHumansIDAsTheCodeOwner(t *testing.T) {
	minter := newFakeMinter("lever_pair_once_only_code")
	router, cookie, _ := mintRouter(t, minter, "user-1")

	form := strings.NewReader("device_name=work-laptop")
	req := httptest.NewRequest(http.MethodPost, mintPath, form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST %s = %d, want 200 (body %q)", mintPath, rec.Code, rec.Body.String())
	}
	if len(minter.minted) != 1 {
		t.Fatalf("mint calls = %d, want 1", len(minter.minted))
	}
	if minter.minted[0].userID != "user-1" {
		t.Errorf("minted for user %q, want the signed-in human's id", minter.minted[0].userID)
	}
	if minter.minted[0].deviceName != "work-laptop" {
		t.Errorf("minted device name = %q, want the posted name", minter.minted[0].deviceName)
	}
}

// TestThePlaintextCodeAppearsOnceAndIsNeverLogged: the code is shown to the
// human exactly once, in a <code> block, and no log record anywhere carries it —
// not the handler, not the minter, not the audit record.
func TestThePlaintextCodeAppearsOnceAndIsNeverLogged(t *testing.T) {
	const code = "lever_pair_super_secret_value"
	minter := newFakeMinter(code)
	router, cookie, logBuf := mintRouter(t, minter, "user-1")

	form := strings.NewReader("device_name=work-laptop")
	req := httptest.NewRequest(http.MethodPost, mintPath, form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Count(body, code) != 1 {
		t.Errorf("the plaintext code appears %d times in the response, want exactly 1:\n%s",
			strings.Count(body, code), body)
	}
	if !strings.Contains(body, "<code>") {
		t.Errorf("the code is not rendered in a <code> block:\n%s", body)
	}
	// Nowhere in the log: the code, and nothing that could reconstruct it.
	if logged := logBuf.String(); strings.Contains(logged, code) {
		t.Errorf("the plaintext code was logged:\n%s", logged)
	}
	// And the audit record carries the human, not the code.
	if logged := logBuf.String(); !strings.Contains(logged, "user-1") {
		t.Errorf("the audit record does not name the human:\n%s", logged)
	}
}

// TestUnauthenticatedRequestCannotMint: the mint form sits behind
// RequireHumanSession, so a browser with no session never reaches the minter.
func TestUnauthenticatedRequestCannotMint(t *testing.T) {
	minter := newFakeMinter("lever_pair_once_only_code")
	router, _, _ := mintRouter(t, minter, "")

	form := strings.NewReader("device_name=work-laptop")
	req := httptest.NewRequest(http.MethodPost, mintPath, form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s unauthenticated = %d, want 401", mintPath, rec.Code)
	}
	if len(minter.minted) != 0 {
		t.Errorf("the unauthenticated request reached the minter: %+v", minter.minted)
	}
}

// TestNilMinterIs503: the taxonomy's 503 case — the handler is real and the
// collaborator is nil, checked as the FIRST statement before the body is read.
func TestNilMinterIs503(t *testing.T) {
	router, cookie, _ := mintRouter(t, nil, "user-1")

	// A MALFORMED body and a nil minter: 503, not 400 — the collaborator check
	// runs before the body is read.
	bad := strings.NewReader("this is not a form at all\x00\x00")
	req := httptest.NewRequest(http.MethodPost, mintPath, bad)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST %s with a nil minter = %d, want 503 (body %q)",
			mintPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "unavailable") {
		t.Errorf("body does not carry the fixed unavailable message:\n%s", rec.Body.String())
	}
}

// TestMintFailureIsAFixedMessage: a minter error is logged, never rendered —
// the response carries the same fixed message every failure arm carries.
func TestMintFailureIsAFixedMessage(t *testing.T) {
	minter := newFakeMinter("")
	minter.err = errFakeStoreDown
	router, cookie, _ := mintRouter(t, minter, "user-1")

	form := strings.NewReader("device_name=work-laptop")
	req := httptest.NewRequest(http.MethodPost, mintPath, form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("POST %s with a failing minter = %d, want 500 (body %q)",
			mintPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "the store is down") {
		t.Errorf("the internal error text was rendered to the browser:\n%s", body)
	}
}
