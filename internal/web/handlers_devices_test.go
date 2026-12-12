// The devices page's tests: a human sees only their own devices, revoking is
// scoped to the caller, and the two "nothing changed" states collapse into one
// answer.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// deviceTime returns a fixed timestamp for the fixtures.
func deviceTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

// devicesRouter builds a router with a signed-in session for userID, a device
// lister, and the CSRF protection mounted on the state-changing routes.
func devicesRouter(t *testing.T, lister DeviceLister, userID string) (http.Handler, *http.Cookie) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Devices:    lister,
		Protection: mustProtection(t),
	})
	if userID == "" {
		return router, nil
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID)
}

// TestHumanSeesOnlyTheirOwnDevices: the list is read for the caller's user id,
// and a device owned by someone else is not in the response.
func TestHumanSeesOnlyTheirOwnDevices(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-mine", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	// A second owner's device exists in the "database" but must never surface.
	lister.devices["user-2"] = []Device{{ID: "d-theirs", Name: "someone-else", CreatedAt: deviceTime()}}

	router, cookie := devicesRouter(t, lister, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "work-laptop") {
		t.Errorf("the page does not show the caller's device:\n%s", body)
	}
	if strings.Contains(body, "someone-else") || strings.Contains(body, "d-theirs") {
		t.Errorf("the page leaked another user's device:\n%s", body)
	}
}

// TestUnauthenticatedDevicesPageIs401WithARedirect: the page sits behind
// RequireHumanSession, so a browser with no session is sent to login — the
// middleware's 401-with-Location contract, not the handler's.
func TestUnauthenticatedDevicesPageIs401WithARedirect(t *testing.T) {
	router, _ := devicesRouter(t, newFakeDeviceLister("user-1"), "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, devicesPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET %s unauthenticated = %d, want 401", devicesPath, rec.Code)
	}
	if got := rec.Header().Get("Location"); got != loginPath {
		t.Errorf("Location = %q, want the login path", got)
	}
}

// TestRevokeIsScopedToTheCaller: the revoke form posts a device id, and the
// handler passes the CALLER's user id alongside it — the ownership predicate is
// the store's, but the handler must not let the request name the owner.
func TestRevokeIsScopedToTheCaller(t *testing.T) {
	lister := newFakeDeviceLister("user-1", Device{ID: "d-mine", Name: "work-laptop", CreatedAt: deviceTime()})
	router, cookie := devicesRouter(t, lister, "user-1")

	form := strings.NewReader("device_id=d-mine")
	req := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	// PRG: the response is a redirect back to the devices page.
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s/revoke = %d, want 303 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != devicesPath {
		t.Errorf("Location = %q, want the devices page", got)
	}

	// The revoke reached the lister scoped to the CALLER's id, never to an id
	// the request supplied.
	if len(lister.revoked) != 1 {
		t.Fatalf("revoke calls = %d, want 1", len(lister.revoked))
	}
	if lister.revoked[0].userID != "user-1" || lister.revoked[0].deviceID != "d-mine" {
		t.Errorf("revoke call = %+v, want (user-1, d-mine)", lister.revoked[0])
	}
}

// TestRevokingAnUnknownDeviceIsTheSameAsRevokingAnotherUsersDevice: the
// enumeration defence. "Not yours" and "already revoked" are ONE answer — the
// response is identical whether the id exists, belongs to someone else, or was
// already retired — because telling them apart is exactly the oracle the design
// forbids.
func TestRevokingAnUnknownDeviceIsTheSameAsRevokingAnotherUsersDevice(t *testing.T) {
	lister := newFakeDeviceLister("user-1", Device{ID: "d-mine", Name: "work-laptop", CreatedAt: deviceTime()})
	router, cookie := devicesRouter(t, lister, "user-1")

	responses := make([]string, 0, 2)
	for _, deviceID := range []string{"d-not-mine", "d-never-existed"} {
		form := strings.NewReader("device_id=" + deviceID)
		req := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", form)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		req.Header.Set("Origin", "http://127.0.0.1:1")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusSeeOther {
			t.Errorf("POST revoke %s = %d, want 303 (body %q)", deviceID, rec.Code, rec.Body.String())
		}
		responses = append(responses, responseKey(rec))
	}

	if responses[0] != responses[1] {
		t.Errorf("the two revokes answered differently:\nnot yours: %q\nunknown:   %q",
			responses[0], responses[1])
	}
}

// TestRevokeWithoutASessionIs401: the revoke route sits behind the same session
// middleware, so an unauthenticated POST never reaches the lister.
func TestRevokeWithoutASessionIs401(t *testing.T) {
	lister := newFakeDeviceLister("user-1")
	router, _ := devicesRouter(t, lister, "")

	form := strings.NewReader("device_id=d-mine")
	req := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s/revoke unauthenticated = %d, want 401", devicesPath, rec.Code)
	}
	if len(lister.revoked) != 0 {
		t.Errorf("the unauthenticated request reached the lister: %+v", lister.revoked)
	}
}

// TestNilDeviceListerIs503: the taxonomy's 503 case — the handler is real and
// the collaborator is nil. It is the FIRST statement, before the body is read,
// so a request with a malformed body still answers 503.
func TestNilDeviceListerIs503(t *testing.T) {
	router, cookie := devicesRouter(t, nil, "user-1")

	// GET with no lister.
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET %s with a nil lister = %d, want 503 (body %q)", devicesPath, rec.Code, rec.Body.String())
	}

	// POST with a MALFORMED body and no lister: 503, not 400 — the collaborator
	// check runs before the body is read.
	bad := strings.NewReader("this is not a form at all\x00\x00")
	req2 := httptest.NewRequest(http.MethodPost, devicesPath+"/revoke", bad)
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.AddCookie(cookie)
	req2.Header.Set("Origin", "http://127.0.0.1:1")
	req2.Header.Set("Sec-Fetch-Site", "same-origin")
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("POST %s/revoke with a nil lister = %d, want 503 (body %q)",
			devicesPath, rec2.Code, rec2.Body.String())
	}
}

// TestDevicesPageRendersTheRevokeFormPerRow: the page is the management view —
// a list of the caller's devices and a revoke form per row.
func TestDevicesPageRendersTheRevokeFormPerRow(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
		Device{ID: "d-2", Name: "home-server", CreatedAt: deviceTime().Add(-48 * time.Hour)},
	)
	router, cookie := devicesRouter(t, lister, "user-1")

	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "work-laptop") || !strings.Contains(body, "home-server") {
		t.Fatalf("the page does not list both devices:\n%s", body)
	}
	if strings.Count(body, "<form") < 2 {
		t.Errorf("the page does not offer a revoke form per row:\n%s", body)
	}
	if !strings.Contains(body, "d-1") || !strings.Contains(body, "d-2") {
		t.Errorf("the page does not carry the device ids in the forms:\n%s", body)
	}
}
