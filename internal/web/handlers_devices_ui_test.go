// The devices page's presentation tests for Task 3.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDevicesPageCarriesRevokeConfirmation pins the safe revoke confirmation.
func TestDevicesPageCarriesRevokeConfirmation(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	router, cookie := devicesRouter(t, lister, nil, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /devices = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<details>") {
		t.Errorf("the devices page carries no <details> revoke confirmation:\n%s", body)
	}
	if !strings.Contains(body, "<summary>") {
		t.Errorf("the devices page carries no <summary>:\n%s", body)
	}
}

// TestDevicesPageKeepsRevokeForm pins that the revoke form is unchanged.
func TestDevicesPageKeepsRevokeForm(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	router, cookie := devicesRouter(t, lister, nil, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /devices = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `action="`+"http://example.com"+devicesPath+"/revoke") {
		t.Errorf("the revoke form action changed:\n%s", body)
	}
	if !strings.Contains(body, `name="device_id"`) {
		t.Errorf("the revoke form lost its device_id field:\n%s", body)
	}
}
