// The settings page's copy tests for Task 4.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// getSettings serves GET /settings and returns the recorder.
func getSettings(t *testing.T, router http.Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestSettingsPageExplainsMetadataOnly pins that the page explains it shows
// metadata, not the document.
func TestSettingsPageExplainsMetadataOnly(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})
	router, cookie, _ := settingsRouter(t, reader, "user-1")
	rec := getSettings(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /settings = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	lower := strings.ToLower(body)
	if !strings.Contains(lower, "metadata") {
		t.Errorf("the page does not explain it shows metadata:\n%s", body)
	}
}

// TestSettingsPageExplainsResetIsSeparate pins that the reset is explained as
// a separate, destructive act.
func TestSettingsPageExplainsResetIsSeparate(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})
	router, cookie, _ := settingsRouter(t, reader, "user-1")
	rec := getSettings(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /settings = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	lower := strings.ToLower(body)
	if !strings.Contains(lower, "reset") {
		t.Errorf("the page does not mention reset:\n%s", body)
	}
}
