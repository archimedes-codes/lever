// The dedicated overview's tests: first-use, returning, partial-data and
// collaborator-failure states.
//
// THE DEGRADATION RULE IS THE SUBJECT: cfg.Devices == nil is the whole-page
// 503; every other collaborator and every per-section read error degrades to
// an explicit "unavailable" card without failing the page.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// overviewRouter builds a router with a signed-in session and whichever
// collaborators the test passes. Nil collaborators are the degradation cases.
func overviewRouter(t *testing.T, lister DeviceLister, presence PresenceReader,
	settings SettingsReader, sync SyncReader, userID string) (http.Handler, *http.Cookie) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Devices:    lister,
		Presence:   presence,
		Settings:   settings,
		Sync:       sync,
		Protection: mustProtection(t),
	})
	if userID == "" {
		return router, nil
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID)
}

// getOverview serves GET / and returns the recorder.
func getOverview(t *testing.T, router http.Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, homePath, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestOverviewFirstUseRendersConnectAction pins the first-use state: no
// devices, an explicit connect action, and "not yet" prose for the other
// sections rather than a claim.
func TestOverviewFirstUseRendersConnectAction(t *testing.T) {
	lister := newFakeDeviceLister("user-1")
	router, cookie := overviewRouter(t, lister, nil, nil, nil, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<h1>Overview</h1>") {
		t.Errorf("the overview does not carry its heading:\n%s", body)
	}
	if !strings.Contains(body, "No installations paired yet.") {
		t.Errorf("the first-use empty state is missing:\n%s", body)
	}
	if !strings.Contains(body, "/mint") {
		t.Errorf("the first-use page carries no connect action:\n%s", body)
	}
}

// TestOverviewReturningRendersNamedInstallationsAndMetadata pins the
// returning state: named installations with paired/last-used timestamps and
// current settings/sync metadata.
func TestOverviewReturningRendersNamedInstallationsAndMetadata(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	settings := newFakeSettingsReader()
	settings.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: deviceTime()})
	sync := newFakeSyncReader()
	sync.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: deviceTime()})

	router, cookie := overviewRouter(t, lister, nil, settings, sync, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "work-laptop") {
		t.Errorf("the overview does not name the installation:\n%s", body)
	}
	if !strings.Contains(body, deviceTime().Format("2006-01-02 15:04")) {
		t.Errorf("the overview does not carry the paired timestamp:\n%s", body)
	}
	if !strings.Contains(body, "version 7") {
		t.Errorf("the overview does not carry the settings version:\n%s", body)
	}
	if !strings.Contains(body, "1 records") {
		t.Errorf("the overview does not carry the sync record count:\n%s", body)
	}
}

// TestOverviewNilDevicesIsWholePage503 pins the one whole-page failure: no
// device lister means the page answers 503, exactly as devicesHandler does.
func TestOverviewNilDevicesIsWholePage503(t *testing.T) {
	router, cookie := overviewRouter(t, nil, nil, nil, nil, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET / with nil Devices = %d, want 503", rec.Code)
	}
}

// TestOverviewDegradesNilCollaboratorsToUnavailableCards pins that nil
// Presence, Settings and Sync collaborators each render an explicit
// "unavailable" card while the installations section still renders.
func TestOverviewDegradesNilCollaboratorsToUnavailableCards(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	router, cookie := overviewRouter(t, lister, nil, nil, nil, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "work-laptop") {
		t.Errorf("the installations section did not render:\n%s", body)
	}
	if !strings.Contains(body, "Unavailable right now.") {
		t.Errorf("the unavailable cards are missing:\n%s", body)
	}
}

// TestOverviewDegradesSectionReadErrorsToUnavailableCards pins that a
// per-section read error degrades to an unavailable card, not a whole-page 500.
func TestOverviewDegradesSectionReadErrorsToUnavailableCards(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	presence := newFakePresenceReader()
	presence.listErr = errFakeStoreDown
	settings := newFakeSettingsReader()
	settings.statusErr = errFakeStoreDown
	sync := newFakeSyncReader()
	sync.manifestErr = errFakeStoreDown

	router, cookie := overviewRouter(t, lister, presence, settings, sync, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "work-laptop") {
		t.Errorf("the installations section did not render:\n%s", body)
	}
	if !strings.Contains(body, "Unavailable right now.") {
		t.Errorf("the unavailable cards are missing:\n%s", body)
	}
}

// TestOverviewCarriesNoStateClaims pins the vocabulary rule: the overview
// never claims a device is online or offline, never claims a backup succeeded.
func TestOverviewCarriesNoStateClaims(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	router, cookie := overviewRouter(t, lister, nil, nil, nil, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	lower := strings.ToLower(rec.Body.String())
	for _, phrase := range []string{"on" + "line", "off" + "line", "backup succeeded"} {
		if strings.Contains(lower, phrase) {
			t.Errorf("the overview says %q; it makes no state claims", phrase)
		}
	}
}
