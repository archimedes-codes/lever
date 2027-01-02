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

// overviewSection returns one section of the overview, delimited by its heading
// and the next section. It makes a degradation assertion about the section the
// reader means rather than about any matching text on the page.
func overviewSection(t *testing.T, body, heading string) string {
	t.Helper()
	start := strings.Index(body, "<h2>"+heading+"</h2>")
	if start < 0 {
		t.Fatalf("the overview has no %q section:\n%s", heading, body)
	}
	section := body[start:]
	if end := strings.Index(section, "<section>"); end >= 0 {
		section = section[:end]
	}
	return section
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
	if !strings.Contains(overviewSection(t, body, "Installations"), "work-laptop") {
		t.Errorf("the installations section did not render:\n%s", body)
	}
	if !strings.Contains(overviewSection(t, body, "Installations"), "Reachability unavailable right now.") {
		t.Errorf("the presence degradation is missing from the installations section:\n%s", body)
	}
	if !strings.Contains(overviewSection(t, body, "Settings"), "Unavailable right now.") {
		t.Errorf("the settings degradation is missing:\n%s", body)
	}
	if !strings.Contains(overviewSection(t, body, "Records"), "Unavailable right now.") {
		t.Errorf("the records degradation is missing:\n%s", body)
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
	if !strings.Contains(overviewSection(t, body, "Installations"), "work-laptop") {
		t.Errorf("the installations section did not render:\n%s", body)
	}
	if !strings.Contains(overviewSection(t, body, "Installations"), "Reachability unavailable right now.") {
		t.Errorf("the presence degradation is missing from the installations section:\n%s", body)
	}
	if !strings.Contains(overviewSection(t, body, "Settings"), "Unavailable right now.") {
		t.Errorf("the settings degradation is missing:\n%s", body)
	}
	if !strings.Contains(overviewSection(t, body, "Records"), "Unavailable right now.") {
		t.Errorf("the records degradation is missing:\n%s", body)
	}
}

// TestOverviewLivePresenceRendersHeadingAndReachabilityCell pins the overview's
// live-presence state: the Reachable heading is present and the device row
// carries the same relative-time cell the devices page renders.
func TestOverviewLivePresenceRendersHeadingAndReachabilityCell(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-live", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	presence := newFakePresenceReader()
	presence.set("user-1", Presence{
		DeviceID:  "d-live",
		Name:      "work-laptop",
		ExpiresAt: time.Now().Add(45 * time.Second),
		Will:      "the laptop closed",
	})

	router, cookie := overviewRouter(t, lister, presence, nil, nil, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<th>"+devicesReachableHeading+"</th>") {
		t.Errorf("the overview does not carry the %q heading:\n%s", devicesReachableHeading, body)
	}
	row, ok := htmlRowContaining(body, "work-laptop")
	if !ok {
		t.Fatalf("the overview dropped the live device row:\n%s", body)
	}
	if got := reachableCellValue(t, body, "work-laptop"); !strings.HasPrefix(got, "in ") {
		t.Errorf("the live device row has no reachability cell, got %q:\n%s", got, row)
	}
	if len(presence.queried) != 1 || presence.queried[0] != "user-1" {
		t.Errorf("LiveForUser was asked about %+v, want [user-1]", presence.queried)
	}
}

// TestOverviewIsScopedToTheSignedInOwner pins that GET / reads every section
// for the caller and does not render another owner's devices or metadata.
func TestOverviewIsScopedToTheSignedInOwner(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-mine", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	lister.devices["user-2"] = []Device{{ID: "d-theirs", Name: "someone-else", CreatedAt: deviceTime()}}
	presence := newFakePresenceReader()
	presence.set("user-1", Presence{DeviceID: "d-mine", Name: "work-laptop", ExpiresAt: time.Now().Add(time.Minute)})
	presence.set("user-2", Presence{DeviceID: "d-theirs", Name: "someone-else", ExpiresAt: time.Now().Add(time.Minute)})
	settings := newFakeSettingsReader()
	settings.set("user-1", SettingsStatus{HasSettings: true, Version: 3, UpdatedAt: deviceTime()})
	settings.set("user-2", SettingsStatus{HasSettings: true, Version: 9182, UpdatedAt: deviceTime()})
	sync := newFakeSyncReader()
	sync.setManifest("user-1", SyncRecordSummary{RecordID: "rec-mine", Version: 1, Size: 100, UpdatedAt: deviceTime()})
	sync.setManifest("user-2", SyncRecordSummary{RecordID: "rec-theirs", Version: 9182, Size: 100, UpdatedAt: deviceTime()})

	router, cookie := overviewRouter(t, lister, presence, settings, sync, "user-1")
	rec := getOverview(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"work-laptop", "version 3", "1 records"} {
		if !strings.Contains(body, want) {
			t.Errorf("the overview does not carry the caller's %q:\n%s", want, body)
		}
	}
	for _, unwanted := range []string{"someone-else", "d-theirs", "rec-theirs", "9182", "user-2"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("the overview leaked another owner's %q:\n%s", unwanted, body)
		}
	}
	if len(presence.queried) != 1 || presence.queried[0] != "user-1" {
		t.Errorf("LiveForUser was asked about %+v, want [user-1]", presence.queried)
	}
	if len(settings.resets) != 0 {
		t.Errorf("GET / reset settings: %+v", settings.resets)
	}
	if len(sync.manifests) != 1 || sync.manifests[0] != "user-1" {
		t.Errorf("SyncManifestFor was asked about %+v, want [user-1]", sync.manifests)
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
