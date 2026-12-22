// The notification-preferences page's tests: a human manages their OWN per-channel
// credentials according to the action matrix, and no secret appears in a page, a
// redirect or a log line.
//
// The inventory mirrors handlers_settings_test.go's cases, because the two pages are
// the same subject at different widths — a human's own state, writes keyed on the
// caller, the enumeration defence — plus the matrix this feature adds: save,
// disable and clear, each with its missing-row, stale-version and invalid-credential
// arms.
//
// THE SENTINEL ASSERTION IS THE ONE THIS FILE ADDS BEYOND THE SETTINGS PAGE. A
// notification credential is a BEARER SECRET — a webhook URL's last path segment IS
// the token — so "it does not leak" is checked rather than asserted in a comment:
// the sentinel below is asserted absent from the page, from every redirect's
// Location and from the log stream, on the save arm above all.
package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// preferencesSentinel is the marker a credential's content would carry if the page
// ever rendered or logged one. It is not a plausible webhook URL, token or user key,
// so a hit anywhere in a response body or a log line means a secret reached it.
const preferencesSentinel = "SENTINEL-WEBHOOK-TOKEN-MUST-NOT-LEAK https://discord.com/api/webhooks/999/s3cr3t-token"

// preferencesTime returns the fixed timestamp the fixtures read at.
func preferencesTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

// validDiscordForm is a save form carrying a valid pinned-host Discord webhook.
const validDiscordForm = "channel=discord&action=save&version=0&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"

// preferencesPost builds a save/disable/clear POST carrying the CSRF headers
// mustProtection builds over: the Origin has to be a trusted one and Sec-Fetch-Site
// has to say same-origin, because the stdlib protection checks both.
func preferencesPost(form string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, notificationPreferencesPath, strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return req
}

// preferencesRouter builds a router with a signed-in session for userID, a
// preferences collaborator, and the CSRF protection mounted on the write route. An
// empty userID means "no session", which is how the unauthenticated cases are built.
func preferencesRouter(t *testing.T, prefs NotificationPreferences, userID string) (http.Handler, *http.Cookie, *logBuffer) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	logBuf := newLogBuffer()
	router := NewRouter(WebsiteConfig{
		Registry:    fixtureRegistry(t),
		Sessions:    sessionsSvc,
		Preferences: prefs,
		Protection:  mustProtection(t),
		Logger:      logBuf.Logger(),
	})
	if userID == "" {
		return router, nil, logBuf
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID), logBuf
}

// TestHumanSeesTheirOwnChannelMetadata: the page reads the caller's rows and renders
// one entry per channel with its configured, enabled, usable, version and updated
// facts. The timestamp's shape is asserted too, because the template's .Format call
// is the only thing between the store's time.Time and a browser's zero value.
func TestHumanSeesTheirOwnChannelMetadata(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{
		Channel: "discord", Configured: true, Enabled: true, Usable: true,
		Version: 7, UpdatedAt: preferencesTime(),
	})

	router, cookie, _ := preferencesRouter(t, prefs, "user-1")
	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "discord") {
		t.Errorf("the page does not name the caller's channel:\n%s", body)
	}
	if !strings.Contains(body, `value="7"`) {
		t.Errorf("the page does not carry the caller's CAS version in the form:\n%s", body)
	}
	if !strings.Contains(body, preferencesTime().Format("2006-01-02 15:04")) {
		t.Errorf("the page does not show the caller's last update at the template's layout:\n%s", body)
	}
	if strings.Contains(body, "0001-01-01") {
		t.Errorf("the page rendered a zero timestamp:\n%s", body)
	}
}

// TestASecondHumansPreferencesNeverSurface: two humans configure channels, one
// browser signs in, and the page shows only that browser's rows. The neighbour's
// version is a value that appears nowhere on the page, which is the whole check.
func TestASecondHumansPreferencesNeverSurface(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 3, UpdatedAt: preferencesTime()})
	// The neighbour's row exists in the "database" at a version the caller's page
	// must never mention.
	prefs.set("user-2", ChannelStatus{Channel: "slack", Configured: true, Enabled: true, Usable: true, Version: 9182, UpdatedAt: preferencesTime()})

	router, cookie, _ := preferencesRouter(t, prefs, "user-1")
	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, `value="3"`) {
		t.Errorf("the page does not show the caller's own version:\n%s", body)
	}
	if strings.Contains(body, "9182") || strings.Contains(body, "user-2") {
		t.Errorf("the page leaked another human's preferences metadata:\n%s", body)
	}
}

// TestPreferencesPageNeverRendersOrLogsASecret is the acceptance criterion that
// matters: the view carries metadata and nothing else, so a credential's content
// appears in no body, no redirect and no log. The sentinel is asserted absent from
// the PAGE, from the save's redirect Location, and from the log stream — the three
// places a leak could live.
func TestPreferencesPageNeverRendersOrLogsASecret(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 4, UpdatedAt: preferencesTime()})

	router, cookie, logBuf := preferencesRouter(t, prefs, "user-1")

	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if strings.Contains(rec.Body.String(), preferencesSentinel) {
		t.Errorf("the preferences page rendered the sentinel, so a credential reached the page:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<script") {
		t.Errorf("the preferences page carries a <script> tag; the CSP allows none:\n%s", rec.Body.String())
	}

	// The save writes no body of its own, so the sentinel cannot appear in one —
	// which is asserted rather than assumed, because the alternative failure is a
	// redirect whose Location or log record carries the submitted credential.
	post := preferencesPost("channel=discord&action=save&version=4&url=" +
		"https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F999%2Fs3cr3t-token")
	post.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, post)
	if strings.Contains(rec2.Body.String(), preferencesSentinel) {
		t.Errorf("the save's response carried the sentinel:\n%s", rec2.Body.String())
	}
	if loc := rec2.Header().Get("Location"); strings.Contains(loc, preferencesSentinel) ||
		strings.Contains(loc, "s3cr3t-token") {
		t.Errorf("the save's Location carried the credential: %q", loc)
	}
	if strings.Contains(logBuf.String(), preferencesSentinel) ||
		strings.Contains(logBuf.String(), "s3cr3t-token") {
		t.Errorf("the log carried the submitted credential:\n%s", logBuf.String())
	}
}

// TestUnauthenticatedPreferencesPageIs401WithARedirect: the page sits behind
// RequireHumanSession, so a browser with no session is sent to login — the
// middleware's 401-with-Location contract, not the handler's.
func TestUnauthenticatedPreferencesPageIs401WithARedirect(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 1, UpdatedAt: preferencesTime()})
	router, _, _ := preferencesRouter(t, prefs, "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET %s unauthenticated = %d, want 401", notificationPreferencesPath, rec.Code)
	}
	if got := rec.Header().Get("Location"); got != loginPath {
		t.Errorf("Location = %q, want the login path", got)
	}
	if strings.Contains(rec.Body.String(), `value="1"`) {
		t.Errorf("the unauthenticated response carried preferences metadata:\n%s", rec.Body.String())
	}
}

// TestNilPreferencesIs503OnBothRoutes: the taxonomy's 503 case — the handler is real
// and the collaborator is nil. It is the FIRST statement on both, before the body is
// read, so the POST answers 503 rather than 400 even with a malformed body, which is
// TestNilSettingsReaderIs503's order made observable.
func TestNilPreferencesIs503OnBothRoutes(t *testing.T) {
	router, cookie, _ := preferencesRouter(t, nil, "user-1")

	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET %s with a nil collaborator = %d, want 503 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}

	bad := io.NopCloser(strings.NewReader("this is not a form at all\x00\x00"))
	post := preferencesPost("")
	post.Body = bad
	post.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, post)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("POST %s with a nil collaborator = %d, want 503 (body %q)",
			notificationPreferencesPath, rec2.Code, rec2.Body.String())
	}

	// A well-formed POST against a NIL collaborator must still 503: the collaborator
	// check is the first statement, so the action fields cannot short-circuit it into
	// a 400. The invalid-form case is proved below, against a collaborator that
	// exists — with a nil one every POST answers 503 and the two would be one test.
	confirmed := preferencesPost(validDiscordForm)
	confirmed.AddCookie(cookie)
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, confirmed)
	if rec3.Code != http.StatusServiceUnavailable {
		t.Errorf("POST %s well-formed with a nil collaborator = %d, want 503 (body %q)",
			notificationPreferencesPath, rec3.Code, rec3.Body.String())
	}
}

// TestPreferencesWriteWithoutASessionIs401: the write route sits behind the same
// session middleware as the page, so an unauthenticated POST never reaches the
// collaborator.
func TestPreferencesWriteWithoutASessionIs401(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, _, _ := preferencesRouter(t, prefs, "")

	req := preferencesPost(validDiscordForm)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s unauthenticated = %d, want 401", notificationPreferencesPath, rec.Code)
	}
	if len(prefs.saves) != 0 || len(prefs.disables) != 0 || len(prefs.clears) != 0 {
		t.Errorf("the unauthenticated request reached the collaborator: %+v %+v %+v",
			prefs.saves, prefs.disables, prefs.clears)
	}
}

// TestPreferencesWriteWithoutCSRFIsRefused: the write route carries the CSRF
// middleware, so a cross-origin POST is refused before the handler runs — the
// middleware's contract, pinned here so a route registered without it fails.
func TestPreferencesWriteWithoutCSRFIsRefused(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost(validDiscordForm)
	// A cross-origin request: the Origin names a host the protection does not
	// trust, so the stdlib protection refuses it.
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code == http.StatusSeeOther || rec.Code == http.StatusOK {
		t.Errorf("a cross-origin POST reached the handler: %d (body %q)", rec.Code, rec.Body.String())
	}
	if len(prefs.saves) != 0 {
		t.Errorf("the cross-origin request reached the collaborator: %+v", prefs.saves)
	}
}

// TestSaveIsScopedToTheCaller: the form carries the channel and the credential, but
// NO user id — it cannot name an owner — and the save reaches the collaborator with
// the CALLER's id, which is the scoping rule the devices and settings pages state
// and the only place an owner is decided.
func TestSaveIsScopedToTheCaller(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost(validDiscordForm)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	// PRG: the response is a redirect back to the preferences page, carrying the new
	// version as metadata — the adapter returned it from the write, and the redirect
	// hands it to the browser so the next CAS write names the version the save
	// actually landed at. It is METADATA, not a secret.
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != notificationPreferencesPath+"?version=1" {
		t.Errorf("Location = %q, want the preferences page with the new version as metadata", got)
	}
	if len(prefs.saves) != 1 {
		t.Fatalf("save calls = %d, want 1", len(prefs.saves))
	}
	if prefs.saves[0].userID != "user-1" {
		t.Errorf("save call was scoped to %q, want the caller's id", prefs.saves[0].userID)
	}
	if prefs.saves[0].channel != "discord" {
		t.Errorf("save call named channel %q, want discord", prefs.saves[0].channel)
	}
	if prefs.saves[0].expectedVersion != 0 {
		t.Errorf("save call carried version %d, want 0 (a create)", prefs.saves[0].expectedVersion)
	}
}

// TestSaveCreatesAMissingRowAtVersionZero: a first save carries version 0 and no row
// exists, so the adapter creates. The fake answers the new version, and the PRG
// redirect carries that new version as metadata — the version the save landed at,
// never the submitted credential.
func TestSaveCreatesAMissingRowAtVersionZero(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.newVersion = 1
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost(validDiscordForm)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if len(prefs.saves) != 1 {
		t.Fatalf("save calls = %d, want 1", len(prefs.saves))
	}
	if got := rec.Header().Get("Location"); got != notificationPreferencesPath+"?version=1" {
		t.Errorf("Location = %q, want the preferences page with the new version as metadata", got)
	}
	if strings.Contains(rec.Header().Get("Location"), "s3cr3t") ||
		strings.Contains(rec.Header().Get("Location"), "token") {
		t.Errorf("the redirect carries a credential: %q", rec.Header().Get("Location"))
	}
}

// TestSaveRejectsAnInvalidCredentialAndNeverWrites it: an empty field, a wrong-host
// webhook, a non-HTTPS URL and a half-configured Pushover pair are all rejected with
// the fixed invalid response, and NOTHING reaches the collaborator — an invalid
// credential is never written, so a typo cannot silently replace a working one.
func TestSaveRejectsAnInvalidCredentialAndNeverWrites(t *testing.T) {
	for _, tc := range []struct {
		name string
		form string
	}{
		{"empty url", "channel=discord&action=save&version=0&url="},
		{"wrong host", "channel=discord&action=save&version=0&url=https%3A%2F%2Fevil.example%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{"suffix host", "channel=discord&action=save&version=0&url=https%3A%2F%2Fdiscord.com.evil.example%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{"http scheme", "channel=discord&action=save&version=0&url=http%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{"no scheme", "channel=discord&action=save&version=0&url=discord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{"slack wrong host", "channel=slack&action=save&version=0&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{"pushover missing token", "channel=pushover&action=save&version=0&user=usr"},
		{"pushover missing user", "channel=pushover&action=save&version=0&token=tok"},
		{"pushover both empty", "channel=pushover&action=save&version=0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefs := newFakeNotificationPreferences()
			router, cookie, _ := preferencesRouter(t, prefs, "user-1")

			req := preferencesPost(tc.form)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("POST %s with %q = %d, want 400 (body %q)",
					notificationPreferencesPath, tc.name, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), preferencesInvalidMessage) {
				t.Errorf("the response does not carry the fixed invalid message:\n%s", rec.Body.String())
			}
			if len(prefs.saves) != 0 {
				t.Errorf("the invalid credential reached the collaborator: %+v", prefs.saves)
			}
		})
	}
}

// TestSaveAcceptsAValidPinnedWebhookAndAPushoverPair: the two happy shapes the
// matrix allows — a pinned-host webhook for discord and slack, and both fields for
// pushover — reach the collaborator with the fields verbatim.
func TestSaveAcceptsAValidPinnedWebhookAndAPushoverPair(t *testing.T) {
	for _, tc := range []struct {
		name    string
		form    string
		channel string
	}{
		{"discord", validDiscordForm, "discord"},
		{"slack", "channel=slack&action=save&version=0&url=https%3A%2F%2Fhooks.slack.com%2Fservices%2FT%2FB%2FX", "slack"},
		{"pushover", "channel=pushover&action=save&version=0&token=tok&user=usr", "pushover"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefs := newFakeNotificationPreferences()
			router, cookie, _ := preferencesRouter(t, prefs, "user-1")

			req := preferencesPost(tc.form)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusSeeOther {
				t.Fatalf("POST %s = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
			}
			if len(prefs.saves) != 1 {
				t.Fatalf("save calls = %d, want 1", len(prefs.saves))
			}
			if prefs.saves[0].channel != tc.channel {
				t.Errorf("save call named channel %q, want %q", prefs.saves[0].channel, tc.channel)
			}
		})
	}
}

// TestSaveReportsAStaleVersionAsTheFixedConflict: a CAS loss is a client fact with
// its own fixed response — the human re-reads the page rather than being told which
// version the row is at. The response carries no version and no secret.
func TestSaveReportsAStaleVersionAsTheFixedConflict(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.saveErr = fmt.Errorf("lever: save notification preference: %w", ErrPreferenceConflict)
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=save&version=2&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("POST %s with a stale version = %d, want 409 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesConflictMessage) {
		t.Errorf("the response does not carry the fixed conflict message:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "version 3") {
		t.Errorf("the conflict response carries the row's current version:\n%s", rec.Body.String())
	}
}

// TestDisableFlipsOnlyTheEnabledFlag: the disable arm never requires or accepts
// replacement secret material. The form may carry url/token/user values and they are
// IGNORED — the collaborator is asked only for the (user, channel, version), so a
// disable can never overwrite a credential with replacement material.
func TestDisableFlipsOnlyTheEnabledFlag(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	// The form carries credential fields on purpose: a disable must ignore them.
	req := preferencesPost("channel=discord&action=disable&version=4&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F999%2Fs3cr3t-token&token=tok&user=usr")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if len(prefs.disables) != 1 {
		t.Fatalf("disable calls = %d, want 1", len(prefs.disables))
	}
	if prefs.disables[0].userID != "user-1" || prefs.disables[0].channel != "discord" || prefs.disables[0].expectedVersion != 4 {
		t.Errorf("disable call = %+v, want the caller's id, discord and version 4", prefs.disables[0])
	}
	if len(prefs.saves) != 0 {
		t.Errorf("the disable arm called SavePreference: %+v", prefs.saves)
	}
	if strings.Contains(logBufString(rec), "s3cr3t-token") {
		t.Errorf("the disable response carried a submitted credential")
	}
}

// TestDisableAMissingRowIsTheFixedNotFoundResponse: disabling a channel the user
// never configured is answered with the fixed not-found message, not a 500 and not a
// redirect that pretends something happened.
func TestDisableAMissingRowIsTheFixedNotFoundResponse(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.disableErr = fmt.Errorf("lever: disable notification preference: %w", ErrPreferenceNotFound)
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=slack&action=disable&version=0")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("POST %s disable of a missing row = %d, want 404 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesMissingMessage) {
		t.Errorf("the response does not carry the fixed not-found message:\n%s", rec.Body.String())
	}
}

// TestDisableAnAlreadyDisabledRowIsAnIdempotentSuccess: an already-disabled row at
// the current version is an idempotent success — the store answers nil for the
// no-op write, and the redirect is the same as any other disable.
func TestDisableAnAlreadyDisabledRowIsAnIdempotentSuccess(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	// The fake answers nil for every disable, including an already-disabled row —
	// the way the real store answers, so the handler cannot branch on the answer.
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	for range 2 {
		req := preferencesPost("channel=discord&action=disable&version=4")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Errorf("POST %s disable = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
		}
	}
	if len(prefs.disables) != 2 {
		t.Errorf("disable calls = %d, want 2: both requests reached the collaborator", len(prefs.disables))
	}
}

// TestDisableReportsAStaleVersionAsTheFixedConflict: a stale version on disable is
// the conflict response, and the sealed bytes are untouched — the CAS refused the
// write before it could flip anything.
func TestDisableReportsAStaleVersionAsTheFixedConflict(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.disableErr = fmt.Errorf("lever: disable notification preference: %w", ErrPreferenceConflict)
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=disable&version=2")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("POST %s disable with a stale version = %d, want 409 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesConflictMessage) {
		t.Errorf("the response does not carry the fixed conflict message:\n%s", rec.Body.String())
	}
}

// TestClearDeletesTheCallersRow: the clear arm reaches the collaborator with the
// caller's id, the channel and the version, and a successful delete is a PRG 303.
func TestClearDeletesTheCallersRow(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.deleted = true
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=clear&version=4")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if len(prefs.clears) != 1 {
		t.Fatalf("clear calls = %d, want 1", len(prefs.clears))
	}
	if prefs.clears[0].userID != "user-1" || prefs.clears[0].channel != "discord" || prefs.clears[0].expectedVersion != 4 {
		t.Errorf("clear call = %+v, want the caller's id, discord and version 4", prefs.clears[0])
	}
}

// TestClearAMissingRowIsAnIdempotentNoOp: clearing a channel the user never
// configured is an idempotent no-op answered with a fixed response — the store's
// DeleteNotificationCredential answers (false, nil) for it, and the website answers
// that with the fixed not-found message rather than an error. The two states —
// "nothing to clear" and "cleared" — are told apart only by this fixed message,
// which names no channel and no version, so it reveals nothing about any other row.
func TestClearAMissingRowIsAnIdempotentNoOp(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.deleted = false
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=slack&action=clear&version=0")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("POST %s clear of a missing row = %d, want 404 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesMissingMessage) {
		t.Errorf("the response does not carry the fixed not-found message:\n%s", rec.Body.String())
	}
}

// TestClearReportsAStaleVersionAsTheFixedConflict: a stale version on clear is the
// conflict response — the row moved under the reader, and the delete must not land
// on somebody else's newer write.
func TestClearReportsAStaleVersionAsTheFixedConflict(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.clearErr = fmt.Errorf("lever: clear notification preference: %w", ErrPreferenceConflict)
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=clear&version=2")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("POST %s clear with a stale version = %d, want 409 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesConflictMessage) {
		t.Errorf("the response does not carry the fixed conflict message:\n%s", rec.Body.String())
	}
}

// TestUnknownChannelActionAndMalformedFormsUseTheFixedInvalidResponse: the matrix's
// catch-all arms. An unknown channel, an unknown action, a malformed version and a
// body over the bound each answer the ONE fixed invalid response, and nothing reaches
// the collaborator.
func TestUnknownChannelActionAndMalformedFormsUseTheFixedInvalidResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		form string
	}{
		{"unknown channel", "channel=email&action=save&version=0&url=x"},
		{"unknown action", "channel=discord&action=replace&version=0&url=x"},
		{"empty action", "channel=discord&action=&version=0&url=x"},
		{"missing version", "channel=discord&action=save&url=x"},
		{"non-numeric version", "channel=discord&action=save&version=abc&url=x"},
		{"negative version", "channel=discord&action=save&version=-1&url=x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefs := newFakeNotificationPreferences()
			router, cookie, _ := preferencesRouter(t, prefs, "user-1")

			req := preferencesPost(tc.form)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("POST %s with %q = %d, want 400 (body %q)",
					notificationPreferencesPath, tc.name, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), preferencesInvalidMessage) {
				t.Errorf("the response does not carry the fixed invalid message:\n%s", rec.Body.String())
			}
			if len(prefs.saves) != 0 || len(prefs.disables) != 0 || len(prefs.clears) != 0 {
				t.Errorf("the invalid request reached the collaborator: %+v %+v %+v",
					prefs.saves, prefs.disables, prefs.clears)
			}
		})
	}
}

// TestABodyOverTheBoundIsRefused: the 16 KiB bound is enforced before the form is
// parsed, so an unbounded body cannot spend memory the route has no business holding.
// The response is the fixed invalid message, and the collaborator is never reached.
func TestABodyOverTheBoundIsRefused(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	// A form well over 16 KiB: one huge url field.
	form := "channel=discord&action=save&version=0&url=" + strings.Repeat("a", maxPreferencesFormBytes*2)
	req := preferencesPost(form)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("POST %s with an oversized body = %d, want 400 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if len(prefs.saves) != 0 {
		t.Errorf("the oversized body reached the collaborator: %+v", prefs.saves)
	}
}

// failingNotificationPreferences answers a FIXED error from whichever half it is
// asked about, and carries a value in that error that must never reach a log line:
// the shape a pgx error from a notification-credentials query has, because a row
// value on this table IS the sealed credential.
type failingNotificationPreferences struct {
	statusErr error
	saveErr   error
}

// PreferencesFor fails on the read half.
func (f failingNotificationPreferences) PreferencesFor(context.Context, string) ([]ChannelStatus, error) {
	return nil, f.statusErr
}

// SavePreference fails on the save half.
func (f failingNotificationPreferences) SavePreference(context.Context, string, string, int64, string, string, string) (int64, time.Time, error) {
	return 0, time.Time{}, f.saveErr
}

// DisablePreference fails on the disable half.
func (f failingNotificationPreferences) DisablePreference(context.Context, string, string, int64) error {
	return f.saveErr
}

// ClearPreference fails on the clear half.
func (f failingNotificationPreferences) ClearPreference(context.Context, string, string, int64) (bool, error) {
	return false, f.saveErr
}

// TestPreferencesFailureLogsTheErrorClassAndNotItsText pins the log boundary on the
// read and write 500 arms: the record carries the error's TYPE and none of its text,
// which is what errLogPreferencesFailed is for.
//
// WHY THE TEST AND NOT ONLY THE FUNCTION. gosec is NOT enabled in .golangci.yml, so
// nothing in the build looks for a secret in a log line — the API side says the same
// of its own sweep — and a pgx error from a notification-credentials query can carry
// a ROW VALUE, which on this table is the sealed credential. The value below is that
// shape: it is in the error's message, and a handler that logged err raw would put it
// in the journal and fail this test.
func TestPreferencesFailureLogsTheErrorClassAndNotItsText(t *testing.T) {
	const rowValue = "sealed-credential-value-must-never-be-logged"
	// The error a real collaborator would produce, in the shape cmd/lever's adapter
	// wraps: the wrap carries no credential of its own, and the wrapped error is the
	// one that can.
	readErr := fmt.Errorf("lever: read notification preferences: pq: row value %q", rowValue)
	writeErr := fmt.Errorf("lever: save notification preference: pq: row value %q", rowValue)

	for _, tc := range []struct {
		name   string
		prefs  failingNotificationPreferences
		method string
		path   string
		body   string
		msg    string
	}{
		{
			name: "the read arm", prefs: failingNotificationPreferences{statusErr: readErr},
			method: http.MethodGet, path: notificationPreferencesPath, msg: "web: read notification preferences failed",
		},
		{
			name: "the write arm", prefs: failingNotificationPreferences{saveErr: writeErr},
			method: http.MethodPost, path: notificationPreferencesPath, body: validDiscordForm,
			msg: "web: save notification preference failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, cookie, logBuf := preferencesRouter(t, tc.prefs, "user-1")
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "http://127.0.0.1:1")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s %s over a failing collaborator = %d, want 500 (body %q)",
					tc.method, tc.path, rec.Code, rec.Body.String())
			}

			out := logBuf.String()
			if !strings.Contains(out, tc.msg) {
				t.Errorf("the log stream carries no %q record, so the failure is unrecorded: %q", tc.msg, out)
			}
			// The leak half. A row value in a log line means the at-rest boundary was
			// crossed for a read of the storage layer, so this is checked rather than
			// trusted.
			if strings.Contains(out, rowValue) {
				t.Errorf("the log stream carries the row value %q: %q", rowValue, out)
			}
			// The class half, so the record still says what failed. The class is
			// *errors.errorString, which is what fmt.Errorf builds when no verb in
			// the format is a %w — so a collaborator that answers a plain error (and
			// web.ErrPreferenceConflict and web.ErrPreferenceNotFound both are)
			// records as that, while one that WRAPS records as a *fmt.wrapError.
			// Asserting the whole rendered value is what makes the class the
			// assertion rather than a substring that any error type could satisfy.
			if !strings.Contains(out, "error=web: preferences failure (*errors.errorString)") {
				t.Errorf("the log stream %q does not carry the error's TYPE: errLogPreferencesFailed "+
					"exists so the record says the class and nothing of the text", out)
			}
		})
	}
}

// TestSaveIgnoresCredentialsCarriedOnlyInTheQueryString is the regression pin for
// the secret-in-the-URL rule. net/http's FormValue reads BOTH the URL query and the
// POST body (the body wins on a collision), so a handler that reads FormValue
// accepts a credential that arrived in the query string — where infrastructure
// logs it — instead of refusing the form. The approved requirement is a secret-
// bearing POST form with the credentials accepted ONLY from the body, so every
// preference field (channel, action, version and the credential fields alike) is
// read from r.PostForm after ParseForm.
//
// The case below carries the whole save in the query string and an EMPTY body:
// a FormValue-reading handler would save, and a PostForm-reading one must answer
// the fixed invalid response with NOTHING reaching the collaborator. The sentinel
// is asserted absent from the response body, the redirect Location and the log
// stream, because a query secret that reached any of them is a leak even when the
// write was refused.
func TestSaveIgnoresCredentialsCarriedOnlyInTheQueryString(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, logBuf := preferencesRouter(t, prefs, "user-1")

	// The complete save lives in the query string; the body carries no fields at
	// all. A FormValue-reading handler would accept it and write the credential.
	req := preferencesPost("")
	req.URL.RawQuery = "channel=discord&action=save&version=0&url=" +
		"https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F999%2Fs3cr3t-token"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("POST with credentials only in the query string = %d, want 400 (body %q)",
			rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesInvalidMessage) {
		t.Errorf("the response does not carry the fixed invalid message:\n%s", rec.Body.String())
	}
	if len(prefs.saves) != 0 {
		t.Errorf("a query-string credential reached SavePreference: %+v", prefs.saves)
	}
	// No query secret in the response, the redirect or the logs.
	if strings.Contains(rec.Body.String(), "s3cr3t-token") {
		t.Errorf("the response carried the query secret:\n%s", rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "s3cr3t-token") {
		t.Errorf("the redirect carried the query secret: %q", loc)
	}
	if strings.Contains(logBuf.String(), "s3cr3t-token") {
		t.Errorf("the log stream carried the query secret:\n%s", logBuf.String())
	}
}

// TestSaveIgnoresAQueryStringCredentialWhenTheBodyCarriesTheFields is the second
// half of the same rule: a body that carries channel/action/version but no url,
// with a VALID credential waiting in the query string, must still be refused. A
// handler that merges the query into the form would save the query's credential;
// one that reads only the body answers invalid, because the save form is
// incomplete without its credential field.
func TestSaveIgnoresAQueryStringCredentialWhenTheBodyCarriesTheFields(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, logBuf := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=save&version=0")
	req.URL.RawQuery = "url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F999%2Fs3cr3t-token"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("POST with a query-only url = %d, want 400 (body %q)", rec.Code, rec.Body.String())
	}
	if len(prefs.saves) != 0 {
		t.Errorf("a query-string credential reached SavePreference: %+v", prefs.saves)
	}
	if strings.Contains(rec.Body.String(), "s3cr3t-token") ||
		strings.Contains(rec.Header().Get("Location"), "s3cr3t-token") ||
		strings.Contains(logBuf.String(), "s3cr3t-token") {
		t.Errorf("the query secret reached a response, a redirect or the log stream")
	}
}

// TestSaveReadsEveryPreferenceFieldFromThePostBody pins the field-by-field half of
// the rule: channel, action and version are preference fields too, and a handler
// that read THOSE from FormValue would still let a query string steer the action
// (for example, a body saying "disable" with the query saying "save"). Each case
// below puts a conflicting or complete value in the query string and asserts the
// body alone decides — and that a missing required body field is a 400, not a
// query-supplied fallback.
func TestSaveReadsEveryPreferenceFieldFromThePostBody(t *testing.T) {
	for _, tc := range []struct {
		name  string
		form  string
		query string
	}{
		// The query names a different channel than the body: the body's channel
		// must win, and the fake records which channel the save named.
		{
			name:  "query channel does not steer the save",
			form:  validDiscordForm,
			query: "channel=pushover&token=tok&user=usr",
		},
		// The query carries a save while the body says disable: the body's action
		// must win, so the request disables and never saves.
		{
			name:  "query action does not steer the write",
			form:  "channel=discord&action=disable&version=4",
			query: "action=save&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F999%2Fs3cr3t-token",
		},
		// The query carries a version while the body has none: a missing required
		// body field is a 400, not a query-supplied fallback.
		{
			name:  "a missing body version is not filled from the query",
			form:  "channel=discord&action=save&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken",
			query: "version=4",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefs := newFakeNotificationPreferences()
			router, cookie, _ := preferencesRouter(t, prefs, "user-1")

			req := preferencesPost(tc.form)
			req.URL.RawQuery = tc.query
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			switch tc.name {
			case "query channel does not steer the save":
				if rec.Code != http.StatusSeeOther {
					t.Fatalf("POST = %d, want 303 (body %q)", rec.Code, rec.Body.String())
				}
				if len(prefs.saves) != 1 || prefs.saves[0].channel != "discord" {
					t.Errorf("the save did not follow the body's channel: %+v", prefs.saves)
				}
			case "query action does not steer the write":
				if rec.Code != http.StatusSeeOther {
					t.Fatalf("POST = %d, want 303 (body %q)", rec.Code, rec.Body.String())
				}
				if len(prefs.disables) != 1 || len(prefs.saves) != 0 {
					t.Errorf("the write did not follow the body's action: saves %+v disables %+v",
						prefs.saves, prefs.disables)
				}
			case "a missing body version is not filled from the query":
				if rec.Code != http.StatusBadRequest {
					t.Errorf("POST with a query-only version = %d, want 400 (body %q)", rec.Code, rec.Body.String())
				}
				if len(prefs.saves) != 0 {
					t.Errorf("the query-supplied version reached the collaborator: %+v", prefs.saves)
				}
			}
		})
	}
}

// TestTheFormActionIgnoresAHostileHostHeader is the regression pin for the form
// action's origin rule. The page's form action was rendered as
// {{$.BaseURL}}/settings/notifications with BaseURL derived from r.Host, so a
// request with a hostile Host header produced an attacker-controlled ABSOLUTE
// form action — and, behind a proxy that terminates TLS, a plaintext http:// one.
// The action must be the fixed same-origin relative path, so the rendered form
// never names the request's host at all.
func TestTheFormActionIgnoresAHostileHostHeader(t *testing.T) {
	const hostileHost = "evil.example"
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 4, UpdatedAt: preferencesTime()})
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.Host = hostileHost
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	// The preferences form action is the fixed same-origin relative path — no
	// scheme, no host, and nothing of the hostile Host header in the action
	// itself. The shared base.html layout also renders {{.BaseURL}} links and a
	// logout form, which are other pages' concern and stay unchanged; this test
	// pins the preferences form's OWN action attribute. The preferences page
	// renders one form per channel inside its content block, so every form whose
	// action ends in the preferences path is one of those — and each must be the
	// fixed relative path, never an absolute URL built from r.Host.
	actionRE := regexp.MustCompile(`<form method="post" action="([^"]*)">`)
	matches := actionRE.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		t.Fatalf("the page carries no post form at all:\n%s", body)
	}
	preferencesForms := 0
	for _, m := range matches {
		action := m[1]
		if !strings.HasSuffix(action, notificationPreferencesPath) {
			// Not a preferences form (the layout's logout form, for example):
			// outside this test's scope.
			continue
		}
		preferencesForms++
		if action != notificationPreferencesPath {
			t.Errorf("a preferences form action = %q, want the fixed same-origin relative path %q:\n%s",
				action, notificationPreferencesPath, body)
		}
		if strings.Contains(action, hostileHost) || strings.HasPrefix(action, "http") {
			t.Errorf("a preferences form action names the hostile host or an absolute URL: %q:\n%s", action, body)
		}
	}
	if preferencesForms == 0 {
		t.Errorf("no form posted to %s was found; the preferences form is missing:\n%s",
			notificationPreferencesPath, body)
	}
	if !strings.Contains(body, `<form method="post" action="`+notificationPreferencesPath+`"`) {
		t.Errorf("the preferences form action is not the fixed same-origin path %q:\n%s",
			notificationPreferencesPath, body)
	}
}

// TestThePageOffersAPasswordTypeSecretInput: the page is the management view, so the
// credential fields are password-type inputs — a browser must not echo a webhook
// token into a visible text field, into a URL bar or into a autocomplete suggestion.
// The form posts to the preferences path with the action, channel and version fields
// the handler gates on.
func TestThePageOffersAPasswordTypeSecretInput(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 4, UpdatedAt: preferencesTime()})
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, `type="password"`) {
		t.Errorf("the page does not offer a password-type secret input:\n%s", body)
	}
	if !strings.Contains(body, `name="url"`) && !strings.Contains(body, `name="token"`) {
		t.Errorf("the page does not offer a credential field:\n%s", body)
	}
	if !strings.Contains(body, `name="action"`) || !strings.Contains(body, `name="channel"`) || !strings.Contains(body, `name="version"`) {
		t.Errorf("the page's form does not carry the action, channel and version fields the handler gates on:\n%s", body)
	}
	if !strings.Contains(body, `<form method="post" action="`) ||
		!strings.Contains(body, notificationPreferencesPath+"\"") {
		t.Errorf("the page does not offer a form posting to %s:\n%s", notificationPreferencesPath, body)
	}
	if strings.Contains(body, "<script") {
		t.Errorf("the page carries a <script> tag; the CSP allows none:\n%s", body)
	}
}

// TestThePageShowsAConfiguredButUnusableRowAsSuch: a row that exists but cannot be
// opened (corrupt, re-keyed or incomplete) is shown as configured-but-unusable, never
// as if it were fine — and the page still offers disable and clear against it, which
// need no secret. The usable flag is metadata, and the template renders it as prose.
func TestThePageShowsAConfiguredButUnusableRowAsSuch(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: false, Version: 4, UpdatedAt: preferencesTime()})
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "not usable") {
		t.Errorf("the page does not say the row is not usable:\n%s", body)
	}
	// The disable and clear actions must be offered against an unusable row: they
	// need no secret, and a human must be able to remove a broken credential.
	if !strings.Contains(body, `value="disable"`) || !strings.Contains(body, `value="clear"`) {
		t.Errorf("the page does not offer disable and clear against an unusable row:\n%s", body)
	}
}

// logBufString renders a recorder's body for a substring assertion. It exists so a
// test can assert a response carries no credential without repeating the conversion.
func logBufString(rec *httptest.ResponseRecorder) string {
	return rec.Body.String()
}

// errPreferenceConflictIsTheSentinelTheAdapterReturns pins that the package's own
// sentinel — the one the handler branches on — is what the cmd/lever adapter maps the
// store's ErrNotificationCredentialConflict onto. A rename on either side fails here
// rather than at the first conflict in production.
func TestErrPreferenceConflictIsTheSentinelTheAdapterReturns(t *testing.T) {
	if !errors.Is(fmt.Errorf("lever: save: %w", ErrPreferenceConflict), ErrPreferenceConflict) {
		t.Error("ErrPreferenceConflict does not survive a %w wrap: the handler's errors.Is branch would never fire")
	}
	if !errors.Is(fmt.Errorf("lever: disable: %w", ErrPreferenceNotFound), ErrPreferenceNotFound) {
		t.Error("ErrPreferenceNotFound does not survive a %w wrap: the handler's errors.Is branch would never fire")
	}
}

// TestThePinnedWebhookHostsAgreeWithInternalNotify is the drift pin for the one
// constant this package cannot import: internal/notify's hostAllowed and its pinned
// host constants are unexported, and internal/web may not import internal/notify, so
// handlers_notification_preferences.go holds its own copy of the two webhook hosts.
// A copy is a drift risk — a vendor host change in internal/notify would silently
// leave this package pinning the OLD host, and every save with the new webhook would
// be refused (or, worse, a wrong host accepted) with no test failure anywhere.
//
// THE CHECK READS internal/notify's SOURCE and extracts the pinned host constants, so
// it needs no database and no export from the other package. It is the same idea as
// internal/store's store_sql_placeholders_test.go AST walk, which parses the package's
// own .go files rather than trusting a hand-maintained list: here the list is the
// OTHER package's, and the read is what holds the copy to its source. The path is
// relative to the test's working directory, which is the package directory.
func TestThePinnedWebhookHostsAgreeWithInternalNotify(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "notify", "http.go"))
	if err != nil {
		t.Fatalf("read internal/notify/http.go: %v", err)
	}
	for _, tc := range []struct {
		notifyConst string
		webConst    string
		got         string
	}{
		{"discordHost", "preferencesDiscordHost", preferencesDiscordHost},
		{"slackHost", "preferencesSlackHost", preferencesSlackHost},
	} {
		// Extract the string literal internal/notify pins for this constant. The
		// declaration is `name  = "host"` inside the const block; a regex is enough
		// here because the declaration shape is fixed and any other shape fails the
		// match loudly rather than silently passing.
		pattern := regexp.MustCompile(`(?m)^\s*` + tc.notifyConst + `\s*=\s*"([^"]+)"`)
		match := pattern.FindStringSubmatch(string(source))
		if match == nil {
			t.Fatalf("internal/notify/http.go does not declare %s as a string constant: "+
				"the drift pin cannot read it", tc.notifyConst)
		}
		if match[1] != tc.got {
			t.Errorf("internal/notify pins %s = %q but web's %s = %q: the two copies have "+
				"drifted, and a save with the channel's real webhook would be refused or "+
				"a wrong host accepted", tc.notifyConst, match[1], tc.webConst, tc.got)
		}
	}
}
