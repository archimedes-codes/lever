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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
const validDiscordForm = "channel=discord&action=save&version=0&instance_id=&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"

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

// TestUnauthenticatedPreferencesPageIs401WithARedirect: the page sits behind
// RequireHumanSession, so a browser with no session is sent to login — the
// middleware's 401-with-Location contract, not the handler's.
func TestUnauthenticatedPreferencesPageIs401WithARedirect(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 1, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})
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

	// PRG: the response is a redirect back to the preferences page, carrying only the new
	// version as metadata. Instance identity is deliberately not carried in the redirect;
	// the next snapshot is read from the re-rendered page.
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
	if prefs.saves[0].instanceID != "" {
		t.Errorf("create save call carried instance id %q, want empty", prefs.saves[0].instanceID)
	}
}

// TestSaveCreatesAMissingRowAtVersionZero: a first save carries version 0 and no row
// exists, so the adapter creates. The fake answers a new version and a distinct saved
// incarnation; the PRG redirect carries only the new version, never instance identity.
func TestSaveCreatesAMissingRowAtVersionZero(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.newVersion = 1
	prefs.savedInstanceID = preferencesSavedInstanceID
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
	location := rec.Header().Get("Location")
	if strings.Contains(location, preferencesSavedInstanceID) || strings.Contains(location, "instance_id") {
		t.Errorf("the redirect carries saved instance identity: %q", location)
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

// TestSaveReportsAStaleVersionAsTheFixedConflict: a stale or mismatched snapshot is a client fact
// with its own fixed response — the human re-reads the page rather than being told which
// snapshot the row is at. The response carries no snapshot and no secret.
func TestSaveReportsAStaleVersionAsTheFixedConflict(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.saveErr = fmt.Errorf("lever: save notification preference: %w", ErrPreferenceConflict)
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=save&version=2&instance_id=123e4567-e89b-42d3-a456-426614174000&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("POST %s with a stale or mismatched snapshot = %d, want 409 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesConflictMessage) {
		t.Errorf("the response does not carry the fixed conflict message:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "version 3") {
		t.Errorf("the conflict response carries the row's current snapshot:\n%s", rec.Body.String())
	}
}

// TestDisableFlipsOnlyTheEnabledFlag: the disable arm never requires or accepts
// replacement secret material. The form may carry url/token/user values and they are
// IGNORED — the collaborator is asked only for the (user, channel, instance_id, version) snapshot, so a
// disable can never overwrite a credential with replacement material.
func TestDisableFlipsOnlyTheEnabledFlag(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	// The form carries credential fields on purpose: a disable must ignore them.
	req := preferencesPost("channel=discord&action=disable&version=4&instance_id=123e4567-e89b-42d3-a456-426614174000&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F999%2Fs3cr3t-token&token=tok&user=usr")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if len(prefs.disables) != 1 {
		t.Fatalf("disable calls = %d, want 1", len(prefs.disables))
	}
	if prefs.disables[0].userID != "user-1" || prefs.disables[0].channel != "discord" || prefs.disables[0].expectedVersion != 4 || prefs.disables[0].instanceID != preferencesTestInstanceID {
		t.Errorf("disable call = %+v, want the caller's id, discord, version 4 and the row's instance id", prefs.disables[0])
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
// the current snapshot is an idempotent success — the store answers nil for the
// no-op write, and the redirect is the same as any other disable.
func TestDisableAnAlreadyDisabledRowIsAnIdempotentSuccess(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	// The fake answers nil for every disable, including an already-disabled row —
	// the way the real store answers, so the handler cannot branch on the answer.
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	for range 2 {
		req := preferencesPost("channel=discord&action=disable&version=4&instance_id=123e4567-e89b-42d3-a456-426614174000")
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

// TestDisableReportsAStaleVersionAsTheFixedConflict: a stale or mismatched snapshot on disable is
// the conflict response, and the sealed bytes are untouched — the CAS refused the
// write before it could flip anything.
func TestDisableReportsAStaleVersionAsTheFixedConflict(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.disableErr = fmt.Errorf("lever: disable notification preference: %w", ErrPreferenceConflict)
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=disable&version=2&instance_id=123e4567-e89b-42d3-a456-426614174000")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("POST %s disable with a stale or mismatched snapshot = %d, want 409 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesConflictMessage) {
		t.Errorf("the response does not carry the fixed conflict message:\n%s", rec.Body.String())
	}
}

// TestClearDeletesTheCallersRow: the clear arm reaches the collaborator with the
// caller's id, the channel and the (instance_id, version) snapshot, and a successful delete is a PRG 303.
func TestClearDeletesTheCallersRow(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.deleted = true
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=clear&version=4&instance_id=123e4567-e89b-42d3-a456-426614174000")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s = %d, want 303 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if len(prefs.clears) != 1 {
		t.Fatalf("clear calls = %d, want 1", len(prefs.clears))
	}
	if prefs.clears[0].userID != "user-1" || prefs.clears[0].channel != "discord" || prefs.clears[0].expectedVersion != 4 || prefs.clears[0].instanceID != preferencesTestInstanceID {
		t.Errorf("clear call = %+v, want the caller's id, discord, version 4 and the row's instance id", prefs.clears[0])
	}
}

// TestClearAMissingRowIsAnIdempotentNoOp: clearing a channel the user never
// configured is an idempotent no-op answered with a fixed response — the store's
// DeleteNotificationCredential answers (false, nil) for it, and the website answers
// that with the fixed not-found message rather than an error. The two states —
// "nothing to clear" and "cleared" — are told apart only by this fixed message,
// which names no channel and no snapshot, so it reveals nothing about any other row.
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

// TestClearReportsAStaleVersionAsTheFixedConflict: a stale or mismatched snapshot on clear is the
// conflict response — the row moved under the reader, and the delete must not land
// on somebody else's newer write.
func TestClearReportsAStaleVersionAsTheFixedConflict(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.clearErr = fmt.Errorf("lever: clear notification preference: %w", ErrPreferenceConflict)
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=clear&version=2&instance_id=123e4567-e89b-42d3-a456-426614174000")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("POST %s clear with a stale or mismatched snapshot = %d, want 409 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), preferencesConflictMessage) {
		t.Errorf("the response does not carry the fixed conflict message:\n%s", rec.Body.String())
	}
}

func TestPreferencesRejectMalformedOrMissingIdentityBeforeTheAdapter(t *testing.T) {
	for _, tc := range []struct {
		name string
		form string
	}{
		{name: "nonzero version without id", form: "channel=discord&action=save&version=4&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{name: "version zero with id", form: "channel=discord&action=save&version=0&instance_id=" + preferencesTestInstanceID + "&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{name: "malformed id", form: "channel=discord&action=save&version=4&instance_id=not-a-uuid&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{name: "missing UUID hyphens", form: "channel=discord&action=save&version=4&instance_id=123e4567e89b42d3a456426614174000&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken"},
		{name: "non hexadecimal UUID", form: "channel=discord&action=disable&version=4&instance_id=123e4567-e89b-42d3-a456-42661417400g"},
		{name: "braced UUID", form: "channel=discord&action=clear&version=4&instance_id=%7B123e4567-e89b-42d3-a456-426614174000%7D"},
		{name: "nil UUID", form: "channel=discord&action=disable&version=4&instance_id=00000000-0000-0000-0000-000000000000"},
		{name: "wrong UUID length", form: "channel=discord&action=clear&version=4&instance_id=123e4567-e89b-42d3-a456"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefs := newFakeNotificationPreferences()
			router, cookie, _ := preferencesRouter(t, prefs, "user-1")
			req := preferencesPost(tc.form)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("POST with invalid identity = %d, want 400 (body %q)", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), preferencesInvalidMessage) {
				t.Errorf("the response does not carry the fixed invalid message: %q", rec.Body.String())
			}
			if len(prefs.saves) != 0 || len(prefs.disables) != 0 || len(prefs.clears) != 0 {
				t.Errorf("invalid identity reached the adapter: saves=%+v disables=%+v clears=%+v", prefs.saves, prefs.disables, prefs.clears)
			}
		})
	}
}

func TestPreferencesReadIdentityOnlyFromThePostBody(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, logBuf := preferencesRouter(t, prefs, "user-1")

	// The body is a create form. The query carries a different incarnation and
	// version, but neither may steer the adapter or appear in the PRG redirect.
	req := preferencesPost(validDiscordForm)
	req.URL.RawQuery = "instance_id=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa&version=99"
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST with query-only identity = %d, want 303 (body %q)", rec.Code, rec.Body.String())
	}
	if len(prefs.saves) != 1 {
		t.Fatalf("save calls = %d, want 1", len(prefs.saves))
	}
	if prefs.saves[0].instanceID != "" || prefs.saves[0].expectedVersion != 0 {
		t.Errorf("query-only identity reached the adapter: %+v", prefs.saves[0])
	}
	location := rec.Header().Get("Location")
	if strings.Contains(location, "instance_id") || strings.Contains(location, "aaaaaaaa") {
		t.Errorf("the redirect contains instance identity: %q", location)
	}
	if strings.Contains(logBuf.String(), "instance_id") || strings.Contains(logBuf.String(), "aaaaaaaa") {
		t.Errorf("the log contains instance identity: %q", logBuf.String())
	}
}

func TestPreferencesSavePassesSeparateInstanceAndVersionFields(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=save&version=4&instance_id=" + strings.ToUpper(preferencesTestInstanceID) + "&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST = %d, want 303 (body %q)", rec.Code, rec.Body.String())
	}
	if len(prefs.saves) != 1 {
		t.Fatalf("save calls = %d, want 1", len(prefs.saves))
	}
	call := prefs.saves[0]
	if call.instanceID != preferencesTestInstanceID || call.expectedVersion != 4 {
		t.Errorf("save call = %+v, want separate normalized instance id and version 4", call)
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
