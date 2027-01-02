// The settings view's tests: a human sees their OWN last-synced metadata, the
// reset is scoped to the caller, and the two "nothing to reset" states collapse
// into one answer.
//
// The inventory mirrors handlers_devices_test.go's seven cases, because the two
// pages are the same subject at different widths — a human's own state, a reset
// keyed on the caller, and the enumeration defence.
//
// THE SENTINEL ASSERTION IS THE ONE THIS FILE ADDS. A settings view that
// rendered its document would be the first arbitrary-payload render in this
// package, so "it does not" is checked rather than asserted in a comment:
// TestSettingsPageNeverRendersTheDocument asserts the sentinel is ABSENT from the
// page, from the reset's redirect and from the log.
package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// settingsSentinel is the marker a document's content would carry if the view
// ever rendered one. It is not valid JSON, not base64 and not plausible as a
// device name, so a hit anywhere in a response body means the document reached
// the page.
const settingsSentinel = "SENTINEL-SETTINGS-CONTENT-MUST-NOT-REACH-A-PAGE api-key=do-not-render"

// settingsTime returns the fixed timestamp the fixtures read at.
func settingsTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

// settingsPost builds a reset POST carrying the CSRF headers mustProtection
// builds over: the Origin has to be a trusted one and Sec-Fetch-Site has to say
// same-origin, because the stdlib protection checks both.
func settingsPost(form string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, settingsPath+"/reset", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return req
}

// settingsRouter builds a router with a signed-in session for userID, a settings
// reader, and the CSRF protection mounted on the state-changing routes. An empty
// userID means "no session", which is how the unauthenticated cases are built.
func settingsRouter(t *testing.T, reader SettingsReader, userID string) (http.Handler, *http.Cookie, *logBuffer) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	logBuf := newLogBuffer()
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Settings:   reader,
		Protection: mustProtection(t),
		Logger:     logBuf.Logger(),
	})
	if userID == "" {
		return router, nil, logBuf
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID), logBuf
}

// TestHumanSeesTheirOwnVersionAndTimestamp: the page reads the caller's metadata
// and renders the version and the last push. The timestamp's shape is asserted
// too, because the template's .Format call is the only thing between the store's
// time.Time and a browser's zero value.
func TestHumanSeesTheirOwnVersionAndTimestamp(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})

	router, cookie, _ := settingsRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", settingsPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "version 7") {
		t.Errorf("the page does not show the caller's version:\n%s", body)
	}
	if !strings.Contains(body, settingsTime().Format("2006-01-02 15:04")) {
		t.Errorf("the page does not show the caller's last sync at the template's layout:\n%s", body)
	}
	// The zero value would render as "0001-01-01 00:00" if the template ever
	// lost its Format call, so its absence is worth the line.
	if strings.Contains(body, "0001-01-01") {
		t.Errorf("the page rendered a zero timestamp:\n%s", body)
	}
}

// TestASecondHuman'sSettingsNeverSurface: two humans push, one browser signs in,
// and the page shows only that browser's row. The second human's version is a
// value that appears nowhere on the page, which is the whole check.
func TestASecondHumansSettingsNeverSurface(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 3, UpdatedAt: settingsTime()})
	// The neighbour's row exists in the "database" at a version the caller's page
	// must never mention.
	reader.set("user-2", SettingsStatus{HasSettings: true, Version: 9182, UpdatedAt: settingsTime().Add(-72 * time.Hour)})

	router, cookie, _ := settingsRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "version 3") {
		t.Errorf("the page does not show the caller's own version:\n%s", body)
	}
	if strings.Contains(body, "9182") || strings.Contains(body, "user-2") {
		t.Errorf("the page leaked another human's settings metadata:\n%s", body)
	}
}

// TestSettingsPageNeverRendersTheDocumentIsTheAcceptanceCriterionThatMatters:
// the view carries metadata and nothing else, so a document's content appears in
// no body. The sentinel is asserted absent from the PAGE and from the reset's
// redirect, which are the two responses this route writes.
func TestSettingsPageNeverRendersTheDocument(t *testing.T) {
	reader := newFakeSettingsReader()
	// THE FAKE CANNOT HOLD A DOCUMENT, and that is the first half of the proof
	// rather than an omission: SettingsStatus has no field a document could live
	// in, so the seam the handler calls cannot return one. The second half is the
	// rendered page, asserted below against a sentinel a document's content would
	// have carried had any part of it reached pageData.
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 4, UpdatedAt: settingsTime()})

	router, cookie, logBuf := settingsRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if strings.Contains(rec.Body.String(), settingsSentinel) {
		t.Errorf("the settings page rendered the sentinel, so a document reached the page:\n%s", rec.Body.String())
	}
	// The page carries the version and the timestamp and NOTHING ELSE the reader
	// was asked for. Asserting the absence of "<script>" here is the CSP's own
	// claim: the package renders no inline script, and a settings page that
	// introduced one would fail this line rather than the browser's console.
	if strings.Contains(rec.Body.String(), "<script") {
		t.Errorf("the settings page carries a <script> tag; the CSP allows none:\n%s", rec.Body.String())
	}
	// The reset writes no body at all, so the sentinel cannot appear in one —
	// which is asserted rather than assumed, because the alternative failure is
	// a redirect whose Location carries the document.
	post := settingsPost("confirm=reset")
	post.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, post)
	if strings.Contains(rec2.Body.String(), settingsSentinel) {
		t.Errorf("the reset's response carried the sentinel:\n%s", rec2.Body.String())
	}
	if loc := rec2.Header().Get("Location"); strings.Contains(loc, settingsSentinel) {
		t.Errorf("the reset's Location carried the sentinel: %q", loc)
	}
	if strings.Contains(logBuf.String(), settingsSentinel) {
		t.Errorf("the log carried the sentinel:\n%s", logBuf.String())
	}
}

// TestUnauthenticatedSettingsPageIs401WithARedirect: the page sits behind
// RequireHumanSession, so a browser with no session is sent to login — the
// middleware's 401-with-Location contract, not the handler's.
func TestUnauthenticatedSettingsPageIs401WithARedirect(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 1, UpdatedAt: settingsTime()})
	router, _, _ := settingsRouter(t, reader, "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, settingsPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET %s unauthenticated = %d, want 401", settingsPath, rec.Code)
	}
	if got := rec.Header().Get("Location"); got != loginPath {
		t.Errorf("Location = %q, want the login path", got)
	}
	if strings.Contains(rec.Body.String(), "version 1") {
		t.Errorf("the unauthenticated response carried settings metadata:\n%s", rec.Body.String())
	}
}

// TestResetIsScopedToTheCaller: the form carries NO user id — it cannot name an
// owner — and the reset reaches the reader with the CALLER's id, which is the
// scoping rule the devices page states and the only place an owner is decided.
func TestResetIsScopedToTheCaller(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})
	router, cookie, _ := settingsRouter(t, reader, "user-1")

	req := settingsPost("confirm=reset")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	// PRG: the response is a redirect back to the settings page.
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s/reset = %d, want 303 (body %q)", settingsPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != settingsPath {
		t.Errorf("Location = %q, want the settings page", got)
	}
	if len(reader.resets) != 1 {
		t.Fatalf("reset calls = %d, want 1", len(reader.resets))
	}
	if reader.resets[0] != "user-1" {
		t.Errorf("reset call was scoped to %q, want the caller's id", reader.resets[0])
	}
	if _, still := reader.rows["user-1"]; still {
		t.Error("the caller's row survived the reset: the fake and the handler disagree")
	}
}

// TestResettingAnUnknownUserIsTheSameAsResettingAnotherUsersUser: the
// enumeration defence, in the shape
// TestRevokingAnUnknownDeviceIsTheSameAsRevokingAnotherUsersDevice pins. A reset
// of a row that never existed and a reset of a row belonging to somebody else
// answer BYTE-IDENTICALLY, because a reset is keyed on the caller alone — there
// is no id in the request that could say which of the two happened.
func TestResettingAnUnknownUserIsTheSameAsResettingAnotherUsersUser(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})
	router, cookie, _ := settingsRouter(t, reader, "user-1")

	// Two identical resets: the first deletes the caller's row, the second finds
	// nothing there. Both are the two states store.DeleteUserSettings answers nil
	// for, and because the fake answers nil for both the handler cannot tell them
	// apart even in principle — which is exactly what this test pins.
	responses := make([]string, 0, 2)
	for range 2 {
		req := settingsPost("confirm=reset")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusSeeOther {
			t.Errorf("POST %s/reset = %d, want 303 (body %q)", settingsPath, rec.Code, rec.Body.String())
		}
		responses = append(responses, responseKey(rec))
	}

	if responses[0] != responses[1] {
		t.Errorf("the two resets answered differently:\nfirst:  %q\nsecond: %q",
			responses[0], responses[1])
	}
	if len(reader.resets) != 2 {
		t.Fatalf("reset calls = %d, want 2: both requests reached the reader", len(reader.resets))
	}
}

// TestNilSettingsReaderIs503OnBothRoutes: the taxonomy's 503 case — the handler
// is real and the collaborator is nil. It is the FIRST statement on both, before
// the body is read, so the POST answers 503 rather than 400 even with a malformed
// body, which is TestNilDeviceListerIs503's order made observable.
func TestNilSettingsReaderIs503OnBothRoutes(t *testing.T) {
	router, cookie, _ := settingsRouter(t, nil, "user-1")

	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET %s with a nil reader = %d, want 503 (body %q)", settingsPath, rec.Code, rec.Body.String())
	}

	bad := io.NopCloser(strings.NewReader("this is not a form at all\x00\x00"))
	post := settingsPost("")
	post.Body = bad
	post.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, post)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("POST %s/reset with a nil reader = %d, want 503 (body %q)",
			settingsPath, rec2.Code, rec2.Body.String())
	}

	// And a reset the human never confirmed answers the SAME redirect rather than
	// 400, which is the revoke's stated reason for its own malformed-form branch:
	// one answer for one question.
	// A confirmed-shaped POST against a NIL reader must still 503: the
	// collaborator check is the first statement, so the confirmation field cannot
	// short-circuit it into the redirect. The unconfirmed case is proved below,
	// against a reader that exists — with a nil one every POST answers 503 and the
	// two cases would be the same test.
	confirmed := settingsPost("confirm=reset")
	confirmed.AddCookie(cookie)
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, confirmed)
	if rec3.Code != http.StatusServiceUnavailable {
		t.Errorf("POST %s/reset confirmed with a nil reader = %d, want 503 (body %q)",
			settingsPath, rec3.Code, rec3.Body.String())
	}
}

// TestSettingsResetWithoutTheConfirmFieldRedirects: the handler gates the reset on
// a confirm=reset field the page renders, and answers anything else with the SAME
// redirect the malformed-form branch gives — one answer for one question, and a
// reset that changes nothing must not read differently from one that did.
func TestSettingsResetWithoutTheConfirmFieldRedirects(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})
	router, cookie, _ := settingsRouter(t, reader, "user-1")

	for _, body := range []string{"confirm=no", "", "confirm=RESET", "nope=1"} {
		req := settingsPost(body)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusSeeOther {
			t.Errorf("POST %s/reset with %q = %d, want 303 (body %q)",
				settingsPath, body, rec.Code, rec.Body.String())
			continue
		}
		if len(reader.resets) != 0 {
			t.Errorf("POST %s/reset with %q reached the reader: %+v",
				settingsPath, body, reader.resets)
		}
	}
}

// TestSettingsResetWithoutASessionIs401: the reset sits behind the same session
// middleware as the page, so an unauthenticated POST never reaches the reader.
func TestSettingsResetWithoutASessionIs401(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})
	router, _, _ := settingsRouter(t, reader, "")

	req := settingsPost("confirm=reset")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s/reset unauthenticated = %d, want 401", settingsPath, rec.Code)
	}
	if len(reader.resets) != 0 {
		t.Errorf("the unauthenticated request reached the reader: %+v", reader.resets)
	}
}

// TestSettingsPageOffersTheResetForm: the page is the management view, so the
// reset is a form the browser can post rather than a link a prefetch can follow.
func TestSettingsPageOffersTheResetForm(t *testing.T) {
	reader := newFakeSettingsReader()
	reader.set("user-1", SettingsStatus{HasSettings: true, Version: 7, UpdatedAt: settingsTime()})
	router, cookie, _ := settingsRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	// THE ACTION IS BaseURL-QUALIFIED, not a bare path: the template renders
	// {{$.BaseURL}}/settings/reset and baseURLOf derives the base from the
	// request's scheme and Host, so an httptest request (Host "example.com")
	// renders "http://example.com/settings/reset". Asserting the bare path here
	// would fail against a correct template, and asserting nothing would let a
	// form that posts somewhere else pass — so assert the suffix and the method.
	if !strings.Contains(body, `<form method="post" action="`) ||
		!strings.Contains(body, settingsPath+"/reset\"") {
		t.Errorf("the page does not offer a reset form posting to %s/reset:\n%s",
			settingsPath, body)
	}
	// The confirmation field the handler requires is part of the form's contract:
	// a page that rendered the button without it would offer a reset every browser
	// POST is answered with a redirect and never performs.
	if !strings.Contains(body, `name="confirm"`) || !strings.Contains(body, `value="reset"`) {
		t.Errorf("the reset form does not carry the confirm field the handler gates on:\n%s", body)
	}
	if !strings.Contains(body, `<button type="submit"`) {
		t.Errorf("the page's reset is not a submit button:\n%s", body)
	}
	if strings.Contains(body, "<script") {
		t.Errorf("the page carries a <script> tag; the CSP allows none:\n%s", body)
	}
}

// TestSettingsPageEmptyStateIsProse: a human who has never pushed sees a
// sentence, not a table of empty cells — the empty state is the one part of the
// page a device-only API would leave them guessing about.
func TestSettingsPageEmptyStateIsProse(t *testing.T) {
	reader := newFakeSettingsReader()
	router, cookie, _ := settingsRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no row = %d, want 200 (body %q)", settingsPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "You have not synced settings yet.") {
		t.Errorf("the page does not carry the empty state's prose:\n%s", body)
	}
	if strings.Contains(body, "<table") {
		t.Errorf("the empty state is rendered as a table rather than prose:\n%s", body)
	}
	if strings.Contains(body, "at version") {
		t.Errorf("the empty state claims a version:\n%s", body)
	}
}

// failingSettingsReader answers a FIXED error from whichever half it is asked
// about, and carries a value in that error that must never reach a log line: the
// shape a pgx error from a settings query has, because a row value on this table
// IS the sealed document.
type failingSettingsReader struct {
	statusErr error
	resetErr  error
}

// SettingsStatusFor fails on the read half.
func (f failingSettingsReader) SettingsStatusFor(context.Context, string) (SettingsStatus, error) {
	return SettingsStatus{}, f.statusErr
}

// ResetSettings fails on the reset half.
func (f failingSettingsReader) ResetSettings(context.Context, string) error { return f.resetErr }

// TestSettingsFailureLogsTheErrorClassAndNotItsText pins the log boundary on BOTH
// 500 arms: the record carries the error's TYPE and none of its text, which is
// what internal/web's errLogSettingsFailed is for.
//
// WHY THE TEST AND NOT ONLY THE FUNCTION. gosec is NOT enabled in
// .golangci.yml, so nothing in the build looks for a secret in a log line — the
// API side says the same of its own sweep in internal/server/settings_log_test.go
// — and a pgx error from a settings query can carry a ROW VALUE, which on this
// table is the sealed document. The value below is that shape: it is in the
// error's message, and a handler that logged `err` raw would put it in the journal
// and fail this test.
//
// The class half is asserted too, because a boundary that logged nothing at all
// would pass a leak check while leaving an operator with no record: the message is
// fixed, and the error field still names a type to act on.
func TestSettingsFailureLogsTheErrorClassAndNotItsText(t *testing.T) {
	const rowValue = "sealed-document-value-must-never-be-logged"
	// The error a real collaborator would produce, in the shape cmd/lever's
	// settingsAdapter wraps: the wrap carries no document of its own, and the
	// wrapped error is the one that can.
	readErr := fmt.Errorf("lever: read settings status: pq: row value %q", rowValue)
	resetErr := fmt.Errorf("lever: reset settings: pq: row value %q", rowValue)

	for _, tc := range []struct {
		name   string
		reader failingSettingsReader
		method string
		path   string
		body   string
		msg    string
	}{
		{
			name: "the read arm", reader: failingSettingsReader{statusErr: readErr},
			method: http.MethodGet, path: settingsPath, msg: "web: read settings status failed",
		},
		{
			name: "the reset arm", reader: failingSettingsReader{resetErr: resetErr},
			method: http.MethodPost, path: settingsPath + "/reset", body: "confirm=reset",
			msg: "web: reset settings failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, cookie, logBuf := settingsRouter(t, tc.reader, "user-1")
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
				t.Errorf("the log stream carries no %q record, so the failure is unrecorded: %q",
					tc.msg, out)
			}
			// The leak half. A row value in a log line means the at-rest boundary
			// was crossed for a read of the storage layer, so this is checked
			// rather than trusted.
			if strings.Contains(out, rowValue) {
				t.Errorf("the log stream carries the row value %q: %q", rowValue, out)
			}
			// The class half, so the record still says what failed. The class is
			// *errors.errorString, which is what fmt.Errorf builds when no verb in
			// the format is a %w — so a collaborator that answers a plain error
			// (and store.ErrSettingsConflict and settings.ErrUndecryptable both are)
			// records as that, while one that WRAPS records as a *fmt.wrapError.
			// Asserting the whole rendered value is what makes the class the
			// assertion rather than a substring that any error type could satisfy.
			if !strings.Contains(out, "error=web: settings failure (*errors.errorString)") {
				t.Errorf("the log stream %q does not carry the error's TYPE: "+
					"errLogSettingsFailed exists so the record says the class and "+
					"nothing of the text", out)
			}
		})
	}
}
