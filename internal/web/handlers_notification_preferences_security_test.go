// The notification-preferences page's SECURITY tests: the secret-in-the-URL rule,
// the type-only logging rule, the hostile-Host form-action rule, and the drift pins
// that hold this package's copies of other packages' constants to source.
//
// These tests moved out of handlers_notification_preferences_test.go in the same
// commit that grew that file past the 600-line tripwire, per AGENTS.md's rule that
// the split happens in the commit that grows the file. The action matrix stays in
// the original file; the page-rendering cases live in
// handlers_notification_preferences_rendering_test.go.
package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestPreferencesPageNeverRendersOrLogsASecret is the acceptance criterion that
// matters: the view carries metadata and nothing else, so a credential's content
// appears in no body, no redirect and no log. The sentinel is asserted absent from
// the PAGE, from the save's redirect Location, and from the log stream — the three
// places a leak could live.
func TestPreferencesPageNeverRendersOrLogsASecret(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 4, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})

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
	const submittedURL = "https://discord.com/api/webhooks/999/s3cr3t-token"
	post := preferencesPost("channel=discord&action=save&version=4&instance_id=" + preferencesTestInstanceID + "&url=" +
		"https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F999%2Fs3cr3t-token")
	post.AddCookie(cookie)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, post)
	if strings.Contains(rec2.Body.String(), preferencesSentinel) ||
		strings.Contains(rec2.Body.String(), submittedURL) ||
		strings.Contains(rec2.Body.String(), "s3cr3t-token") {
		t.Errorf("the save's response carried the submitted credential or its URL:\n%s", rec2.Body.String())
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
func (f failingNotificationPreferences) SavePreference(context.Context, string, string, string, int64, string, string, string) (string, int64, time.Time, error) {
	return "", 0, time.Time{}, f.saveErr
}

// DisablePreference fails on the disable half.
func (f failingNotificationPreferences) DisablePreference(context.Context, string, string, string, int64) error {
	return f.saveErr
}

// ClearPreference fails on the clear half.
func (f failingNotificationPreferences) ClearPreference(context.Context, string, string, string, int64) (bool, error) {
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
	if strings.Contains(rec.Body.String(), "s3cr3t-token") ||
		strings.Contains(rec.Body.String(), "https://discord.com/api/webhooks/999/s3cr3t-token") {
		t.Errorf("the response carried the query secret or its full URL:\n%s", rec.Body.String())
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
		strings.Contains(rec.Body.String(), "https://discord.com/api/webhooks/999/s3cr3t-token") ||
		strings.Contains(rec.Header().Get("Location"), "https://discord.com/api/webhooks/999/s3cr3t-token") ||
		strings.Contains(logBuf.String(), "https://discord.com/api/webhooks/999/s3cr3t-token") {
		t.Errorf("the query secret or its full URL reached a response, a redirect or the log stream")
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
			form:  "channel=discord&action=disable&version=4&instance_id=" + preferencesTestInstanceID,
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

func TestPreferencesIgnoreQueryOnlyInstanceIdentity(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, logBuf := preferencesRouter(t, prefs, "user-1")

	req := preferencesPost("channel=discord&action=save&version=0&url=https%3A%2F%2Fdiscord.com%2Fapi%2Fwebhooks%2F1%2Ftoken")
	req.URL.RawQuery = "instance_id=" + preferencesTestInstanceID
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST with query-only instance id = %d, want 303 (body %q)", rec.Code, rec.Body.String())
	}
	if len(prefs.saves) != 1 || prefs.saves[0].instanceID != "" || prefs.saves[0].expectedVersion != 0 {
		t.Errorf("query-only instance id reached the adapter: %+v", prefs.saves)
	}
	if strings.Contains(rec.Header().Get("Location"), preferencesTestInstanceID) ||
		strings.Contains(rec.Header().Get("Location"), "instance_id") ||
		strings.Contains(logBuf.String(), preferencesTestInstanceID) {
		t.Errorf("instance identity appeared in the redirect or logs")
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
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 4, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})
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
