// The notification-preferences page's RENDERING tests: what the page shows about a
// row's metadata — the channel, the (instance_id, version) snapshot, the
// updated-at timestamp, the
// password-type secret input, and the configured-but-unusable state.
//
// These tests moved out of handlers_notification_preferences_test.go in the same
// commit that grew that file past the 600-line tripwire, per AGENTS.md's rule that
// the split happens in the commit that grows the file. The action matrix stays in
// the original file; the security and leak cases live in
// handlers_notification_preferences_security_test.go.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHumanSeesTheirOwnChannelMetadata: the page reads the caller's rows and renders
// one entry per channel with its configured, enabled, usable, version and updated
// facts. The timestamp's shape is asserted too, because the template's .Format call
// is the only thing between the store's time.Time and a browser's zero value.
func TestHumanSeesTheirOwnChannelMetadata(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{
		Channel: "discord", Configured: true, Enabled: true, Usable: true,
		Version: 7, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime(),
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
		t.Errorf("the page does not carry the caller's version in the form:\n%s", body)
	}
	if !strings.Contains(body, `name="instance_id" value="`+preferencesTestInstanceID+`"`) {
		t.Errorf("the page does not carry the caller's instance id in the form:\n%s", body)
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
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 3, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})
	// The neighbour's row exists in the "database" at a version the caller's page
	// must never mention.
	prefs.set("user-2", ChannelStatus{Channel: "slack", Configured: true, Enabled: true, Usable: true, Version: 9182, InstanceID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", UpdatedAt: preferencesTime()})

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

// TestThePageOffersAPasswordTypeSecretInput: the page is the management view, so the
// credential fields are password-type inputs — a browser must not echo a webhook
// token into a visible text field, into a URL bar or into a autocomplete suggestion.
// The form posts to the preferences path with the action, channel and version fields
// the handler gates on.
func TestThePageOffersAPasswordTypeSecretInput(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 4, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})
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

	// Browser implicit submission activates the first submit button in DOM
	// order. Save must be first so pressing Enter in a replacement credential
	// field saves it rather than clearing the configured row.
	save := strings.Index(body, `name="action" value="save"`)
	clear := strings.Index(body, `name="action" value="clear"`)
	if save < 0 || clear < 0 {
		t.Fatalf("the configured form must offer both Save and Clear:\n%s", body)
	}
	if save > clear {
		t.Errorf("Save appears after Clear; implicit submission would choose Clear:\n%s", body)
	}
}

func TestThePageAssociatesVisibleCredentialLabelsWithInputs(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "pushover", Configured: true, Enabled: true, Usable: true, Version: 4, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: true, Version: 4, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")

	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	body := rec.Body.String()
	for _, association := range []string{
		`<label for="pushover-token">Pushover token</label>`,
		`<input id="pushover-token" type="password" name="token"`,
		`<label for="pushover-user-key">Pushover user key</label>`,
		`<input id="pushover-user-key" type="password" name="user"`,
		`<label for="discord-webhook-url">Webhook URL</label>`,
		`<input id="discord-webhook-url" type="password" name="url"`,
	} {
		if !strings.Contains(body, association) {
			t.Errorf("the page does not render the associated label/input %q:\n%s", association, body)
		}
	}
}

func TestMissingRowRendersEmptyInstanceIdentity(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	router, cookie, _ := preferencesRouter(t, prefs, "user-1")
	req := httptest.NewRequest(http.MethodGet, notificationPreferencesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", notificationPreferencesPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `name="instance_id" value=""`) || !strings.Contains(body, `name="version" value="0"`) {
		t.Errorf("a missing row must render empty instance id and version zero:\n%s", body)
	}
}

// TestThePageShowsAConfiguredButUnusableRowAsSuch: a row that exists but cannot be
// opened (corrupt, re-keyed or incomplete) is shown as configured-but-unusable, never
// as if it were fine — and the page still offers disable and clear against it, which
// need no secret. The usable flag is metadata, and the template renders it as prose.
func TestThePageShowsAConfiguredButUnusableRowAsSuch(t *testing.T) {
	prefs := newFakeNotificationPreferences()
	prefs.set("user-1", ChannelStatus{Channel: "discord", Configured: true, Enabled: true, Usable: false, Version: 4, InstanceID: preferencesTestInstanceID, UpdatedAt: preferencesTime()})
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
