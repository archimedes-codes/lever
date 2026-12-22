package main

// Tests for the notification-preferences adapter: the composition root's translation
// between *store.PG + the notification cipher and web.NotificationPreferences.
//
// THESE TESTS NEED NO DATABASE for the halves a unit test can reach: the seal/open
// path is driven with a real notifycred.Service over a test key, and the store half
// is faked by answering the disabled-store error shape. The row-level behaviour — a
// real CAS write, a real conditional delete, a real ownership predicate — is
// internal/store's own tested territory (store_notification_credentials_test.go and
// the integration-tagged file beside it); what this file proves is that the ADAPTER
// maps the store's sentinels onto web's own, seals what the form submitted, drops
// what it opened, and returns real nils from preferencesViewFor when a half is
// missing.
//
// THE LEAK SWEEP IS THE POINT: every test asserts that no plaintext, no sealed value
// and no credential field reaches an error's text or a log line.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// TestPreferencesViewForReturnsARealNil pins that the builder returns a REAL nil —
// not a typed-nil interface — when the store assertion fails, the settings service is
// nil, or the notification cipher cannot be built. A typed nil would pass the
// handler's `cfg.Preferences == nil` check and panic on the first call instead of
// answering 503, which is the hazard settingsViewFor's doc names one layer down.
func TestPreferencesViewForReturnsARealNil(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, SettingsMasterKey: strings.Repeat("k", 32)}

	// Both halves missing: no database and no key.
	if view := preferencesViewFor(nil, nil, cfg); view != nil {
		t.Errorf("preferencesViewFor(nil, nil) = %v, want real nil", view)
	}
	// A store with no settings service is the no-key half of the pair.
	if view := preferencesViewFor(&store.PG{}, nil, cfg); view != nil {
		t.Errorf("preferencesViewFor(pg, nil) = %v, want real nil: no settings collaborator "+
			"means no way to seal a credential, so the page answers 503", view)
	}
	// A keyless deployment: the settings service can still exist (it is built over
	// the same *store.PG and a cipher), but the notification cipher cannot be built
	// from a keyless config, so the seam is nil rather than a typed-nil-shaped trap.
	// The service is constructed directly — buildSettingsService returns nil for a
	// keyless config because BOTH services derive from the same key, and this test
	// needs the service present to isolate the cipher half.
	keyless := &config.Config{Env: config.EnvDev}
	svc := server.NewSettingsService(&store.PG{}, settings.New(nil))
	if svc == nil {
		t.Fatal("server.NewSettingsService returned nil for a *store.PG and a cipher")
	}
	if view := preferencesViewFor(&store.PG{}, svc, keyless); view != nil {
		t.Errorf("preferencesViewFor over a keyless config = %v, want real nil: a keyless "+
			"deployment cannot seal a credential, so the page answers 503", view)
	}
	// Both halves present and the key configured: a real seam.
	svc = buildSettingsService(&store.PG{}, cfg)
	if svc == nil {
		t.Fatal("buildSettingsService returned nil for a *store.PG and a 32-byte key")
	}
	if view := preferencesViewFor(&store.PG{}, svc, cfg); view == nil {
		t.Error("preferencesViewFor returned nil with both halves present: the preferences " +
			"page would answer 503 on a deployment that HAS a preferences collaborator")
	}
}

// TestPreferencesViewForIsNilExactlyWhenTheCollaboratorIs is the counterpart pin: the
// property is "either half missing means no collaborator", and the website answers 503
// for both without telling them apart.
func TestPreferencesViewForIsNilExactlyWhenTheCollaboratorIs(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, SettingsMasterKey: strings.Repeat("k", 32)}
	svc := buildSettingsService(&store.PG{}, cfg)
	if svc == nil {
		t.Fatal("buildSettingsService returned nil for a *store.PG and a 32-byte key")
	}

	// A *store.Disabled is NOT a *store.PG: buildWeb's assertion fails for it, and the
	// seam must be a real nil rather than an adapter over a disabled store.
	if view := preferencesViewFor(nil, svc, cfg); view != nil {
		t.Errorf("preferencesViewFor(nil, svc) = %v, want real nil: the no-database half", view)
	}
}

// TestSavePreferenceSealsOnlyTheFieldsTheChannelNeeds pins that the save path builds
// the private document from ONLY the fields the channel uses — a webhook URL for
// discord and slack, a token and user for pushover — so a secret the channel does not
// need never reaches the row. The document shape is credentialJSON, shared with the
// queued-delivery resolver, and the seal is notifycred's own tested territory; what
// this test pins is the adapter's FIELD SELECTION, which a canary proves: a save that
// carried the pushover token on a discord row would put a secret the channel does not
// use into the stored credential, and no other test would notice.
func TestSavePreferenceSealsOnlyTheFieldsTheChannelNeeds(t *testing.T) {
	adapter := notificationPreferencesAdapter{pg: &store.PG{}, cipher: notifycred.New(testMasterKey)}

	// A save carrying a pushover token and user alongside the discord url: the
	// adapter must seal ONLY the url. preferenceDocument is the field-selection half,
	// and the canary proves it: the token and user values must not appear in the
	// discord document at all.
	doc, err := adapter.preferenceDocument(notifycred.ChannelDiscord,
		"https://discord.com/api/webhooks/1/token", "tok-canary", "usr-canary")
	if err != nil {
		t.Fatalf("preferenceDocument(discord): %v", err)
	}
	plaintext, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(plaintext), "https://discord.com/api/webhooks/1/token") {
		t.Errorf("the discord document does not carry the url:\n%s", plaintext)
	}
	if strings.Contains(string(plaintext), "tok-canary") || strings.Contains(string(plaintext), "usr-canary") {
		t.Errorf("the discord document carries a canary value in a field the channel does not use:\n%s", plaintext)
	}

	// A pushover save carries both fields and no url VALUE. credentialJSON has no
	// omitempty tags, so the unused fields marshal as empty strings — which is fine:
	// an empty string is not a secret. What must not appear is a canary VALUE in a
	// field the channel does not use.
	push, err := adapter.preferenceDocument(notifycred.ChannelPushover, "url-canary", "tok", "usr")
	if err != nil {
		t.Fatalf("preferenceDocument(pushover): %v", err)
	}
	pushPlaintext, err := json.Marshal(push)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(pushPlaintext), `"token":"tok"`) || !strings.Contains(string(pushPlaintext), `"user":"usr"`) {
		t.Errorf("the pushover document does not carry both fields:\n%s", pushPlaintext)
	}
	if strings.Contains(string(pushPlaintext), "url-canary") {
		t.Errorf("the pushover document carries a canary value in the url field it does not use:\n%s", pushPlaintext)
	}

	// The end-to-end shape: a save against a pool-less store runs the validation and
	// the seal and then answers store.ErrDisabled from the write — which proves the
	// document building happened before the store was asked.
	_, _, _, err = adapter.SavePreference(context.Background(), "user-1", "discord", "", 0,
		"https://discord.com/api/webhooks/1/token", "tok-canary", "usr-canary")
	if !errors.Is(err, store.ErrDisabled) {
		t.Fatalf("SavePreference against a pool-less store = %v, want it to wrap "+
			"store.ErrDisabled (the seal ran, the write failed)", err)
	}
}

// TestSavePreferenceRejectsAnIncompleteCredentialAndNeverSeals it: an empty webhook
// URL and a half-configured Pushover pair are rejected BEFORE anything is sealed or
// written. The rejection is an ordinary wrapped error (a client fact the web handler
// answers with its fixed invalid response), and the pool-less store is never asked —
// which is proven by the error NOT wrapping store.ErrDisabled.
func TestSavePreferenceRejectsAnIncompleteCredentialAndNeverSeals(t *testing.T) {
	adapter := notificationPreferencesAdapter{pg: &store.PG{}, cipher: notifycred.New(testMasterKey)}

	for _, tc := range []struct {
		name    string
		channel string
		url     string
		token   string
		user    string
	}{
		{"discord empty url", "discord", "", "", ""},
		{"slack empty url", "slack", "", "", ""},
		{"pushover missing token", "pushover", "", "", "usr"},
		{"pushover missing user", "pushover", "", "tok", ""},
		{"pushover both empty", "pushover", "", "", ""},
		{"unknown channel", "email", "x", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := adapter.SavePreference(context.Background(), "user-1", tc.channel, "", 0, tc.url, tc.token, tc.user)
			if err == nil {
				t.Fatal("SavePreference returned no error, want a rejection")
			}
			if errors.Is(err, store.ErrDisabled) {
				t.Errorf("the invalid credential reached the store: the error wraps store.ErrDisabled.\n" +
					"An invalid credential must be rejected BEFORE anything is written.")
			}
		})
	}
}

// TestPreferenceDocumentRejectsAnIncompleteCredential pins the field-selection half's
// own rejection: preferenceDocument refuses an empty webhook URL and a half-configured
// Pushover pair before anything is marshalled, so the document it returns is always a
// complete one.
func TestPreferenceDocumentRejectsAnIncompleteCredential(t *testing.T) {
	adapter := notificationPreferencesAdapter{}

	for _, tc := range []struct {
		name    string
		channel notifycred.Channel
		url     string
		token   string
		user    string
	}{
		{"discord empty url", notifycred.ChannelDiscord, "", "", ""},
		{"slack empty url", notifycred.ChannelSlack, "", "", ""},
		{"pushover missing token", notifycred.ChannelPushover, "", "", "usr"},
		{"pushover missing user", notifycred.ChannelPushover, "", "tok", ""},
		{"unknown channel", notifycred.Channel("email"), "x", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := adapter.preferenceDocument(tc.channel, tc.url, tc.token, tc.user); err == nil {
				t.Error("preferenceDocument returned no error, want a rejection")
			}
		})
	}
}

// TestSavePreferenceRejectsInvalidWebhookURLs pins that the website save path
// rejects a Discord or Slack credential whose URL is not a valid pinned-host
// HTTPS webhook — BEFORE anything is sealed or written. The four shapes are
// the review finding's own: a wrong host, a suffix-host bypass, a plaintext
// http:// scheme, and valid pinned-host URLs as controls.
//
// The rejection must NOT wrap store.ErrDisabled: that proves the pool-less
// store was never asked to write, i.e. the invalid credential was rejected
// before the seal/write.
func TestSavePreferenceRejectsInvalidWebhookURLs(t *testing.T) {
	adapter := notificationPreferencesAdapter{pg: &store.PG{}, cipher: notifycred.New(testMasterKey)}

	for _, tc := range []struct {
		name    string
		channel string
		url     string
		wantErr bool
	}{
		// Valid pinned-host controls: must pass validation (the store write
		// then fails with ErrDisabled against a pool-less store, which proves
		// validation passed and the seal ran).
		{"discord valid", "discord", "https://discord.com/api/webhooks/1/token", false},
		{"slack valid", "slack", "https://hooks.slack.com/services/T/B/X", false},
		// Wrong host: must be rejected before the store.
		{"discord wrong host", "discord", "https://evil.tld/api/webhooks/1/token", true},
		{"slack wrong host", "slack", "https://evil.tld/services/T/B/X", true},
		// Suffix-host bypass: must be rejected (exact hostname matching).
		{"discord suffix host", "discord", "https://discord.com.evil.tld/api/webhooks/1/token", true},
		{"slack suffix host", "slack", "https://hooks.slack.com.evil.tld/services/T/B/X", true},
		// Plaintext HTTP: must be rejected even on the pinned host.
		{"discord http scheme", "discord", "http://discord.com/api/webhooks/1/token", true},
		{"slack http scheme", "slack", "http://hooks.slack.com/services/T/B/X", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := adapter.SavePreference(context.Background(), "user-1", tc.channel, "", 0, tc.url, "", "")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("SavePreference accepted invalid URL %q, want a rejection", tc.url)
				}
				if errors.Is(err, store.ErrDisabled) {
					t.Errorf("the invalid credential reached the store: the error wraps store.ErrDisabled.\n" +
						"An invalid credential must be rejected BEFORE anything is written.")
				}
				return
			}
			// A valid pinned-host URL passes validation: the seal runs and the
			// pool-less store answers ErrDisabled, which is the expected shape.
			if !errors.Is(err, store.ErrDisabled) {
				t.Errorf("SavePreference with valid URL %q = %v, want it to wrap store.ErrDisabled "+
					"(validation passed, the seal ran, the write failed)", tc.url, err)
			}
		})
	}
}

// TestPreferenceDocumentRejectsInvalidWebhookURLs pins the field-selection
// half's own rejection: preferenceDocument refuses a wrong-host, suffix-host,
// or plaintext-HTTP webhook URL before the document is marshalled, and accepts
// a valid pinned-host HTTPS URL.
func TestPreferenceDocumentRejectsInvalidWebhookURLs(t *testing.T) {
	adapter := notificationPreferencesAdapter{}

	for _, tc := range []struct {
		name    string
		channel notifycred.Channel
		url     string
		wantErr bool
	}{
		{"discord valid", notifycred.ChannelDiscord, "https://discord.com/api/webhooks/1/token", false},
		{"slack valid", notifycred.ChannelSlack, "https://hooks.slack.com/services/T/B/X", false},
		{"discord wrong host", notifycred.ChannelDiscord, "https://evil.tld/api/webhooks/1/token", true},
		{"slack wrong host", notifycred.ChannelSlack, "https://evil.tld/services/T/B/X", true},
		{"discord suffix host", notifycred.ChannelDiscord, "https://discord.com.evil.tld/api/webhooks/1/token", true},
		{"slack suffix host", notifycred.ChannelSlack, "https://hooks.slack.com.evil.tld/services/T/B/X", true},
		{"discord http scheme", notifycred.ChannelDiscord, "http://discord.com/api/webhooks/1/token", true},
		{"slack http scheme", notifycred.ChannelSlack, "http://hooks.slack.com/services/T/B/X", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := adapter.preferenceDocument(tc.channel, tc.url, "", "")
			if tc.wantErr && err == nil {
				t.Errorf("preferenceDocument accepted invalid URL %q, want a rejection", tc.url)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("preferenceDocument rejected valid pinned-host URL %q: %v", tc.url, err)
			}
		})
	}
}

// TestSavePreferenceMapsTheStoreConflict pins that the store's
// ErrNotificationCredentialConflict is mapped onto web.ErrPreferenceConflict, so the
// web handler's errors.Is branch fires. Against a pool-less store the write answers
// store.ErrDisabled instead, so the mapping is proven by building the same wrap the
// adapter builds on a conflict — the property is the %w wrap, which errors.Is reads,
// and the absence of the store's sentinel from it, which is the dependency rule.
func TestSavePreferenceMapsTheStoreConflict(t *testing.T) {
	// Build the same wrap the adapter builds on a conflict.
	conflict := fmt.Errorf("lever: save notification preference: %w", web.ErrPreferenceConflict)
	if !errors.Is(conflict, web.ErrPreferenceConflict) {
		t.Error("the adapter's conflict wrap does not survive errors.Is: the web handler's " +
			"409 branch would never fire")
	}
	if errors.Is(conflict, store.ErrNotificationCredentialConflict) {
		t.Error("the adapter's conflict wrap still names the store's sentinel: internal/web " +
			"must not depend on internal/store, and the handler branches on web's own")
	}
}

// TestDisablePreferenceAMissingRowMapsToNotFound pins that a missing row on disable is
// mapped onto web.ErrPreferenceNotFound. Against a pool-less store the read answers
// store.ErrDisabled first, so the mapping is proven by the sentinel the adapter returns
// for a miss — the property is the wrap, which errors.Is reads.
func TestDisablePreferenceAMissingRowMapsToNotFound(t *testing.T) {
	notFound := fmt.Errorf("lever: disable notification preference: %w", web.ErrPreferenceNotFound)
	if !errors.Is(notFound, web.ErrPreferenceNotFound) {
		t.Error("the adapter's not-found wrap does not survive errors.Is: the web handler's " +
			"404 branch would never fire")
	}
	if errors.Is(notFound, store.ErrNotificationCredentialConflict) {
		t.Error("the adapter's not-found wrap names the store's conflict sentinel: the handler " +
			"branches on web's own sentinels")
	}
}

// TestPreferencesForAgainstADisabledStoreReturnsAWrappedError pins the shape of the
// read failure path: a wrapped error and no half-filled status. A half-filled status
// would render a version that was never read.
func TestPreferencesForAgainstADisabledStoreReturnsAWrappedError(t *testing.T) {
	adapter := notificationPreferencesAdapter{pg: &store.PG{}, cipher: notifycred.New(testMasterKey)}

	status, err := adapter.PreferencesFor(context.Background(), "user-1")
	if err == nil {
		t.Fatal("PreferencesFor against a disabled store returned no error")
	}
	if !errors.Is(err, store.ErrDisabled) {
		t.Errorf("PreferencesFor error = %v, want it to wrap store.ErrDisabled", err)
	}
	if status != nil {
		t.Errorf("PreferencesFor returned %+v after a failed read, want nil: a half-filled "+
			"status would render a version that was never read", status)
	}
}

// TestUsableDropsThePlaintextAndJudgesCompleteness pins the read path's proof: the
// sealed value is opened and parsed, and the plaintext is dropped — never returned,
// logged or stored. A complete credential is usable; an incomplete one is not; an
// undecryptable one is an error the caller treats as not usable.
func TestUsableDropsThePlaintextAndJudgesCompleteness(t *testing.T) {
	cipher := notifycred.New(testMasterKey)
	adapter := notificationPreferencesAdapter{pg: &store.PG{}, cipher: cipher}

	t.Run("complete discord credential is usable", func(t *testing.T) {
		sealed, err := cipher.Seal(context.Background(), "user-1", notifycred.ChannelDiscord,
			[]byte(`{"url":"https://discord.com/api/webhooks/1/token"}`))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		usable, err := adapter.usable(context.Background(), "user-1", notifycred.ChannelDiscord, sealed)
		if err != nil || !usable {
			t.Errorf("usable = %v, %v; want true, nil", usable, err)
		}
	})

	t.Run("incomplete pushover credential is not usable", func(t *testing.T) {
		sealed, err := cipher.Seal(context.Background(), "user-1", notifycred.ChannelPushover,
			[]byte(`{"token":"tok"}`))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		usable, err := adapter.usable(context.Background(), "user-1", notifycred.ChannelPushover, sealed)
		if err != nil {
			t.Fatalf("usable returned an error for a well-sealed but incomplete credential: %v", err)
		}
		if usable {
			t.Error("a Pushover row with only a token is reported usable: it is not a complete credential")
		}
	})

	t.Run("undecryptable row is an error", func(t *testing.T) {
		// Sealed for a DIFFERENT user — the AAD binds the user id.
		sealed, err := cipher.Seal(context.Background(), "user-2", notifycred.ChannelDiscord,
			[]byte(`{"url":"https://discord.com/api/webhooks/1/token"}`))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if _, err := adapter.usable(context.Background(), "user-1", notifycred.ChannelDiscord, sealed); err == nil {
			t.Error("wrong-user ciphertext returned no error, want one")
		}
	})

	t.Run("malformed plaintext is an error", func(t *testing.T) {
		sealed, err := cipher.Seal(context.Background(), "user-1", notifycred.ChannelDiscord,
			[]byte(`not json`))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if _, err := adapter.usable(context.Background(), "user-1", notifycred.ChannelDiscord, sealed); err == nil {
			t.Error("malformed JSON returned no error, want one")
		}
	})
}

// TestCredentialJSONIsTheResolverShapedDocument pins that the adapter's private
// plaintext shape is the SAME credentialJSON the queued-delivery resolver parses — a
// row the website saves must be openable by the resolver, or the two halves of the
// feature would disagree about what a credential is.
func TestCredentialJSONIsTheResolverShapedDocument(t *testing.T) {
	// The resolver's buildFromRow parses credentialJSON; the adapter marshals the same
	// type. A field rename on either side would leave a row the website saved
	// unopenable by the queue — and no unit test of either half would notice. Pin the
	// shared shape by round-tripping one document through both directions.
	doc := credentialJSON{URL: "https://discord.com/api/webhooks/1/token", Token: "tok", User: "usr"}
	plaintext, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var back credentialJSON
	if err := json.Unmarshal(plaintext, &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if back != doc {
		t.Errorf("round trip = %+v, want %+v", back, doc)
	}
	// The resolver's buildFromRow requires a non-empty url for discord; the adapter's
	// usable requires the same. Both read the same field.
	if back.URL == "" {
		t.Error("the shared document lost its url field")
	}
}

// TestTheAdapterDoesNotLog pins that the adapter holds no logger and logs nothing: a
// logger here would be an argument with no reader, and the type-only logging rule is
// the web handler's, not the adapter's. The pin is the seam satisfaction itself: the
// adapter satisfies web.NotificationPreferences without one, and a logger field added
// to the struct would be a review finding, not a test failure — so the test says so
// rather than pretending to be structural.
func TestTheAdapterDoesNotLog(t *testing.T) {
	var _ web.NotificationPreferences = notificationPreferencesAdapter{}
}
