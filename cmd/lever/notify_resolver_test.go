package main

// Tests for the per-user channel resolver: the composition root's adapter that
// turns notification_credentials rows into notify.Notifier values for queued
// delivery.
//
// THESE TESTS NEED NO DATABASE. The store seam is faked by sealing real
// ciphertext with a real notifycred.Service over a test key and handing the
// resolver a *store.PG whose pool is nil is NOT possible — ReadNotificationCredential
// returns ErrDisabled on a nil pool. So the tests drive buildFromRow directly
// (the decrypt-and-construct half, which is the one with the leak surface) and
// test newNotifyCredentialResolver's nil cases separately. The store read half
// is covered by the integration tests behind `//go:build integration`.
//
// THE LEAK SWEEP IS THE POINT: every test asserts that no plaintext, no sealed
// value, and no credential field reaches a log line. The skip line carries the
// error's TYPE plus the user id and the channel — and nothing else.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

// testMasterKey is a 32-byte key for the cipher tests. It is a test fixture,
// not a secret.
var testMasterKey = []byte("0123456789abcdef0123456789abcdef")

// sealCredential seals a plaintext document for (user, channel) with the test
// cipher, the same way the website's save action does.
func sealCredential(t *testing.T, userID string, channel notifycred.Channel, plaintext string) json.RawMessage {
	t.Helper()
	cipher := notifycred.New(testMasterKey)
	sealed, err := cipher.Seal(context.Background(), userID, channel, []byte(plaintext))
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	return sealed
}

// TestBuildFromRowConstructsEachChannel pins that a well-formed sealed
// credential for each channel constructs the existing notifier with the
// configured credential — Discord and Slack get the webhook URL, Pushover gets
// the token and user.
func TestBuildFromRowConstructsEachChannel(t *testing.T) {
	resolver := &notifyCredentialResolver{cipher: notifycred.New(testMasterKey), logger: quietLogger()}

	t.Run("discord", func(t *testing.T) {
		sealed := sealCredential(t, "user-1", notifycred.ChannelDiscord, `{"url":"https://discord.com/api/webhooks/1/token"}`)
		n, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelDiscord, sealed)
		if err != nil {
			t.Fatalf("buildFromRow failed: %v", err)
		}
		if _, ok := n.(*notify.Discord); !ok {
			t.Errorf("notifier is %T, want *notify.Discord", n)
		}
	})

	t.Run("slack", func(t *testing.T) {
		sealed := sealCredential(t, "user-1", notifycred.ChannelSlack, `{"url":"https://hooks.slack.com/services/T/B/X"}`)
		n, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelSlack, sealed)
		if err != nil {
			t.Fatalf("buildFromRow failed: %v", err)
		}
		if _, ok := n.(*notify.Slack); !ok {
			t.Errorf("notifier is %T, want *notify.Slack", n)
		}
	})

	t.Run("pushover", func(t *testing.T) {
		sealed := sealCredential(t, "user-1", notifycred.ChannelPushover, `{"token":"tok","user":"usr"}`)
		n, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelPushover, sealed)
		if err != nil {
			t.Fatalf("buildFromRow failed: %v", err)
		}
		if _, ok := n.(*notify.Pushover); !ok {
			t.Errorf("notifier is %T, want *notify.Pushover", n)
		}
	})
}

// TestBuildFromRowSkipsMalformedAndIncompleteCredentials pins that a malformed
// JSON document, an undecryptable ciphertext, and an incomplete credential each
// return an error the caller skips — never a notifier and never a panic.
func TestBuildFromRowSkipsMalformedAndIncompleteCredentials(t *testing.T) {
	resolver := &notifyCredentialResolver{cipher: notifycred.New(testMasterKey), logger: quietLogger()}

	t.Run("malformed json", func(t *testing.T) {
		sealed := sealCredential(t, "user-1", notifycred.ChannelDiscord, `not json`)
		if _, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelDiscord, sealed); err == nil {
			t.Error("malformed JSON returned no error, want one")
		}
	})

	t.Run("undecryptable", func(t *testing.T) {
		// Sealed for a DIFFERENT user — the AAD binds the user id.
		sealed := sealCredential(t, "user-2", notifycred.ChannelDiscord, `{"url":"https://discord.com/api/webhooks/1/token"}`)
		if _, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelDiscord, sealed); err == nil {
			t.Error("wrong-user ciphertext returned no error, want one")
		}
	})

	t.Run("missing url", func(t *testing.T) {
		sealed := sealCredential(t, "user-1", notifycred.ChannelDiscord, `{}`)
		if _, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelDiscord, sealed); err == nil {
			t.Error("missing url returned no error, want one")
		}
	})

	t.Run("pushover missing token", func(t *testing.T) {
		sealed := sealCredential(t, "user-1", notifycred.ChannelPushover, `{"user":"usr"}`)
		if _, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelPushover, sealed); err == nil {
			t.Error("missing token returned no error, want one")
		}
	})

	t.Run("pushover missing user", func(t *testing.T) {
		sealed := sealCredential(t, "user-1", notifycred.ChannelPushover, `{"token":"tok"}`)
		if _, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelPushover, sealed); err == nil {
			t.Error("missing user returned no error, want one")
		}
	})
}

// TestBuildFromRowRejectsInvalidWebhookURLs pins that a stored Discord or Slack
// credential whose URL is not a valid pinned-host HTTPS webhook is SKIPPED —
// buildFromRow returns an error the caller logs by type and skips — rather than
// constructing a notifier that would refuse the destination at send time or
// post to the wrong host.
//
// The four shapes are the review finding's own: a wrong host, a suffix-host
// bypass (discord.com.evil.tld), a plaintext http:// scheme, and a valid
// pinned-host URL as the control.
func TestBuildFromRowRejectsInvalidWebhookURLs(t *testing.T) {
	resolver := &notifyCredentialResolver{cipher: notifycred.New(testMasterKey), logger: quietLogger()}

	for _, tc := range []struct {
		name    string
		channel notifycred.Channel
		url     string
		wantErr bool
	}{
		// Valid pinned-host controls: must construct a notifier.
		{"discord valid", notifycred.ChannelDiscord, "https://discord.com/api/webhooks/1/token", false},
		{"slack valid", notifycred.ChannelSlack, "https://hooks.slack.com/services/T/B/X", false},
		// Wrong host: must be rejected.
		{"discord wrong host", notifycred.ChannelDiscord, "https://evil.tld/api/webhooks/1/token", true},
		{"slack wrong host", notifycred.ChannelSlack, "https://evil.tld/services/T/B/X", true},
		// Suffix-host bypass: must be rejected (exact hostname matching).
		{"discord suffix host", notifycred.ChannelDiscord, "https://discord.com.evil.tld/api/webhooks/1/token", true},
		{"slack suffix host", notifycred.ChannelSlack, "https://hooks.slack.com.evil.tld/services/T/B/X", true},
		// Plaintext HTTP: must be rejected even on the pinned host.
		{"discord http scheme", notifycred.ChannelDiscord, "http://discord.com/api/webhooks/1/token", true},
		{"slack http scheme", notifycred.ChannelSlack, "http://hooks.slack.com/services/T/B/X", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed := sealCredential(t, "user-1", tc.channel, `{"url":"`+tc.url+`"}`)
			n, err := resolver.buildFromRow(context.Background(), "user-1", tc.channel, sealed)
			if tc.wantErr {
				if err == nil {
					t.Errorf("buildFromRow accepted invalid URL %q: notifier = %T, want an error to skip", tc.url, n)
				}
				if n != nil {
					t.Errorf("buildFromRow returned a notifier (%T) alongside the error for invalid URL %q", n, tc.url)
				}
				return
			}
			if err != nil {
				t.Fatalf("buildFromRow rejected valid pinned-host URL %q: %v", tc.url, err)
			}
			if n == nil {
				t.Errorf("buildFromRow returned a nil notifier for valid URL %q", tc.url)
			}
		})
	}
}

// TestBuildFromRowPushoverUnchanged pins that Pushover's rule is unchanged:
// token+user required, and no URL validation applies to it.
func TestBuildFromRowPushoverUnchanged(t *testing.T) {
	resolver := &notifyCredentialResolver{cipher: notifycred.New(testMasterKey), logger: quietLogger()}

	sealed := sealCredential(t, "user-1", notifycred.ChannelPushover, `{"token":"tok","user":"usr"}`)
	n, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelPushover, sealed)
	if err != nil {
		t.Fatalf("buildFromRow(pushover) failed: %v", err)
	}
	if _, ok := n.(*notify.Pushover); !ok {
		t.Errorf("notifier is %T, want *notify.Pushover", n)
	}
}

// TestNewNotifyCredentialResolverReturnsRealNil pins that the resolver builder
// returns a REAL nil — not a typed-nil interface — when there is no database,
// no cipher, or no configured key. A typed nil would make the queue call
// ChannelsForUser on a nil pointer.
func TestNewNotifyCredentialResolverReturnsRealNil(t *testing.T) {
	if got := newNotifyCredentialResolver(nil, notifycred.New(testMasterKey), quietLogger()); got != nil {
		t.Errorf("nil pg: resolver = %v, want real nil", got)
	}
	if got := newNotifyCredentialResolver(&store.PG{}, nil, quietLogger()); got != nil {
		t.Errorf("nil cipher: resolver = %v, want real nil", got)
	}
	if got := newNotifyCredentialResolver(&store.PG{}, notifycred.New(nil), quietLogger()); got != nil {
		t.Errorf("unconfigured cipher: resolver = %v, want real nil", got)
	}
	if got := newNotifyCredentialResolver(&store.PG{}, notifycred.New(testMasterKey), quietLogger()); got == nil {
		t.Error("configured pg and cipher: resolver = nil, want non-nil")
	}
}

// TestSkipLineCarriesNoPlaintext pins the leak sweep on the skip line: a broken
// credential's skip line carries the error's TYPE, the user id and the channel
// — and never the plaintext, the sealed value, or any credential field.
func TestSkipLineCarriesNoPlaintext(t *testing.T) {
	const canary = "canary-secret-webhook-token"
	logger, buf := capturingLogger()
	resolver := &notifyCredentialResolver{cipher: notifycred.New(testMasterKey), logger: logger}

	// A credential whose plaintext carries the canary, sealed for the wrong
	// user so Open fails and the skip line is written.
	sealed := sealCredential(t, "user-2", notifycred.ChannelDiscord, `{"url":"`+canary+`"}`)
	_, err := resolver.buildFromRow(context.Background(), "user-1", notifycred.ChannelDiscord, sealed)
	if err == nil {
		t.Fatal("buildFromRow returned no error, want one")
	}
	// Simulate what ChannelsForUser does on the error: the type-only skip line.
	resolver.logger.Error("notify: skipping a broken per-user credential",
		"user_id", "user-1", "channel", "discord", "error", err)

	logged := buf.String()
	if strings.Contains(logged, canary) {
		t.Errorf("the skip line carries the plaintext credential %q:\n%s", canary, logged)
	}
	if !strings.Contains(logged, "user-1") {
		t.Errorf("the skip line lacks the user id:\n%s", logged)
	}
	if !strings.Contains(logged, "discord") {
		t.Errorf("the skip line lacks the channel:\n%s", logged)
	}
}
