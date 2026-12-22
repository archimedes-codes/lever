package main

// Tests for the shared pinned-host webhook URL validation helper in
// notify_webhook_validation.go.
//
// THE RULE THE HELPER PINS: a Discord webhook URL must be HTTPS with host
// exactly discord.com; a Slack webhook URL must be HTTPS with host exactly
// hooks.slack.com. The host match is EXACT EQUALITY on the lowercased
// hostname — never a suffix match — because "discord.com.evil.tld" passes
// HasSuffix(host, "discord.com") and would hand lever's webhook token to an
// attacker's server. The scheme is HTTPS and nothing else, because an http
// URL would post a LIVE WEBHOOK TOKEN IN CLEARTEXT.
//
// The helper lives in cmd/lever (not internal/web, not internal/notify)
// because BOTH composition-root paths — the queue resolver's buildFromRow and
// the website preferences adapter's SavePreference/preferenceDocument — need
// the same rule, and cmd/lever is the one package that may name both
// internal/notify and internal/web without an import cycle.

import (
	"testing"

	"github.com/archimedes-codes/lever/internal/notifycred"
)

// TestValidPinnedWebhookURLAcceptsThePinnedHosts pins that a well-formed HTTPS
// URL on the channel's pinned host is accepted, including an explicit :443
// port (the same host, stripped by Hostname()).
func TestValidPinnedWebhookURLAcceptsThePinnedHosts(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rawURL   string
		wantHost string
	}{
		{"discord pinned host", "https://discord.com/api/webhooks/1/token", "discord.com"},
		{"discord pinned host with port", "https://discord.com:443/api/webhooks/1/token", "discord.com"},
		{"discord pinned host uppercase", "https://DISCORD.COM/api/webhooks/1/token", "discord.com"},
		{"slack pinned host", "https://hooks.slack.com/services/T/B/X", "hooks.slack.com"},
		{"slack pinned host with port", "https://hooks.slack.com:443/services/T/B/X", "hooks.slack.com"},
		// The userinfo is stripped by Hostname(): "https://evil.tld@discord.com/…"
		// posts to discord.com, because the dialer ignores the userinfo. This is
		// the same semantics internal/notify's hostAllowed and internal/web's
		// pinnedWebhookURL have, and it is safe: the token still goes to the
		// pinned host, never to evil.tld.
		{"discord userinfo stripped", "https://evil.tld@discord.com/api/webhooks/1/token", "discord.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !validPinnedWebhookURL(tc.rawURL, tc.wantHost) {
				t.Errorf("validPinnedWebhookURL(%q, %q) = false, want true", tc.rawURL, tc.wantHost)
			}
		})
	}
}

// TestValidPinnedWebhookURLRejectsWrongHost pins that a URL on any host other
// than the pinned one is refused — including a lookalike suffix host, a URL
// with the pinned host in the path, and a userinfo trick.
func TestValidPinnedWebhookURLRejectsWrongHost(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rawURL   string
		wantHost string
	}{
		{"wrong host", "https://evil.tld/api/webhooks/1/token", "discord.com"},
		{"suffix host bypass", "https://discord.com.evil.tld/api/webhooks/1/token", "discord.com"},
		{"pinned host in path", "https://evil.tld/discord.com/api/webhooks/1/token", "discord.com"},
		{"slack wrong host", "https://evil.tld/services/T/B/X", "hooks.slack.com"},
		{"slack suffix bypass", "https://hooks.slack.com.evil.tld/services/T/B/X", "hooks.slack.com"},
		{"empty host", "https:///api/webhooks/1/token", "discord.com"},
		{"not a URL", "not-a-url", "discord.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validPinnedWebhookURL(tc.rawURL, tc.wantHost) {
				t.Errorf("validPinnedWebhookURL(%q, %q) = true, want false", tc.rawURL, tc.wantHost)
			}
		})
	}
}

// TestValidPinnedWebhookURLRejectsPlaintextHTTP pins that an http:// URL is
// refused even on the pinned host: all three vendors serve HTTPS, and an http
// URL would post a LIVE WEBHOOK TOKEN IN CLEARTEXT.
func TestValidPinnedWebhookURLRejectsPlaintextHTTP(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rawURL   string
		wantHost string
	}{
		{"http discord", "http://discord.com/api/webhooks/1/token", "discord.com"},
		{"http slack", "http://hooks.slack.com/services/T/B/X", "hooks.slack.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validPinnedWebhookURL(tc.rawURL, tc.wantHost) {
				t.Errorf("validPinnedWebhookURL(%q, %q) = true, want false (plaintext HTTP)", tc.rawURL, tc.wantHost)
			}
		})
	}
}

// TestPinnedWebhookHostForChannel pins the channel-to-host mapping: discord
// pins discord.com, slack pins hooks.slack.com, and pushover (and any unknown
// channel) has no pinned webhook host.
func TestPinnedWebhookHostForChannel(t *testing.T) {
	for _, tc := range []struct {
		channel  notifycred.Channel
		wantHost string
		wantOK   bool
	}{
		{notifycred.ChannelDiscord, "discord.com", true},
		{notifycred.ChannelSlack, "hooks.slack.com", true},
		{notifycred.ChannelPushover, "", false},
		{notifycred.Channel("email"), "", false},
	} {
		t.Run(string(tc.channel), func(t *testing.T) {
			host, ok := pinnedWebhookHostForChannel(tc.channel)
			if ok != tc.wantOK {
				t.Errorf("pinnedWebhookHostForChannel(%q) ok = %v, want %v", tc.channel, ok, tc.wantOK)
			}
			if host != tc.wantHost {
				t.Errorf("pinnedWebhookHostForChannel(%q) host = %q, want %q", tc.channel, host, tc.wantHost)
			}
		})
	}
}
