package main

// The shared pinned-host webhook URL validation for the composition root's two
// per-user credential paths: the queue resolver's buildFromRow (which turns a
// stored row into a notify.Notifier) and the website preferences adapter's
// SavePreference/preferenceDocument (which seals and writes a credential).
//
// WHY THIS FILE EXISTS IN cmd/lever AND NOT IN internal/web OR internal/notify.
// internal/web may import only internal/config and internal/oidc, so it cannot
// reach internal/notify's unexported hostAllowed; internal/notify must not import
// internal/web or internal/store (ARCHITECTURE.md's dependency rule). cmd/lever is
// the one package that may name both halves of each seam without an import cycle,
// so the rule lives here and both call sites share it. The copy is held to
// internal/notify's own pins (discord.com, hooks.slack.com) by the literals below
// and by internal/web's own source-reading test, so a vendor host change is a
// test failure in one place rather than a silent drift.
//
// THE RULE. A Discord webhook URL must be HTTPS with host exactly discord.com; a
// Slack webhook URL must be HTTPS with host exactly hooks.slack.com. The host
// match is EXACT EQUALITY on the lowercased hostname — never a suffix match —
// because "discord.com.evil.tld" passes HasSuffix(host, "discord.com") and would
// hand lever's webhook token to an attacker's server. The scheme is HTTPS and
// nothing else, because an http URL would post a LIVE WEBHOOK TOKEN IN CLEARTEXT.
//
// THE SECRET NEVER ESCAPES. The validator returns only a boolean; the URL is
// never wrapped into an error's text and never logged, because for Discord and
// Slack the URL path IS the token.

import (
	"net/url"
	"strings"

	"github.com/archimedes-codes/lever/internal/notifycred"
)

// The pinned webhook hosts, one per channel. These are the same literals
// internal/notify pins (discordHost, slackHost) and internal/web pins
// (preferencesDiscordHost, preferencesSlackHost); the dependency rule keeps
// them as separate copies, held to agreement by tests on both sides.
const (
	// pinnedDiscordWebhookHost is the only host a Discord webhook URL may name.
	pinnedDiscordWebhookHost = "discord.com"
	// pinnedSlackWebhookHost is the only host a Slack webhook URL may name.
	pinnedSlackWebhookHost = "hooks.slack.com"
)

// pinnedWebhookHostForChannel returns the only host a webhook URL for channel
// may name, and whether the channel has one at all. Discord pins discord.com
// and Slack pins hooks.slack.com; Pushover (token+user, posted to its own API
// host) and any unknown channel have no pinned webhook host.
func pinnedWebhookHostForChannel(channel notifycred.Channel) (string, bool) {
	switch channel {
	case notifycred.ChannelDiscord:
		return pinnedDiscordWebhookHost, true
	case notifycred.ChannelSlack:
		return pinnedSlackWebhookHost, true
	default:
		return "", false
	}
}

// validPinnedWebhookURL reports whether rawURL is a valid HTTPS URL whose host
// is exactly wantHost.
//
// THE SCHEME IS HTTPS AND NOTHING ELSE: all vendors serve HTTPS, and an http
// URL would post a LIVE WEBHOOK TOKEN IN CLEARTEXT. url.Parse accepts both HTTP
// schemes, so the scheme is refused here rather than left to the parser.
//
// The host is u.Hostname(), which drops the port AND the userinfo: a URL like
// "https://evil.tld@discord.com/…" passes the pin and posts to discord.com —
// the userinfo is ignored by the dialer rather than treated as a host, which is
// safe precisely because Hostname() discards it. The comparison is exact
// equality on the lowercased hostname, never a suffix match, for the reason
// above: "discord.com.evil.tld" passes HasSuffix and would hand the token to an
// attacker's server. An explicit :443 is the same host, so the port is stripped
// rather than rejected. An empty host is refused: url.Parse("https:///x") is not
// an error, and an empty host is not a pinned one.
func validPinnedWebhookURL(rawURL, wantHost string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	return host == wantHost
}

// validWebhookCredentialURL reports whether rawURL is a valid pinned-host HTTPS
// webhook URL for channel. It is the one entry point both composition-root paths
// call: the resolver's buildFromRow (to skip a broken stored row) and the
// preferences adapter's preferenceDocument (to reject an invalid save before
// anything is sealed or written). A channel with no pinned webhook host (Pushover
// and unknown channels) returns false, because this helper only ever judges
// Discord and Slack URLs.
func validWebhookCredentialURL(channel notifycred.Channel, rawURL string) bool {
	host, ok := pinnedWebhookHostForChannel(channel)
	if !ok {
		return false
	}
	return validPinnedWebhookURL(rawURL, host)
}
