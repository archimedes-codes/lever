// The deployment-scoped channel credentials, and lever's fixed prose — the two
// subjects that are ONE SUBJECT seen from two sides of the same channel.
//
// WHY ONE FILE RATHER THAN TWO. ARCHITECTURE.md's four-step procedure for adding a
// channel (:247-259) names the interface, the channel's own file, buildNotifier and
// the mirrored test file; it never named a place for the credentials the channels
// are built from, and it never named a place for the prose they carry. Those two
// gaps became visible together on the card that landed a fan-out: the credentials
// are "what a channel needs from this DEPLOYMENT", and the prose is "what this
// package hands every channel to deliver", and a reader holding one without the
// other has to guess where the other lives. So this file is the CHANNEL-FACING
// HALF of one subject, and AGENTS.md's rule — one subject per file, named for its
// subject — is satisfied by naming what is here rather than by splitting a subject
// across two files to reach a line count neither file needs.
//
// WHY IT IS NAMED channelconfig.go AND NOT config.go, in the plan's own words:
// cmd/lever's buildNotifier already holds a *config.Config, and `notify.Config`
// beside it would read as the same thing twice at every call site. `grep -rn
// 'notify\.Config' --include='*.go'` returns nothing, so the name ChannelConfig is
// free and unambiguous where Config is not.
//
// WHY internal/notify MAY IMPORT internal/config. email.go:3-20 already does, for
// exactly one type, and ChannelConfig adds one more use of the same import rather
// than a new dependency edge. The one-way dependency rule in AGENTS.md is
// unbroken: notify is a feature package and config is declared a leaf every package
// may import.

package notify

import (
	"log/slog"

	"github.com/archimedes-codes/lever/internal/config"
)

// ChannelConfig holds the deployment-scoped channel credentials: ONE CREDENTIAL PER
// CHANNEL, chosen by the operator rather than by a user.
//
// THE ALTERNATIVE, AND WHY IT IS A DIFFERENT CARD. Per-user credentials are a
// secret-at-rest class, a new leaf crypto package, and a key-custody fork — the
// master key that ADR 0006 already names as "the SECOND secret in this tree and the
// FIRST REVERSIBLE one" would gain a second owner, and losing it would lose
// N credentials rather than one. A per-(human, channel) boolean is the whole model
// this file supports, and that is also what every surveyed product ships.
//
// EVERY FIELD IS A SECRET, AND EVERY ONE OF THEM RENDERS AS [set]/[unset] IN
// config.Safe(). Two of them are not obviously so and the reason is worth reading:
// a webhook URL is a BEARER CREDENTIAL IN URL FORM (discord.go and slack.go both
// say the URL's last path segment IS the token, which is why neither ever returns a
// *url.Error), and a Pushover user key names a HUMAN, so it is PII as well as a
// credential.
type ChannelConfig struct {
	// SMTP is the email channel's settings, unchanged: Email.Send is a *config.SMTP
	// and wrapping it here would buy nothing. It is the ONE channel that can address
	// a human by an address, which is what makes it the channel the queue's rows
	// actually deliver to.
	SMTP config.SMTP
	// DiscordWebhook is the Discord incoming-webhook URL, WHOLE.
	//
	// IT IS A URL AND NOT A BARE TOKEN, and the difference is forced by the
	// constructor rather than chosen: NewDiscord(webhookURL string) takes the whole
	// URL because the webhook id and the token are BOTH path segments of one
	// credential (https://discord.com/api/webhooks/<id>/<token>). Splitting them
	// would mean re-joining them inside discord.go and would put a second copy of a
	// secret in memory, which is what discord.go's own "stored as given" note is
	// arguing against. The HOST is pinned in discord.go, so this is a credential and
	// not a destination.
	DiscordWebhook string
	// SlackWebhook is Slack's incoming-webhook URL. It is validated against the
	// pinned host in slack.go, so a wrong host is a construction failure rather than
	// an SSRF.
	SlackWebhook string
	// PushoverToken is the application token, which authenticates LEVER rather than
	// naming a recipient.
	PushoverToken string
	// PushoverUser is the user key, and together with PushoverToken it addresses ONE
	// HUMAN — which makes Pushover the only one of the four channels that can target
	// a person, Discord's and Slack's webhooks addressing a channel fixed at
	// creation.
	PushoverUser string
}

// PacedChannel pairs one delivery channel with its opaque, non-secret provider
// pacing identity (for example "deployment:discord" or "user:discord:<instance_id>").
// Notifier.Send remains unchanged so synchronous senders stay clean.
type PacedChannel struct {
	// Key is the canonical non-secret pacing key for this channel's credential
	// scope. An empty key means this channel participates in fan-out without a
	// provider pacing reservation.
	Key string
	// Notifier is the channel implementation to invoke.
	Notifier Notifier
}

// Channels returns the configured channels in a FIXED ORDER, and omits a channel
// whose credential is EMPTY.
//
// An EMPTY set is the log-notifier case and is NOT an error: it is the deployment
// that configured no channel, and fanout.go's all-disabled arm is what turns it
// into one. The order is fixed rather than map-derived because a fan-out that
// iterated an unordered set would deliver in a different order on every send, and
// "every channel is called in the same order" is a property a test can assert and a
// reader can rely on.
//
// THE ORDER IS ALSO THE PRIORITY, and the order is email, Discord, Slack, Pushover —
// the order buildPacedChannels appends them in, asserted by
// TestBuildNotifierReturnsTheChannelSetItFansOutOver in cmd/lever/main_test.go. Email
// is first because it is the one channel that can address a human by an address; the
// two webhook channels post to a CHANNEL, so a human has to go and look at them; and
// Pushover is last of the three webhook channels even though it CAN address a person,
// because it is the one whose credential is two values rather than one and an
// operator who configured only half of it gets a channel that is off.
func (c ChannelConfig) Channels(logger *slog.Logger) []Notifier {
	paced := c.buildPacedChannels(logger)
	channels := make([]Notifier, 0, len(paced))
	for _, ch := range paced {
		channels = append(channels, ch.Notifier)
	}
	return channels
}

// PacedChannels returns the configured deployment channels in fixed order
// (email, discord, slack, pushover), each paired with its canonical non-secret
// pacing key ("deployment:<channel>").
func (c ChannelConfig) PacedChannels(logger *slog.Logger) []PacedChannel {
	return c.buildPacedChannels(logger)
}

// buildPacedChannels is the single source of truth for constructing deployment
// channels and their pacing keys.
func (c ChannelConfig) buildPacedChannels(logger *slog.Logger) []PacedChannel {
	if logger == nil {
		logger = slog.Default()
	}

	channels := make([]PacedChannel, 0, 4)
	if c.SMTP.Configured() {
		channels = append(channels, PacedChannel{
			Key:      "deployment:email",
			Notifier: NewRetry(NewEmail(c.SMTP), RetryAttempts, RetryBackoff),
		})
	} else {
		logger.Info("notify: the email channel is not configured (LEVER_SMTP_HOST or " +
			"LEVER_SMTP_FROM is unset)")
	}
	if c.DiscordWebhook != "" {
		channels = append(channels, PacedChannel{
			Key:      "deployment:discord",
			Notifier: NewDiscord(c.DiscordWebhook),
		})
	}
	if c.SlackWebhook != "" {
		channels = append(channels, PacedChannel{
			Key:      "deployment:slack",
			Notifier: NewSlack(c.SlackWebhook),
		})
	}
	if c.PushoverToken != "" && c.PushoverUser != "" {
		channels = append(channels, PacedChannel{
			Key:      "deployment:pushover",
			Notifier: NewPushover(c.PushoverToken, c.PushoverUser),
		})
	}
	return channels
}

// ChannelChannels is Channels for the deployment's whole configuration, and it is
// the constructor's own call rather than a second spelling of it so that a caller
// has ONE way to ask "what is configured" and cannot get two answers from it.
func ChannelChannels(cfg config.Config, logger *slog.Logger) []Notifier {
	return ChannelConfig{
		SMTP:           cfg.SMTP,
		DiscordWebhook: cfg.DiscordWebhook,
		SlackWebhook:   cfg.SlackWebhook,
		PushoverToken:  cfg.PushoverToken,
		PushoverUser:   cfg.PushoverUser,
	}.Channels(logger)
}

// ChannelPacedChannels is PacedChannels for the deployment's whole configuration.
func ChannelPacedChannels(cfg config.Config, logger *slog.Logger) []PacedChannel {
	return ChannelConfig{
		SMTP:           cfg.SMTP,
		DiscordWebhook: cfg.DiscordWebhook,
		SlackWebhook:   cfg.SlackWebhook,
		PushoverToken:  cfg.PushoverToken,
		PushoverUser:   cfg.PushoverUser,
	}.PacedChannels(logger)
}
