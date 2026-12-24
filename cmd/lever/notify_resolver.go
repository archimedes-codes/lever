package main

// The composition root's half of the per-user channel resolver: the adapter
// that turns notification_credentials rows into notify.Notifier values for
// queued delivery.
//
// WHY AN ADAPTER AND NOT A STRUCTURAL MATCH. internal/notify's
// QueueChannelResolver returns []notify.Notifier, and the store returns
// store.NotificationCredentialRow values holding sealed ciphertext. Go matches
// signatures by type identity, so neither side can satisfy the other without
// an import — and internal/notify must NOT import internal/store or
// internal/notifycred (ARCHITECTURE.md's dependency rule: a consumer package's
// seams are declared WHERE THEY ARE CONSUMED). So the row crosses the seam as
// a []notify.Notifier, and the conversion — read the row, open the ciphertext,
// parse the private JSON, construct the channel — happens HERE, in cmd/lever,
// the one package that may name all three.
//
// THE PLAINTEXT NEVER ESCAPES. Open returns the plaintext to this function,
// which parses it into a local struct and drops the slice. The constructed
// notifier holds the credential (a webhook URL or a token/user pair) the same
// way ChannelConfig's deployment channels do — that is the existing channel
// contract, not a new leak. What this file must never do is log the plaintext,
// the sealed value, or any credential field: the type-only logging rule
// (handlers_notifications.go's errLogNotifyFailed ground) applies here too.
//
// BROKEN CREDENTIALS ARE SKIPPED, NOT FATAL. A malformed JSON document, an
// undecryptable ciphertext, or an incomplete credential (a Pushover row with
// only a token, no user) skips ONLY that channel. The other channels for the
// same user still resolve, and the deployment channels are unaffected. The
// skip is logged at Error with the error's TYPE and the user id and channel —
// never the plaintext or the sealed value.
//
// A STORE/READ ERROR IS DIFFERENT. If ReadNotificationCredential fails, the
// resolver returns the error to the queue, which logs its type and leaves the
// row for lease recovery. The queue never treats a store blink as a row
// failure.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

// notifyCredentialResolver resolves one user's enabled per-user notification
// channels into notifiers, for queued delivery. It holds the *store.PG it
// reads from, the notifycred.Service that opens the ciphertext, and the
// logger the skip lines are written to.
type notifyCredentialResolver struct {
	pg     *store.PG
	cipher *notifycred.Service
	logger *slog.Logger
}

// newNotifyCredentialResolver builds the resolver, or returns a real nil when
// there is nothing to resolve with: no database, or no master key. The nil is
// a REAL nil, not a typed-nil interface — buildApp passes it straight into
// buildNotifyQueue, and a typed nil would make the queue think it has a
// resolver and call ChannelsForUser on a nil pointer.
func newNotifyCredentialResolver(pg *store.PG, cipher *notifycred.Service, logger *slog.Logger) notify.QueueChannelResolver {
	if pg == nil || cipher == nil || !cipher.Configured() {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &notifyCredentialResolver{pg: pg, cipher: cipher, logger: logger}
}

// ChannelsForUser reads the user's enabled rows for each known channel, opens
// each one's sealed value with the matching (user, channel) AAD, parses the
// private JSON, and constructs the existing notifier. The returned slice is in
// a fixed order — discord, slack, pushover — so the fan-out's order is
// deterministic.
//
// A row that is missing, disabled, malformed, undecryptable, or incomplete is
// SKIPPED with a type-only log line carrying the user id and the channel. A
// store error is RETURNED, so the queue can leave the row for lease recovery.
func (r *notifyCredentialResolver) ChannelsForUser(ctx context.Context, userID string) ([]notify.PacedChannel, error) {
	channels := []notifycred.Channel{
		notifycred.ChannelDiscord,
		notifycred.ChannelSlack,
		notifycred.ChannelPushover,
	}
	out := make([]notify.PacedChannel, 0, len(channels))
	for _, channel := range channels {
		row, found, err := r.pg.ReadNotificationCredential(ctx, userID, string(channel))
		if err != nil {
			// A store/read failure is a QUEUE INFRASTRUCTURE error, not a row
			// error: return it so the queue logs its type and leaves the row
			// for lease recovery. The error's text may name a database user,
			// so the queue logs %T, not err.
			return nil, err
		}
		if !found || !row.Enabled {
			continue
		}
		if row.InstanceID == "" {
			r.logger.Error("notify: skipping a per-user credential missing instance_id",
				"user_id", userID, "channel", string(channel))
			continue
		}
		notifier, err := r.buildFromRow(ctx, userID, channel, row.Sealed)
		if err != nil {
			// A broken credential skips ONLY this channel. The line carries
			// the error's TYPE plus the user id and the channel — never the
			// plaintext, the sealed value, or any credential field.
			r.logger.Error("notify: skipping a broken per-user credential",
				"user_id", userID, "channel", string(channel), "error", fmt.Sprintf("%T", err))
			continue
		}
		out = append(out, notify.PacedChannel{
			Key:      fmt.Sprintf("user:%s:%s", string(channel), row.InstanceID),
			Notifier: notifier,
		})
	}
	return out, nil
}

// credentialJSON is the private plaintext shape sealed under each channel.
// Discord and Slack seal {"url": "<webhook>"}; Pushover seals {"token": "…",
// "user": "…"}. The fields are the channel constructors' own inputs — this
// struct is a parsing detail, not a second credential store.
type credentialJSON struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	User  string `json:"user"`
}

// buildFromRow opens one sealed row and constructs the channel's notifier, or
// returns an error the caller logs by type and skips.
func (r *notifyCredentialResolver) buildFromRow(ctx context.Context, userID string, channel notifycred.Channel, sealed json.RawMessage) (notify.Notifier, error) {
	plaintext, err := r.cipher.Open(ctx, userID, channel, sealed)
	if err != nil {
		return nil, err
	}
	// The plaintext slice is owned by this function and dropped when it
	// returns; it is never stored on a type a logger could reach.
	var doc credentialJSON
	if err := json.Unmarshal(plaintext, &doc); err != nil {
		return nil, fmt.Errorf("notify: parse credential: %w", err)
	}
	switch channel {
	case notifycred.ChannelDiscord:
		if doc.URL == "" {
			return nil, fmt.Errorf("notify: credential is missing url")
		}
		if !validWebhookCredentialURL(channel, doc.URL) {
			// A stored credential whose URL is not a valid pinned-host HTTPS
			// webhook is skipped, not constructed: the notifier would either
			// refuse the destination at send time or post to the wrong host.
			// The error names no URL — for Discord and Slack the URL path IS
			// the token.
			return nil, fmt.Errorf("notify: credential url is not a valid pinned-host https webhook")
		}
		return notify.NewDiscord(doc.URL), nil
	case notifycred.ChannelSlack:
		if doc.URL == "" {
			return nil, fmt.Errorf("notify: credential is missing url")
		}
		if !validWebhookCredentialURL(channel, doc.URL) {
			return nil, fmt.Errorf("notify: credential url is not a valid pinned-host https webhook")
		}
		return notify.NewSlack(doc.URL), nil
	case notifycred.ChannelPushover:
		if doc.Token == "" || doc.User == "" {
			return nil, fmt.Errorf("notify: credential is missing token or user")
		}
		return notify.NewPushover(doc.Token, doc.User), nil
	default:
		return nil, fmt.Errorf("notify: unknown channel %q", string(channel))
	}
}

// THE COMPILE-TIME ASSERTION. If ChannelsForUser's signature drifts on either
// side of the seam, the build fails here rather than at the first DrainOne in
// production.
var _ notify.QueueChannelResolver = (*notifyCredentialResolver)(nil)
