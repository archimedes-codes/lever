// The notification-preferences seam's adapter: *store.PG plus the notification
// cipher, seen as web.NotificationPreferences.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT AN APPEND TO web.go. web.go is already
// past the midpoint of AGENTS.md's 600-line breakpoint, and the rule for a file
// about to be grown is a split in the SAME commit rather than a follow-up card.
// This is that split, and the seam it splits along is the one web.go's own header
// named — the adapters — so no new boundary is invented to make a number work.
//
// WHY THE SEAM IS HERE AND THE SPLIT IS AT THE ADAPTER. internal/web may import
// only internal/config and internal/oidc, so it cannot name *store.PG or
// *notifycred.Service — the two halves behind its NotificationPreferences seam.
// cmd/lever is the only package that may name both, which makes it the only place
// the translation can live; this file is that translation, and web.go keeps the
// other adapters and every builder.
//
// IT IS THE FIRST ADAPTER WHOSE WRITE PATH HANDLES A SECRET. The settings
// adapter reads metadata and drops a document; this one also SEALS what the form
// submitted. The secret handling is the whole subject:
//
//   - The credential fields arrive as strings from the web form and are passed
//     straight to notifycred.Service.Seal. They are never logged here, never
//     wrapped into an error's text, and never stored on a type a logger could
//     reach.
//   - The read path OPENS each row to determine whether it is usable, parses the
//     private JSON to prove it is a complete credential, and then DROPS the
//     plaintext — dropped means UNREACHABLE, not erased, for the reason
//     settings_view.go's header gives. web.ChannelStatus has no field a secret
//     could live in, so the guarantee that matters is the TYPE-LEVEL one.
//   - Every error is wrapped with context and carries no credential: a store
//     failure and a cipher failure are both server-side facts the handler answers
//     500 for, and neither is a client fact. The store's sentinels are mapped onto
//     web's own — ErrPreferenceConflict for a CAS loss, ErrPreferenceNotFound for
//     a missing row on disable — because internal/web must not import
//     internal/store to name them.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// notificationPreferencesAdapter is *store.PG plus the notification cipher seen as
// web.NotificationPreferences.
//
// IT IS THE SIXTH WEBSITE ADAPTER AND THE FIRST WHOSE TWO HALVES LIVE IN DIFFERENT
// PACKAGES WITH A WRITE PATH. web.NotificationPreferences needs the row's metadata
// and a seal/open of the sealed value, and the two halves are
// store's notification-credentials methods (the row, the CAS write, the conditional
// delete) and notifycred.Service (the seal and the open). Neither alone is enough
// and neither is the website's to import, so cmd/lever holds both — the same reason
// settingsAdapter and the resolver adapter exist.
type notificationPreferencesAdapter struct {
	// pg is the store the rows are read, written and deleted through. Production
	// uses *store.PG, whose notification-credentials statements live on *PG rather
	// than on the four-method store.Store interface. The narrow interface keeps the
	// adapter testable with a recording store.
	pg preferenceStore
	// cipher seals and opens the credential. Non-nil whenever the adapter is built,
	// because preferencesViewFor returns nil when either half is missing.
	cipher *notifycred.Service
}

// preferenceStore is the store half of the notification-preferences adapter.
// Its write and delete methods take the exact (instance_id, version) snapshot;
// *store.PG satisfies it in production; tests use a recording fake to assert both
// snapshot fields without a database.
type preferenceStore interface {
	ReadNotificationCredential(ctx context.Context, userID, channel string) (store.NotificationCredentialRow, bool, error)
	WriteNotificationCredential(ctx context.Context, userID, channel, expectedInstanceID string, expectedVersion int64, enabled bool, sealed json.RawMessage) (instanceID string, version int64, updatedAt time.Time, err error)
	DeleteNotificationCredential(ctx context.Context, userID, channel, expectedInstanceID string, expectedVersion int64) (deleted bool, err error)
}

// preferenceChannels is the fixed order the page renders in: discord, slack,
// pushover. It is the same order notifyCredentialResolver.ChannelsForUser resolves
// in, so the website's page and the queue's fan-out cannot disagree about which
// channel is which.
var preferenceChannels = []notifycred.Channel{
	notifycred.ChannelDiscord,
	notifycred.ChannelSlack,
	notifycred.ChannelPushover,
}

// PreferencesFor returns one web.ChannelStatus per known channel, in the fixed
// order. It reads each row and OPENS it to determine whether the credential is
// usable — the open is a proof, and the plaintext is dropped, never returned,
// logged or rendered.
//
// A row that is missing is Configured false and no error: "never configured" is
// the state a first save arrives in. A row that exists but cannot be opened or
// parsed is Configured true and Usable false — the page shows it as such, and the
// human can still disable or clear it, which need no secret. A store error is
// returned, wrapped with context and carrying no credential.
func (a notificationPreferencesAdapter) PreferencesFor(ctx context.Context, userID string) ([]web.ChannelStatus, error) {
	out := make([]web.ChannelStatus, 0, len(preferenceChannels))
	for _, channel := range preferenceChannels {
		status := web.ChannelStatus{Channel: string(channel)}
		row, found, err := a.pg.ReadNotificationCredential(ctx, userID, string(channel))
		if err != nil {
			// The wrap names no credential: the sealed value is the one thing this
			// feature exists to keep out of an error's text.
			return nil, fmt.Errorf("lever: read notification preferences: %w", err)
		}
		if !found {
			out = append(out, status)
			continue
		}
		status.Configured = true
		status.InstanceID = row.InstanceID
		status.Enabled = row.Enabled
		status.Version = row.Version
		status.UpdatedAt = row.UpdatedAt
		// The proof of usability: open the sealed value and parse the private
		// JSON. An undecryptable or malformed row is Usable false, not an error —
		// the page shows the row as configured-but-unusable, and the human can
		// still disable or clear it without ever opening it.
		if usable, err := a.usable(ctx, userID, channel, row.Sealed); err == nil && usable {
			status.Usable = true
		}
		out = append(out, status)
	}
	return out, nil
}

// usable reports whether the sealed value opens and parses as a COMPLETE credential
// for the channel. The plaintext is dropped when this returns: it is owned by this
// function and never stored on a type a logger could reach.
func (a notificationPreferencesAdapter) usable(ctx context.Context, userID string, channel notifycred.Channel, sealed json.RawMessage) (bool, error) {
	plaintext, err := a.cipher.Open(ctx, userID, channel, sealed)
	if err != nil {
		return false, err
	}
	// The plaintext slice is owned by this function and dropped when it returns;
	// it is never stored on a type a logger could reach.
	var doc credentialJSON
	if err := json.Unmarshal(plaintext, &doc); err != nil {
		return false, fmt.Errorf("lever: parse notification credential: %w", err)
	}
	switch channel {
	case notifycred.ChannelDiscord, notifycred.ChannelSlack:
		return doc.URL != "", nil
	case notifycred.ChannelPushover:
		return doc.Token != "" && doc.User != "", nil
	default:
		return false, fmt.Errorf("lever: unknown notification channel %q", string(channel))
	}
}

// preferenceDocument builds the private plaintext document for one channel from the
// submitted fields, or returns an error for an incomplete credential. It is a method
// rather than a free function so a test can drive the FIELD SELECTION directly — the
// canary pin in web_notification_preferences_test.go reads it rather than re-deriving
// the switch.
//
// Only the fields the channel needs are SET: a Discord save never carries a Pushover
// token, and a Pushover save never carries a webhook URL. credentialJSON has no
// omitempty tags, so the unused fields marshal as empty strings — an empty string is
// not a secret, and the canary pin asserts values rather than field names.
func (a notificationPreferencesAdapter) preferenceDocument(ch notifycred.Channel, url, token, user string) (credentialJSON, error) {
	var doc credentialJSON
	switch ch {
	case notifycred.ChannelDiscord, notifycred.ChannelSlack:
		if url == "" {
			return credentialJSON{}, fmt.Errorf("lever: save notification preference: the webhook URL is empty")
		}
		if !validWebhookCredentialURL(ch, url) {
			// The save is rejected BEFORE anything is sealed or written: an
			// invalid credential is never persisted, so a typo in a webhook
			// URL cannot silently replace a working credential with a broken
			// one. The error names no URL — for Discord and Slack the URL
			// path IS the token.
			return credentialJSON{}, fmt.Errorf("lever: save notification preference: the webhook URL is not a valid pinned-host https webhook")
		}
		doc.URL = url
	case notifycred.ChannelPushover:
		if token == "" || user == "" {
			return credentialJSON{}, fmt.Errorf("lever: save notification preference: the token and user are both required")
		}
		doc.Token = token
		doc.User = user
	default:
		return credentialJSON{}, fmt.Errorf("lever: save notification preference: unknown channel %q", string(ch))
	}
	return doc, nil
}

// SavePreference validates, seals and writes the credential at the submitted
// (instance_id, version) snapshot, and returns the instance id, version
// and timestamp the row landed at. A successful save sets enabled=true; a missing
// row at version 0 with an empty id creates; a stale or mismatched snapshot is
// mapped onto web.ErrPreferenceConflict.
//
// THE VALIDATION IS THE GATE, and it runs BEFORE anything is sealed or written: an
// empty or invalid credential is rejected and never written, so a typo in a webhook
// URL cannot silently replace a working credential with a broken one. The pinned-host
// rule is web's own (handlers_notification_preferences.go's constants), because
// internal/notify's hostAllowed is unexported and this package may not duplicate the
// dial path — the validation here decides whether the credential is COMPLETE and
// well-formed, and the channel constructors enforce the host at send time exactly as
// they do for the deployment's own channels. A test pins the two rules to agree on
// the shapes the form accepts.
//
// The credential fields are SECRET: they are passed to Seal and nothing else. They
// are never logged, never wrapped into an error's text, and never returned.
func (a notificationPreferencesAdapter) SavePreference(ctx context.Context, userID, channel, instanceID string, expectedVersion int64, url, token, user string) (string, int64, time.Time, error) {
	ch := notifycred.Channel(channel)
	if !ch.Valid() {
		return "", 0, time.Time{}, fmt.Errorf("lever: save notification preference: unknown channel %q", channel)
	}

	// The private plaintext shape, sealed under the (user, channel) cipher. The
	// fields are the channel constructors' own inputs — this struct is a parsing
	// detail, not a second credential store. Only the fields the channel needs are
	// set, so a Discord save never carries a Pushover token.
	doc, err := a.preferenceDocument(ch, url, token, user)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	plaintext, err := json.Marshal(doc)
	if err != nil {
		// encoding/json cannot fail to marshal this struct, so this is
		// unreachable; %w and not %v keeps errors.Is transparent per AGENTS.md.
		return "", 0, time.Time{}, fmt.Errorf("lever: seal notification preference: %w", err)
	}

	sealed, err := a.cipher.Seal(ctx, userID, ch, plaintext)
	if err != nil {
		// The plaintext is NOT named in the wrap, and neither is the sealed value:
		// both are credentials, and an error's text can reach a log line.
		return "", 0, time.Time{}, fmt.Errorf("lever: seal notification preference: %w", err)
	}

	savedInstanceID, version, updatedAt, err := a.pg.WriteNotificationCredential(ctx, userID, channel, instanceID, expectedVersion, true, sealed)
	if err != nil {
		if errors.Is(err, store.ErrNotificationCredentialConflict) {
			// The store's sentinel is mapped onto the web package's own, because
			// internal/web must not import internal/store to name it. The wrap
			// keeps errors.Is transparent through every layer.
			return "", 0, time.Time{}, fmt.Errorf("lever: save notification preference: %w", web.ErrPreferenceConflict)
		}
		return "", 0, time.Time{}, fmt.Errorf("lever: save notification preference: %w", err)
	}
	return savedInstanceID, version, updatedAt, nil
}

// DisablePreference flips the row to enabled=false only when the submitted
// (instance_id, version) snapshot matches the row read from the store, preserving
// the sealed bytes. It never requires or accepts replacement secret material: the
// store's write is called with the row's own sealed value read back, so a disable
// cannot overwrite a credential. A missing row is mapped onto
// web.ErrPreferenceNotFound; a mismatched snapshot onto web.ErrPreferenceConflict.
func (a notificationPreferencesAdapter) DisablePreference(ctx context.Context, userID, channel, instanceID string, expectedVersion int64) error {
	// The row is read first so the sealed bytes can be preserved: the store's
	// CAS write replaces the credential column, and a disable must write the SAME
	// bytes back with enabled=false. An undecryptable row is still writable — the
	// bytes are copied, never opened — which is what lets a human remove a broken
	// credential without ever seeing it.
	row, found, err := a.pg.ReadNotificationCredential(ctx, userID, channel)
	if err != nil {
		return fmt.Errorf("lever: disable notification preference: %w", err)
	}
	if !found {
		return fmt.Errorf("lever: disable notification preference: %w", web.ErrPreferenceNotFound)
	}

	if row.InstanceID != instanceID || row.Version != expectedVersion {
		return fmt.Errorf("lever: disable notification preference: %w", web.ErrPreferenceConflict)
	}

	// THE ALREADY-DISABLED ROW AT THE CURRENT SNAPSHOT IS AN IDEMPOTENT SUCCESS, and
	// the identity and version check is what makes it honest rather than a silent
	// acceptance of a stale write: a row that is already disabled but at ANOTHER
	// snapshot is a stale read, and the answer is the conflict — the human re-reads
	// the page. Only a row disabled at exactly the snapshot the page showed is a
	// no-op, and a no-op that bumps the version would not be idempotent, so it
	// returns without writing.
	if !row.Enabled {
		return nil
	}

	_, _, _, err = a.pg.WriteNotificationCredential(ctx, userID, channel, instanceID, expectedVersion, false, row.Sealed)
	if err != nil {
		if errors.Is(err, store.ErrNotificationCredentialConflict) {
			return fmt.Errorf("lever: disable notification preference: %w", web.ErrPreferenceConflict)
		}
		return fmt.Errorf("lever: disable notification preference: %w", err)
	}
	return nil
}

// ClearPreference deletes the row at the expected (instance_id, version) snapshot and reports whether it deleted
// anything. A missing row is (false, nil) — the store's idempotent no-op — and a
// stale or mismatched snapshot is mapped onto web.ErrPreferenceConflict.
func (a notificationPreferencesAdapter) ClearPreference(ctx context.Context, userID, channel, instanceID string, expectedVersion int64) (bool, error) {
	deleted, err := a.pg.DeleteNotificationCredential(ctx, userID, channel, instanceID, expectedVersion)
	if err != nil {
		if errors.Is(err, store.ErrNotificationCredentialConflict) {
			return false, fmt.Errorf("lever: clear notification preference: %w", web.ErrPreferenceConflict)
		}
		return false, fmt.Errorf("lever: clear notification preference: %w", err)
	}
	return deleted, nil
}

// preferencesViewFor builds the website's notification-preferences seam over its
// halves, or returns a REAL nil when any is missing.
//
// WHY IT EXISTS RATHER THAN A LITERAL IN buildWeb. WebsiteConfig.Preferences is an
// INTERFACE, and a literal would have to be written as an if/else to keep a nil half
// from becoming a TYPED nil — a non-nil interface holding a nil
// notificationPreferencesAdapter, which would pass the handler's
// `cfg.Preferences == nil` check and panic on the first call instead of answering
// 503. settingsViewFor's doc names that failure mode one layer down, and this is
// the same hazard: the fix is one function whose nil branch is the only way to get
// a nil, so the property is visible at the call site rather than assumed.
//
// THE HALVES AND THEIR CAUSES. The store half is the no-database case — buildWeb has
// already type-asserted down to *store.PG, but the assertion can fail for a
// store.Store that is not *store.PG, and the seam is then nil. The settings service
// half is the no-master-key case: the notification cipher is built over the SAME
// LEVER_SETTINGS_MASTER_KEY buildSettings uses, so a deployment with no settings key
// has no way to seal a credential either, and the page answers 503 rather than
// pretending. The cipher half is buildNotifyCredentialService's own nil — a keyless
// deployment boots and every seal and open answers notifycred.ErrNotConfigured, so
// the adapter is never built over an unconfigured cipher: a non-nil Service over an
// unconfigured key would be a typed-nil-shaped trap this function exists to prevent.
//
// IT TAKES THE CONCRETE *server.SettingsService AND NOT A BOOLEAN, for the same
// reason settingsViewFor takes the service rather than a flag: the service is the
// value that KNOWS whether the deployment has a settings collaborator at all, and
// it is already built with buildSettingsService over the same *store.PG. Taking a
// bool would mean re-deriving that fact at the call site and letting the two
// decisions drift.
//
// IT TAKES NO LOGGER, for the reason settingsViewFor's doc gives: neither this
// function nor the adapter it builds logs anything, so a logger here would be an
// argument with no reader. buildWeb still holds one — the router needs it — and
// simply does not pass it down.
func preferencesViewFor(pg *store.PG, settings *server.SettingsService, cfg *config.Config) web.NotificationPreferences {
	if pg == nil || settings == nil {
		return nil
	}
	cipher := buildNotifyCredentialService(cfg)
	if cipher == nil || !cipher.Configured() {
		return nil
	}
	return notificationPreferencesAdapter{pg: pg, cipher: cipher}
}

// THE COMPILE-TIME PIN. If any method's signature drifts on either side of the seam,
// the build fails here rather than at the first request in production.
var _ web.NotificationPreferences = notificationPreferencesAdapter{}
