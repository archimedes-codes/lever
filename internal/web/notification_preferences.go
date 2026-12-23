// Package web — the notification-preferences seam: a signed-in human's per-channel
// metadata, and the three writes that manage it.
//
// This file declares the website's OWN view of per-user notification channels and
// the interface cmd/lever adapts onto it. It is the notification analogue of
// settings_view.go: internal/web may import only internal/config and internal/oidc,
// so it can neither name *store.PG (whose ReadNotificationCredential returns a row
// holding SEALED CIPHERTEXT) nor *notifycred.Service (whose Open returns plaintext).
// The mapping lives in cmd/lever, the one package that may name both — exactly as
// settings_view.go's header states for the settings view.
//
// THE METADATA-ONLY RULE, AND WHY IT IS THE WHOLE SUBJECT. A notification credential
// is a BEARER SECRET: a Discord or Slack webhook URL's last path segment IS the
// token, and a Pushover user key names a human. The store holds each credential
// sealed under the per-(user, channel) cipher, and this package's job is to let a
// human manage that secret WITHOUT EVER SEEING IT. ChannelStatus therefore carries
// exactly six facts per channel — whether a credential is configured, whether it is
// enabled, whether it is USABLE (it decrypts and parses), the instance incarnation,
// the (instance_id, version) snapshot and the last update. It has NO field a secret could live in: no
// address, no ciphertext, no plaintext, no token, no URL, no user key. The only way
// a secret reaches a page is a future edit that adds such a field, and the tests in
// handlers_notification_preferences_test.go assert the sentinel's absence from the
// page, the redirect and the log — the same discipline settings_view.go's header
// records for the settings document.
//
// EMAIL IS NOT HERE, AND THAT IS DELIBERATE. The verified-email route to a recipient
// is resolved at delivery time from the users row (store.NotifyAddress); it is not a
// per-user notification credential, it has no row in notification_credentials, and
// this model does not store or render an email address. The API's and the website's
// existing verified-email behaviour is unchanged by this seam.
//
// THE ADAPTER MAY DECRYPT, AND MUST DROP THE PLAINTEXT. Deciding "usable" requires
// opening the sealed value and parsing the private JSON (a Discord/Slack webhook URL,
// a Pushover token/user pair). cmd/lever's adapter does that open and then drops the
// plaintext — dropped means UNREACHABLE, not erased, for the reason
// settings_view.go's header gives: Go keeps the slice on the stack until it goes out
// of scope, and the guarantee that matters is the TYPE-LEVEL one — no field of
// ChannelStatus is one a secret could live in.
package web

import (
	"context"
	"time"
)

// ChannelStatus is what the website shows about ONE per-user notification channel.
//
// IT CARRIES METADATA AND NOTHING A SECRET COULD LIVE IN. Configured reports whether
// a row exists for the (user, channel); Enabled reports the row's enabled flag;
// Usable reports that the sealed value opens and parses as a complete credential
// (the adapter decrypts to determine it, then drops the plaintext); InstanceID and
// Version together form the (instance_id, version) snapshot carried by the form so a write can
// compare-and-swap against what the page last showed; UpdatedAt is when the row was last written.
// Channel is the channel's name — "discord", "slack" or "pushover" — which is a vocabulary word
// the form and the store's CHECK constraint both use, not a credential.
//
// A channel with no row at all is Configured false, Enabled false, Usable false,
// Version 0. Version 0 means "no row" everywhere in this package and in the store
// (store_notification_credentials.go's header), so the form can distinguish "create"
// from "update" without a second flag.
type ChannelStatus struct {
	// Channel names the channel: "discord", "slack" or "pushover".
	Channel string
	// Configured reports whether a credential row exists for the channel.
	Configured bool
	// Enabled reports the row's enabled flag.
	Enabled bool
	// Usable reports whether the sealed credential decrypts and parses as a
	// complete credential. A configured-but-unusable row (corrupt, re-keyed or
	// incomplete) is shown as such, never as if it were fine.
	Usable bool
	// InstanceID is the row incarnation carried alongside Version. It is empty
	// when there is no row.
	InstanceID string
	// Version is the row's CAS version, 0 when there is no row. It is the second half of the
	// (instance_id, version) snapshot carried by the form.
	Version int64
	// UpdatedAt is when the row was last written, zero when there is no row.
	UpdatedAt time.Time
}

// NotificationPreferences manages the signed-in human's per-user notification
// channels.
//
// Declared here, in the package that consumes it, and returning types this package
// owns — so internal/web imports neither internal/store nor internal/notifycred for
// the view, and cmd/lever stays the only package that names both.
//
// EVERY METHOD TAKES THE USER ID AND NOTHING THE REQUEST COULD NAME: the caller's id
// comes from HumanFrom in the handler, exactly as the devices and settings pages do
// it. The credential fields arrive as STRINGS because the form carries them as
// strings; the adapter seals them. No method returns a secret, and no method takes
// one back except SavePreference, which is the write path the human submits.
//
// THE FOUR METHODS MAP ONTO THE ACTION MATRIX the handler implements:
//
//   - PreferencesFor reads the metadata for all three channels, one entry each, in
//     a fixed order.
//   - SavePreference seals and writes a credential at the submitted (instance_id, version)
//     snapshot, creating the row when the snapshot is empty id and version 0 and there is no row.
//   - DisablePreference flips enabled=false at the submitted (instance_id, version) snapshot,
//     preserving the sealed bytes.
//   - ClearPreference deletes the row at the submitted (instance_id, version) snapshot.
type NotificationPreferences interface {
	// PreferencesFor returns one ChannelStatus per known channel, in the fixed
	// order discord, slack, pushover. A user with no rows gets three
	// Configured-false entries and no error: "never configured" is the state a
	// first save arrives in, not a failure.
	//
	// Implementations report METADATA ONLY. They may decrypt a row to determine
	// Usable and must then drop the plaintext — see the adapter in cmd/lever, which
	// is the one place a credential touches this package's edge.
	PreferencesFor(ctx context.Context, userID string) ([]ChannelStatus, error)

	// SavePreference seals and writes userID's credential for channel at the
	// submitted (instance_id, version) snapshot, and returns the instance id, version
	// and timestamp the row landed at. A successful save sets enabled=true.
	// expectedVersion 0 with an empty instance id and no existing row CREATES the row;
	// any other write must name the row's current incarnation and version. A stale or
	// mismatched snapshot is a conflict.
	//
	// The credential is passed as the channel's fields: URL for discord and slack,
	// Token and User for pushover. The adapter validates the shape (a pinned-host
	// webhook for the webhook channels, both fields for pushover) before it seals,
	// so an invalid credential is never written. The fields are SECRET: they are
	// never logged, never rendered and never returned.
	SavePreference(ctx context.Context, userID, channel, instanceID string, expectedVersion int64, url, token, user string) (savedInstanceID string, version int64, updatedAt time.Time, err error)

	// DisablePreference flips userID's row for channel to enabled=false only when
	// the submitted (instance_id, version) snapshot matches the row. It never
	// requires or accepts replacement secret material. A missing row returns
	// ErrPreferenceNotFound; an instance/version mismatch is a conflict.
	DisablePreference(ctx context.Context, userID, channel, instanceID string, expectedVersion int64) error

	// ClearPreference deletes userID's row for channel IF the submitted
	// (instance_id, version) snapshot matches, and reports whether it deleted
	// anything. A missing row is an idempotent no-op (deleted false, nil); a
	// mismatched snapshot is a conflict.
	ClearPreference(ctx context.Context, userID, channel, instanceID string, expectedVersion int64) (deleted bool, err error)
}
