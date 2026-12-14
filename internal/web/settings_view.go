// Package web — the settings view's own type and the seam it reads through.
//
// The smallest honest view of a user's synced settings: when it was last pushed
// and what version it is at, plus a reset. The card asked for "a lightweight
// website view for a signed-in human to inspect last-synced state or reset
// settings", and the design settled on exactly these three facts.
//
// THE DOCUMENT IS NOT HERE, AND THAT IS THE FILE'S WHOLE SUBJECT. Rendering a
// settings document into HTML would be the first arbitrary-payload render in a
// package that has exercised that discipline exactly once —
// TestRenderedPageEscapesDeviceNames, over a device name — so the view carries
// METADATA and nothing a user typed. A document is user JSON of unbounded shape,
// it is ciphertext at rest by construction, and a page that showed it would be
// the one place in this package where a user-controlled value reaches a template
// as content rather than as a name.
//
// THE SEAM IS DECLARED HERE AND ADAPTED IN cmd/lever, per the rule
// device_lister.go's header states: internal/web imports internal/config and
// internal/oidc and nothing else, so it cannot name *store.PG (whose
// ReadUserSettings returns store.SettingsView, a DIFFERENT TYPE from this
// package's SettingsStatus) nor *settings.Service (whose Open returns the
// plaintext this file must never see). The mapping lives in the one package that
// may name all three.
//
// "RESET" IS NOT CONTEXT.md'S "REVOKE". CONTEXT.md defines Revoke as "stamping a
// device's revoked_at" and its _Avoid_ clause bans "delete" precisely because
// those words "imply the row goes away" — and a settings reset GENUINELY deletes
// a row (store's deleteSQL, keyed on the user, with no second predicate). The
// vocabulary tension is real and it is resolved by NOT extending CONTEXT.md:
// the design already added exactly one term there (Machine-local settings), and a
// second term for one handler would be a cost with nothing under it. So the act
// is called a reset here and in the UI, and the handler that performs it records
// in its own doc that it is not a Revoke in that sense.
package web

import (
	"context"
	"time"
)

// SettingsStatus is what the website shows about a user's synced settings. It
// carries NO document: the view is metadata, and rendering user JSON into
// HTML is a discipline this package has never exercised.
//
// THE GUARANTEE THAT MATTERS IS THIS TYPE, and it is worth being precise about
// what "the plaintext is dropped" means on the way here. cmd/lever's
// settingsAdapter opens the document, proves it decrypts and then drops it — and
// DROPPED MEANS UNREACHABLE, NOT ERASED: Go keeps a slice on the stack until it
// goes out of scope, there is no memclr in that path, and AES-GCM over a few
// hundred bytes is not a value worth a memory-clearing pass. What makes that
// acceptable is that no field of this type is one a document could live in, so
// the only way a document reaches a page is a future edit that adds one — and
// internal/web's TestSettingsPageNeverRendersTheDocument is the assertion that
// fails when that happens.
type SettingsStatus struct {
	// HasSettings is false when the user has never pushed.
	HasSettings bool
	// Version is the current document version, 0 when there is none.
	Version int64
	// UpdatedAt is the last push, zero when there has never been one.
	UpdatedAt time.Time
}

// SettingsReader reads and resets one human's synced settings.
//
// Declared here, in the package that consumes it, and returning a type this
// package owns — so internal/web imports neither internal/store nor
// internal/settings for the view, and cmd/lever stays the only package that
// names both.
//
// BOTH METHODS TAKE THE USER ID and neither takes anything the request could
// name: the caller's id comes from HumanFrom in the handler, exactly as the
// devices page does it.
type SettingsReader interface {
	// SettingsStatusFor returns userID's synced-settings metadata. A user with
	// no row gets HasSettings false and no error: "never pushed" is the state a
	// first push arrives in, not a failure, which is the contract
	// store.ReadUserSettings documents and the reason a miss is a bool there
	// rather than an error.
	//
	// Implementations report METADATA ONLY. They may decrypt the document to
	// prove it is intact and must then drop the plaintext — see the adapter in
	// cmd/lever/web.go, which is the one place a document touches this
	// package's edge.
	SettingsStatusFor(ctx context.Context, userID string) (SettingsStatus, error)
	// ResetSettings deletes userID's row. It returns nil for BOTH "no row
	// existed" and "the row was deleted", so the handler has nothing to branch
	// on and the two states cannot be told apart through the response — the
	// enumeration defence, in the shape
	// TestRevokingAnUnknownDeviceIsTheSameAsRevokingAnotherUsersDevice pins.
	//
	// store.DeleteUserSettings already answers nil for zero rows, which is why
	// this contract is stated here rather than asked of the store.
	ResetSettings(ctx context.Context, userID string) error
}
