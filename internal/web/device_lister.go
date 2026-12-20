// Package web — the website's own view types and the seams it consumes.
//
// The website's own view types and the seams it consumes, declared in the
// package that consumes them — the pattern internal/auth's PairingStore and
// TokenVerifier, and internal/web's own SessionStore, already follow, and
// ARCHITECTURE.md endorses.
//
// WHY THESE ARE NOT auth.Device AND NOT auth.DeviceReader WIDENED: auth.Device
// is the device-credential principal and its doc comment records it is
// deliberately log-safe with two fields; a human view needs a name and a
// timestamp and must not be shaped by the credential's concerns. And
// auth.DeviceReader is deliberately self-scoped — its doc says it "must not
// grow" a method that could name another device — while a human view needs a
// different authorization rule: the device id comes from the request, and the
// store must prove it belongs to the caller. #5 shipped GET/DELETE
// /v1/devices/current with no /v1/devices/{id} and no ownership check; this is
// that gap, closed from the other side.
//
// WHY NOT *store.PG STRUCTURALLY, ALTHOUGH THE METHOD NAMES MATCH. They do not
// match structurally: store.DevicesForUser returns []store.DeviceRow while this
// interface returns []web.Device. Same field names, DIFFERENT TYPES, so Go will
// not accept it — the orchestrator checked, and the plan's claim that it does
// was wrong. The mapping store.DeviceRow -> web.Device is an ADAPTER, and the
// adapter belongs in cmd/lever, the one package that may name both internal/store
// and internal/web, alongside the minterAdapter and session_seam.go. It is NOT
// written here, and internal/web does NOT import internal/store to make it fit:
// web -> store is forbidden.
//
// THE OWNERSHIP PREDICATE IS THE SECURITY BOUNDARY and it lives in the SQL,
// already written in internal/store: UPDATE devices SET revoked_at = now()
// WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL. Note "not yours" and
// "already revoked" are ONE answer — the enumeration defence — and that is a
// property of the store method's contract, which the handler above it relies on.
package web

import (
	"context"
	"time"
)

// Device is a device as the website sees it. It is NOT auth.Device: that type
// is the device-credential principal and its doc comment records it is
// deliberately log-safe with two fields. A human view needs a name and a
// timestamp and must not be shaped by the credential's concerns.
type Device struct {
	// ID is the devices.id primary key.
	ID string
	// Name is the device name the human gave it at claim time.
	Name string
	// CreatedAt is when the device paired.
	CreatedAt time.Time
	// LastUsedAt is nil until the device has authenticated once.
	LastUsedAt *time.Time
}

// DeviceLister lists the devices one human owns, and revokes one of them.
//
// It is NOT auth.DeviceReader widened. That interface is deliberately
// self-scoped — its doc comment says it "must not grow" a method that could
// name another device — and a human view needs a different authorization rule:
// the device id comes from the request, and the store must prove it belongs to
// the caller. #5 shipped GET/DELETE /v1/devices/current with no /v1/devices/{id}
// and no ownership check; this is that gap, closed from the other side.
//
// Declared here, in the package that consumes it, and returning a type this
// package owns — so internal/web does NOT import internal/auth for the lister,
// and cmd/lever stays the only package that names both.
type DeviceLister interface {
	// DevicesForUser returns the devices owned by userID, newest first.
	DevicesForUser(ctx context.Context, userID string) ([]Device, error)
	// RevokeOwnedDevice stamps revoked_at on deviceID **only if it belongs to
	// userID**. Zero rows affected is the same answer as "not yours".
	RevokeOwnedDevice(ctx context.Context, userID, deviceID string) error
}

// Minter mints a pairing code for the signed-in human.
//
// It is the slice of auth.PairingService the website needs, so internal/web
// depends on a seam rather than on a concrete service. MintPairingCode takes a
// userID; this is the interface that lets the website call it without importing
// the package that owns it.
//
// ⚠️ THE SEAM DELIBERATELY DOES NOT CARRY A SCOPE, AND THAT IS CARD #39's
// DECISION RATHER THAN AN OVERSIGHT (ADR 0014,
// docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md).
// MintPairingCode gained a `scope string` parameter and a minted code CAN carry
// auth.ScopeSync now, but web.Minter.MintForUser still takes (ctx, userID,
// deviceName) and the website ALWAYS MINTS THE DEFAULT: the adapter in cmd/lever
// supplies "" for the scope, which the mint turns into auth.ScopeDevice, so every
// code minted from the website produces a device every protected route accepts.
//
// Two reasons, and they are not the same reason. The structural one is that a
// signature carrying a scope its only caller cannot supply is a lie in the
// interface — the website's mint form has ONE input, so there is nothing to pass.
// The product one is that a scope selector on the mint form is a SEPARATE
// DECISION: which scope a human picks for a device they are pairing is a UX
// question with a lockout consequence attached (a lever:sync device is refused
// by eleven of the fourteen routeScopes keys), not a field to add while tidying
// the mint path. ADR 0014's "What this decision does NOT close" names it as such.
//
// So the call at handlers_mint.go's `cfg.Minter.MintForUser(r.Context(),
// human.ID, deviceName)` is UNCHANGED, and templates/mint.html is unchanged with
// it — by decision, not because either was overlooked. Widening this interface is
// the first step of that separate decision, and it would have to come with the
// form field or it would carry a value nobody can set.
//
// NOT implemented against *auth.PairingService here: the adapter that maps
// MintPairingCode onto this method lives in cmd/lever (Task 8), because web ->
// auth is forbidden and cmd/lever is the one package that may name both.
type Minter interface {
	// MintForUser mints a one-time code owned by userID for a device named
	// deviceName, and returns the PLAINTEXT code exactly once.
	//
	// It takes NO scope, and the code it mints always carries the default
	// (auth.ScopeDevice) — see the type's doc for why the omission is the
	// decision.
	MintForUser(ctx context.Context, userID, deviceName string) (string, error)
}

// Provisioner provisions a user from a verified federated identity, and is the
// seam the OIDC callback consumes instead of importing internal/auth.
//
// IT MIRRORS auth.UserService.Provision, WHICH TAKES (issuerLabel, subject, email,
// emailVerified) rather than an oidc.Identity for exactly this reason: internal/auth
// imports no package of ours, and an auth -> oidc edge would be the one edge
// ARCHITECTURE.md's dependency rule forbids even though it would compile. The
// composition root maps a verified identity onto these FOUR VALUES.
//
// THE WIDENING COSTS THIS SEAM NO IMPORT, AND THAT IS THE WHOLE REASON THE SEAM
// EXISTS. *string and bool are plain types, so internal/web can name them without
// naming internal/auth or internal/oidc — a struct parameter would have reintroduced
// exactly the coupling the seam is here to prevent, which is why the identity is
// passed as fields rather than as a value.
//
// The address is a delivery fact rather than an authorisation one: nothing in this
// package branches on it, and it is forwarded verbatim. ADR 0008 records where the
// gate is applied and why making it a login check would cost lever's
// provision-vs-reject indistinguishability.
//
// The returned id is the users.id of the provisioned (or already existing) row.
type Provisioner interface {
	// Provision returns the user for (issuerLabel, subject), creating the row on
	// first sight and returning the existing one on every login after. A repeat
	// call with the same pair NEVER creates a second row — that is the upsert's
	// whole job, and it is what makes a second login with the same
	// (label, subject) safe.
	//
	// email is nil when the verified identity carried no `email` claim; see
	// oidc.Identity.Email for why the empty string and the absence are different
	// facts and why the conversion happens at the caller rather than here.
	//
	// Three of the five arguments after ctx are strings and the compiler cannot
	// tell a swapped pair apart, so cmd/lever/web_test.go's
	// TestProvisionerAdapterForwardsTheEmailVerbatim asserts the values that reach
	// the layer below rather than trusting the signature.
	Provision(ctx context.Context, issuerLabel, subject string, email *string, emailVerified bool) (string, error)
}
