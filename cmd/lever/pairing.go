package main

// The one seam cmd/lever exists to translate: a device miss is labelled here,
// because neither package that needs it may name it.
//
// internal/auth splits 401 from 503 on errors.Is(err, auth.ErrInvalidToken), and
// its VerifyDeviceToken re-wraps a refusal only when it sees that sentinel.
// internal/store cannot return it — store imports nothing of ours but
// internal/config, and adding internal/auth there would drag net/http, crypto
// and encoding into the persistence layer (AGENTS.md; ARCHITECTURE.md's
// dependency rule). So before this adapter existed, a real unknown or revoked
// token arrived from the store as a pgx.ErrNoRows-wrapped error, matched NEITHER
// arm of auth.RequireDeviceToken's switch, and answered 503 "token lookup
// failed".
//
// That was wrong twice. A revoked device must get 401 — the end-to-end check on
// the pairing card asserts it — and 503 tells the client its credential is fine
// and lever is broken, which is the opposite of the truth and would send an
// operator to debug the database over a laptop that was simply revoked. Both are
// fixed now: this adapter is what makes the 401 the answer, and it is the reason
// buildPairing hands Deps.Verifier a tokenVerifier rather than the bare service,
// so the translation cannot be bypassed by a future wiring (see tokenVerifier
// below). The pre-fix state is described here only so the next reader does not
// go chasing a bug that is not there.
//
// cmd/lever is the only package that may import both, so the label is put on
// here. Two of auth.PairingStore's methods need that translation and are named
// rather than counted: DeviceByTokenHash, and DeviceScopeByTokenHash — the
// lookup the scoped verification goes through, see deviceMiss below. The rest
// need no translation and are forwarded untouched.
//
// This is the adapter status.md's R1 rejected, revived for a different reason: R1
// rejected it as a two-field struct copy over a signature that has since changed,
// and it is right that *store.PG satisfies auth.PairingStore directly — it does,
// and nothing here disputes it. What R1 could not have known is that the store
// reports a device miss as pgx.ErrNoRows, a value auth cannot name and cannot
// mirror (errors.Is matches by identity, so a same-text copy is a different
// value that never matches). One method needs a translation that only this
// package can make.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/jackc/pgx/v5"
)

// deviceMissSentinels are the "no such device" answers the persistence layer can
// return from DeviceByTokenHash and DeviceScopeByTokenHash.
//
// pgx.ErrNoRows is the one that arrives today: the lookup is a single
// QueryRow(...).Scan, so a device that is absent — never issued, or revoked,
// which that query reports the same way — comes back as that value wrapped by
// the store.
//
// store.ErrDeviceNotFound is deliberately NOT here, and not through oversight:
// status.md's R10 asked the store for a fifth sentinel of exactly that name, and
// it never landed — `grep -rn "func NewPG\|ErrDeviceNotFound" internal/store/`
// returned nothing, and store_errors.go declares four sentinels, all claim
// sentinels. Adding it would have meant editing internal/store/store_errors.go,
// which this change did not own, so the honest answer was the one that compiled
// against the tree that existed. If that sentinel does land, this list is the
// one place to add it, and DeviceByTokenHash below needs no other edit.
//
// A slice rather than a bare errors.Is on one value, so adding the second is one
// line and not a rewritten loop.
var deviceMissSentinels = []error{pgx.ErrNoRows}

// pairingStoreAdapter is *store.PG seen as an auth.PairingStore, with one method
// translated. It is built by buildPairing and is the only implementation of that
// interface in the program.
type pairingStoreAdapter struct {
	// lookup is the store every method the adapter forwards is delegated to. It
	// is an interface rather than a *store.PG field for one reason only: so the
	// translation can be proven against the miss *store.PG really produces,
	// without a database. productionSetPairingStore is the only constructor and
	// it always holds a *store.PG, so nothing can stand a fake between a real
	// caller and the real store.
	lookup auth.PairingStore
}

// productionSetPairingStore wraps a real pool. It is the only place the program
// builds an adapter, which is what keeps the lookup field above honest.
func productionSetPairingStore(pg *store.PG) *pairingStoreAdapter {
	return &pairingStoreAdapter{lookup: pg}
}

// DeviceByTokenHash forwards the lookup and labels a miss as auth.ErrInvalidToken.
//
// Only the miss is translated. Every other failure — a store with no pool, a
// driver error, a cancelled context — is returned unchanged, so the pairing
// service passes it through and the middleware answers 503. Collapsing those into
// "invalid token" would answer 401 for a perfectly good credential whenever
// lever's own database is down, which is the exact failure the store's sentinels
// exist to prevent.
func (a *pairingStoreAdapter) DeviceByTokenHash(ctx context.Context, tokenHash string) (id, name string, err error) {
	id, name, err = a.lookup.DeviceByTokenHash(ctx, tokenHash)
	if err == nil {
		return id, name, nil
	}
	return id, name, deviceMissError(err)
}

// DeviceScopeByTokenHash forwards the scoped lookup and applies the SAME
// translation DeviceByTokenHash does, through the same helper.
//
// It is not optional work: auth.PairingService.VerifyDeviceToken delegates to
// VerifyDeviceTokenWithScope, so in production this is the method the middleware's
// token check goes through — and the store reports a revoked or unknown device
// from it as a pgx.ErrNoRows-wrapped miss too. Without the translation here a
// revoked laptop would answer 503 "token lookup failed" instead of 401, which is
// the exact regression the adapter exists to prevent, reached by the one route
// that matters.
//
// The scope is forwarded untouched: it is a plain string, the middleware compares
// it against what the route names, and labelling it is not this layer's job. The
// owner id is forwarded untouched too, and for a stronger reason — it is the value
// an owner-scoped route scopes itself by, and translating it here would put a
// second, Go-side derivation of who owns a device in front of the one the store's
// statement already made. Nothing happens to it in this method.
func (a *pairingStoreAdapter) DeviceScopeByTokenHash(ctx context.Context, tokenHash string) (id, name, scope, userID string, err error) {
	id, name, scope, userID, err = a.lookup.DeviceScopeByTokenHash(ctx, tokenHash)
	if err == nil {
		return id, name, scope, userID, nil
	}
	return id, name, scope, userID, deviceMissError(err)
}

// deviceMissError applies the miss translation both lookups share: a device miss
// becomes auth.ErrInvalidToken, and anything else is returned unchanged.
//
// It takes the error and the sentinel list rather than knowing either, so the
// two callers above stay one line each and the policy lives in one place —
// cmd/lever/verifier_test.go's two-shape pin drives both through it, and a
// second copy of the loop would leave one of them unpinned.
func deviceMissError(err error) error {
	for _, miss := range deviceMissSentinels {
		if errors.Is(err, miss) {
			// The store's message never reaches the client: the middleware
			// writes a fixed "invalid token", and nothing here logs it.
			return fmt.Errorf("lever: no active device for token: %w", auth.ErrInvalidToken)
		}
	}
	return err
}

// The methods that need no translation are one line each, and which ones need
// translation is a decision made per method rather than a remainder to be
// counted: DeviceByTokenHash and DeviceScopeByTokenHash are the two above, and
// every method below this comment forwards untouched. Written out rather than
// embedding auth.PairingStore, because embedding would also satisfy the interface
// for any method added to it later — silently forwarding a new method through
// code nobody reviewed, when a new method is precisely the case where someone
// should decide whether it needs translating. (The scope card added
// DeviceScopeByTokenHash and decided it DOES need translating; that is the rule
// working, not the rule being worked around.)
//
// InsertPairingCode gained a scope argument, which is the same rule arriving from
// the argument side rather than the method side: a changed argument list is
// reviewed here too, and the decision it reached is that a scope needs no
// translating — it is a policy value the trusted caller supplies and the store
// binds, so labelling it in this layer would put a second derivation of a policy
// in front of the one the caller already made.
func (a *pairingStoreAdapter) InsertPairingCode(ctx context.Context, userID, codeHash, deviceName, scope string, expiresAt time.Time) error {
	return a.lookup.InsertPairingCode(ctx, userID, codeHash, deviceName, scope, expiresAt)
}

// ClaimPairingCode forwards the claim untouched. The store's own claim sentinels
// are for internal/server to name — it imports store already, and translating a
// persistence sentinel into an HTTP status is exactly that layer's job — so a
// label added here would be the wrong one, in the wrong package.
func (a *pairingStoreAdapter) ClaimPairingCode(ctx context.Context, codeHash string) (deviceID, token string, err error) {
	return a.lookup.ClaimPairingCode(ctx, codeHash)
}

// RevokeDevice forwards the revocation untouched; nothing branches on its error.
func (a *pairingStoreAdapter) RevokeDevice(ctx context.Context, deviceID string) error {
	return a.lookup.RevokeDevice(ctx, deviceID)
}

// tokenVerifier is the auth.TokenVerifier the composition root wires, and the
// only type that may be handed to server.Deps.Verifier.
//
// It exists so R10 is structural rather than incidental. *auth.PairingService
// already satisfies auth.TokenVerifier, so buildPairing CAN return the service
// itself — and then every device miss is a 401 only because the adapter happens
// to sit inside the service's store field. One line in a future card,
// auth.NewPairingService(pg, logger) straight into Deps, compiles and passes
// every test while putting revoked devices back on 503. This type makes that
// wiring impossible to write by accident: VerifyDeviceToken is a method on
// tokenVerifier and on nothing else in the program, so the verifier is a value
// of this type by construction, and the translation is reachable from it
// without anyone having to remember that the service was built over an adapter.
//
// It holds the service rather than embedding it, so the service's own
// ErrInvalidToken labelling still runs and this adds no second policy.
type tokenVerifier struct {
	// pairing is the service whose device lookups went through the adapter in
	// productionSetPairingStore — both of them, since VerifyDeviceToken reaches
	// the store through VerifyDeviceTokenWithScope and DeviceScopeByTokenHash. The
	// scope AND the device's owner id travel through that seam, so widening either
	// here is a compile error rather than a runtime miss.
	pairing *auth.PairingService
}

// VerifyDeviceToken delegates to the pairing service, which reports a device
// miss as auth.ErrInvalidToken because the store it was built over labels it
// that way (see pairingStoreAdapter.DeviceByTokenHash and its sibling
// pairingStoreAdapter.DeviceScopeByTokenHash).
//
// The delegation is to the service's VerifyDeviceToken, and that method in turn
// delegates to VerifyDeviceTokenWithScope: the middleware decides 403 from
// Device.Scope, so the SCOPED lookup is what has to run, or every device would
// arrive with an empty scope covering nothing and be refused on every protected
// route. Naming VerifyDeviceTokenWithScope here would be a second route to the
// same place and would leave the two names free to drift apart.
//
// The translation is NOT here, and must not be moved here: a second site that
// classified misses would be a second policy, and the one in the adapter is
// already covered from both sides.
func (v tokenVerifier) VerifyDeviceToken(ctx context.Context, token string) (auth.Device, error) {
	return v.pairing.VerifyDeviceToken(ctx, token)
}

// compile-time pin: the type Deps.Verifier is wired to really is a
// auth.TokenVerifier, so a future edit to either signature fails here rather
// than at the wiring site.
var _ auth.TokenVerifier = tokenVerifier{}
