// Package auth — the self-management seam: DeviceReader and DeviceService.
//
// The self-management seam: the single-method DeviceReader a device reads its
// own row through, and DeviceService, which answers the management routes over it.
//
// This is a SEPARATE FILE and a SEPARATE TYPE from pairing.go's PairingService
// on purpose, for two reasons that are both recorded in the tree:
//
//   - pairing.go is PAST AGENTS.md's 600-line tripwire, and it has been since
//     the commit that added scope.go: unauthorized, writeAuthError,
//     VerifyDeviceTokenWithScope and insufficientScope all moved out to that
//     file, and the file was still over the line afterwards. That split and the
//     rule it came out of are recorded in
//     docs/decisions/0005-device-token-scope.md, under the bullet that records
//     the split as partial.
//     It stays there deliberately — a second split is a design decision for its
//     own card — so this is a note about the file's state rather than a target to
//     walk back, and no count is written here for the same reason none is worth
//     reading: the figure would go stale the first time either file moved. Either
//     way a new type that belongs beside it goes in its own file, because growing
//     that one further costs whoever reads it next.
//   - RevokeDevice already exists on PairingStore (pairing.go) and is reached
//     through PairingService.RevokeDevice. Declaring it here too would create a
//     second path to the same UPDATE.
//
// Declaring the interface in the consuming package is the pattern PairingStore
// and TokenVerifier already follow, and ARCHITECTURE.md endorses it: auth imports
// nothing of ours, so the persistence implementation satisfies DeviceReader
// structurally and neither side names a type from the other.
package auth

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

// CurrentDevice is one device's own row, as the management routes render it.
//
// It exists rather than four loose return values because the four belong to one
// thing and travel together from the reader to the response struct; the field
// names are what the response's JSON tags are written against.
type CurrentDevice struct {
	// Name is the human-supplied label, e.g. "work-laptop".
	Name string
	// CreatedAt is when the device paired.
	CreatedAt time.Time
	// RevokedAt is when the device was revoked, or nil while it is active.
	//
	// It is always nil on a row that comes back from CurrentDevice, which
	// filters revoked_at IS NULL. The field stays because the row type describes
	// the column, not the response: the handler deliberately does NOT put it on
	// the wire (see currentDeviceResponse in internal/server), and this is the
	// half of that decision a reader of the store's side needs to see.
	RevokedAt *time.Time
	// LastUsedAt is the most recent authenticated request that was allowed to
	// stamp it, or nil if the device has never been seen since the column
	// existed. It is a visibility signal only: nothing in lever expires a
	// device for an old value.
	LastUsedAt *time.Time
}

// DeviceReader reads a device's own row. It is declared here, in the consuming
// package, for the reason PairingStore and TokenVerifier are: auth imports
// nothing of ours, so the persistence implementation satisfies it
// structurally and neither side names a type from the other.
//
// It has exactly ONE method, and the two things it does not contain are the
// design rather than an oversight. A future reader will want to add one of
// them, so here is why neither belongs:
//
//   - No RevokeDevice. Revocation already exists on PairingStore and is reached
//     through PairingService.RevokeDevice; duplicating it here would create a
//     second path to the same UPDATE, and the two would drift.
//   - No list, no count, and no by-id-of-someone-else. The management routes are
//     self-only, so the device id is never a parameter and there is nothing to
//     authorise. A method that could name ANOTHER device is the one thing this
//     interface must not grow: research found no surveyed system that lets a
//     device-scoped credential manage its peers, and lever has no second,
//     higher-privilege credential class to elevate a device to. See
//     docs/research/device-management-list-and-revoke.md, finding F2.
//
// None of that is reopened by scope. A device token's scope IS checked on these
// routes now, by the RequireDeviceToken middleware before a handler runs — but
// it is a property of the CALLER'S OWN credential, resolved from the bearer
// token the caller presented, never from anything in the request's path or body.
// A scope therefore names what a caller may DO with its own device, never whose
// device it is: no scope can be spelled that lets a handler reach a second one.
// The peer-naming prohibition stands, and ADR 0005 is where the vocabulary that
// makes that argument possible is recorded.
type DeviceReader interface {
	// CurrentDevice returns the row for deviceID. A device that is not active
	// is not returned.
	//
	// The four values are plain strings, times and pointers rather than types
	// from this package, for the reason PairingStore's own doc gives: the
	// persistence layer must satisfy this without importing auth, and the
	// service below is what assembles the CurrentDevice.
	CurrentDevice(ctx context.Context, deviceID string) (name string, createdAt time.Time, revokedAt, lastUsedAt *time.Time, err error)
}

// DeviceService answers the self-management routes over a DeviceReader. It is a
// separate type from PairingService because PairingService.RevokeDevice already
// owns the revoke half and pairing.go is past AGENTS.md's 600-line tripwire —
// see docs/decisions/0005-device-token-scope.md for the split that landed with
// device-token scope, which that record states is only partial.
//
// Like PairingService it owns no SQL and maps no status code: it turns whatever
// the reader reports into a CurrentDevice and a sentinel a caller branches on,
// and internal/server is the layer that assigns HTTP statuses.
//
// No secret is ever logged: the one thing this type knows about a caller is its
// device id, which is identity rather than a credential, and a device token
// never reaches it at all.
type DeviceService struct {
	reader DeviceReader
	logger *slog.Logger
}

// NewDeviceService builds the device service over its reader. A nil logger falls
// back to slog.Default.
//
// A nil reader is accepted rather than rejected, matching NewPairingService: a
// process must still boot with no database, and the nil becomes an
// ErrStoreUnavailable at the call rather than a nil-pointer dereference in a
// request goroutine.
func NewDeviceService(reader DeviceReader, logger *slog.Logger) *DeviceService {
	if logger == nil {
		logger = slog.Default()
	}
	return &DeviceService{reader: reader, logger: logger}
}

// Current reads the calling device's own row.
//
// deviceID is the caller's OWN id, taken from the request context by
// auth.DeviceFrom rather than from a URL path parameter — that is what makes the
// route self-scoped by construction, and why there is no ownership check to
// write. Do not widen this to take an id from a request.
//
// A failed read returns the reader's error wrapped with %w and labelled with the
// device id. Naming the id in the error is allowed because a device id is
// identity rather than a credential, which is the same reasoning that lets the
// debug record below carry it.
func (s *DeviceService) Current(ctx context.Context, deviceID string) (CurrentDevice, error) {
	if s.reader == nil {
		return CurrentDevice{}, fmt.Errorf("auth: current device: %w", ErrStoreUnavailable)
	}

	name, createdAt, revokedAt, lastUsedAt, err := s.reader.CurrentDevice(ctx, deviceID)
	if err != nil {
		// %w and nothing else: the store's own sentinel has to survive into the
		// chain, because errors.Is matches by identity and internal/server is
		// the only package that imports both sides.
		return CurrentDevice{}, fmt.Errorf("auth: current device %s: %w", deviceID, err)
	}

	s.logger.Debug("current device", "device_id", deviceID)
	return CurrentDevice{
		Name:       name,
		CreatedAt:  createdAt,
		RevokedAt:  revokedAt,
		LastUsedAt: lastUsedAt,
	}, nil
}
