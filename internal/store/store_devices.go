// The device self-read: one row, the caller's own, for the management routes
// that let a device see and retire itself.
//
// *PG satisfies auth.DeviceReader STRUCTURALLY, and there is no import of
// internal/auth here and there must never be one — the same dependency rule
// that keeps internal/auth out of store_pairing.go (ARCHITECTURE.md). The seam
// works because every name in this file's surface is a type both packages
// already have: string, time.Time, *time.Time, error. If that ever changes,
// the answer is to change the interface in internal/auth, not to add the import.
//
// The one thing this file deliberately does NOT read is the device's scope. The
// scope lives on `devices`, is granted at claim time, and is read by
// DeviceScopeByTokenHash in store_device_lookup.go — NOT by this file's
// deviceSQLCurrent, because the self-read already runs after authentication and
// re-checking the caller's own scope there would be a second policy for one
// fact. That is why CurrentDevice's four-value signature, and the
// TestCurrentDeviceSignature assertion on it, are untouched by the scope work.
//
// One subject per file, per AGENTS.md: store_pairing.go owns the pairing
// methods and the claim transaction, this file owns the device read. The split
// is AGENTS.md's own — it names store_devices.go as the expected sibling of
// store_pairing.go — so a device read is not a third subject bolted onto the
// pairing file.

package store

import (
	"context"
	"fmt"
	"time"
)

// deviceSQLCurrent is the self-read behind GET /v1/devices/current: one device, by id,
// and only while it is active.
//
// The column order is the Scan order, and `id` is deliberately absent: the
// caller already has the id it asked by, and echoing it back would be a field a
// client could not use. The `revoked_at IS NULL` filter is unreachable from a
// live request — a revoked device cannot authenticate, so it cannot reach the
// route — and it is there so the read cannot ever return a row whose token is
// dead, which would be a state lever has no other way to produce. Same
// reasoning as deviceSQLName in store_device_lookup.go.
const deviceSQLCurrent = `SELECT name, created_at, revoked_at, last_used_at
     FROM devices
   WHERE id = $1
     AND revoked_at IS NULL`

// CurrentDevice reads the device's own row: name, pairing date, revocation stamp and
// last-seen stamp. A device that is not active is not returned.
//
// revokedAt is nil for an active device and lastUsedAt is nil for one never seen
// since 0003_devices_last_used_at.sql added the column — both are nullable
// columns and both scan into *time.Time; created_at is NOT NULL, so it scans
// into time.Time. pgx refuses a NULL into a non-nullable target, so getting the
// two kinds backwards fails only against a real database (see classifyClaimFailure
// in store_pairing.go for the rule at length).
//
// No match — a device that does not exist, or one that has been revoked — is
// pgx.ErrNoRows, wrapped. Match it with errors.Is, never with ==, because
// pgx.ErrNoRows is a proxy error, and the wrap is %w rather than %v so the
// sentinel survives it.
//
// Returns ErrDisabled when no pool exists. The method is on *PG and NOT on the
// Store interface, so Disabled gains no stub and "the server boots with no
// Postgres" holds by construction.
func (p *PG) CurrentDevice(ctx context.Context, deviceID string) (name string, createdAt time.Time, revokedAt, lastUsedAt *time.Time, err error) {
	if p.pool == nil {
		return "", time.Time{}, nil, nil, fmt.Errorf("store: current device: %w", ErrDisabled)
	}

	// QueryRow, exactly as DeviceByTokenHash does: one row, no transaction, no
	// pgx.Collect — there is none anywhere in this tree and none belongs here.
	row := p.pool.QueryRow(ctx, deviceSQLCurrent, deviceID)
	if scanErr := row.Scan(&name, &createdAt, &revokedAt, &lastUsedAt); scanErr != nil {
		return "", time.Time{}, nil, nil, fmt.Errorf("store: current device %s: %w", deviceID, scanErr)
	}
	return name, createdAt, revokedAt, lastUsedAt, nil
}
