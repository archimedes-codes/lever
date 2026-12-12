package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The device self-read's unit tests, and they need no database. The ones that
// do live in store_devices_integration_test.go behind the `integration` build
// tag.
//
// This file mirrors store_devices.go the way store_pairing_test.go mirrors
// store_pairing.go, per AGENTS.md's "tests mirror their production file": a
// split file gets a split test file, so a reader of store_devices.go finds its
// tests here and not tangled into the pairing tests.
//
// This file does not import internal/auth, and must not: internal/store
// imports nothing of ours except internal/config (ARCHITECTURE.md's dependency
// rule), so a test file here that named auth.DeviceReader would create the very
// import edge the production code is forbidden to have. That *PG satisfies
// auth.DeviceReader structurally is proved from the auth side, not from here.

// TestCurrentDeviceRejectsADisconnectedStore pins the property every other
// *PG method has: a *PG with no pool answers ErrDisabled rather than
// nil-dereferencing inside a request goroutine.
//
// It is the reason CurrentDevice lives on *PG rather than on the Store
// interface: Disabled gains no stubs, so "the server boots with no Postgres"
// holds by construction rather than by an ErrDisabled return someone could
// forget to write. TestPGZeroValueIsSafe in store_test.go is the same claim for
// the lifecycle methods; TestPairingMethodsRejectADisconnectedStore is the same
// claim for the four pairing methods.
func TestCurrentDeviceRejectsADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool

	name, createdAt, revokedAt, lastUsedAt, err := p.CurrentDevice(context.Background(), "device")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("CurrentDevice() err = %v, want ErrDisabled", err)
	}
	// The failure returns no data. A handler that ignored the error and rendered
	// `name` would answer with the zero value rather than an empty field, and the
	// zero time is not a pairing date anyone can show a user.
	if name != "" {
		t.Errorf("CurrentDevice() name = %q, want the empty string alongside the error", name)
	}
	if !createdAt.IsZero() {
		t.Errorf("CurrentDevice() createdAt = %v, want the zero time alongside the error", createdAt)
	}
	if revokedAt != nil || lastUsedAt != nil {
		t.Errorf("CurrentDevice() returned timestamps alongside the error: revoked=%v lastUsed=%v", revokedAt, lastUsedAt)
	}
}

// TestCurrentDeviceSignature pins the SHAPE of the seam this package implements
// structurally against auth.DeviceReader: via reflect, the method value's type
// must be exactly
//
//	func(context.Context, string) (string, time.Time, *time.Time, *time.Time, error)
//
// so a dropped or added parameter fails here rather than in internal/auth,
// which has already been written against the old shape.
//
// BE HONEST ABOUT WHAT IT CANNOT DO: reflect sees types, not parameter NAMES,
// so it cannot distinguish the two *time.Time returns — revokedAt and lastUsedAt
// have the same type, and a reordering of them compiles cleanly and silently
// swaps the two fields of the response. It catches arity and type drift only.
// The order proof is data-level and lives in the integration file, where a
// claimed device reads back with a nil lastUsedAt and a nil revokedAt and the
// two are asserted separately.
func TestCurrentDeviceSignature(t *testing.T) {
	var p PG
	if got := reflect.TypeOf(p.CurrentDevice); got != wantCurrentDeviceShape {
		t.Errorf("CurrentDevice has type %v, want %v", got, wantCurrentDeviceShape)
	}
}

// wantCurrentDeviceShape is the expected method type, spelled as an ordinary
// function literal so a change to either side reads as a diff rather than as a
// string comparison.
var wantCurrentDeviceShape = reflect.TypeOf(func(context.Context, string) (string, time.Time, *time.Time, *time.Time, error) {
	return "", time.Time{}, nil, nil, nil
})

// TestCurrentDeviceSQLShape pins the self-read's projection and its revoked
// filter. Every assertion here is a decision from the design rather than a
// detail of the query text.
func TestCurrentDeviceSQLShape(t *testing.T) {
	// The revoked filter, on the read as well as on the lookup and the revoke. A
	// revoked device cannot authenticate, so it cannot reach the route this read
	// serves — the filter is there so the read cannot ever return a row whose
	// token is dead, which would be a state lever has no other way to produce.
	// Same reasoning as deviceSQLName, and TestClaimSQLShape pins that one.
	if !strings.Contains(deviceSQLCurrent, "revoked_at IS NULL") {
		t.Errorf("deviceSQLCurrent must exclude revoked devices — it must not return a row "+
			"whose token is dead, got:\n%s", deviceSQLCurrent)
	}

	// The self-read must not be able to reach a credential column. This is the
	// assertion that keeps a future edit from widening the projection: the query
	// is behind a route whose whole job is echoing a device's own row back at
	// it, and a token_hash in the projection is a token in a response body.
	if strings.Contains(deviceSQLCurrent, "token_hash") {
		t.Errorf("deviceSQLCurrent must not select a credential column; the self-read answers "+
			"with name and dates only, got:\n%s", deviceSQLCurrent)
	}

	// The two visibility columns this card adds the read FOR: created_at is the
	// pairing date, last_used_at is the staleness signal. last_used_at is
	// nullable with no DEFAULT (0003_devices_last_used_at.sql), so selecting it
	// is also what makes "never used" representable in the response.
	for _, want := range []string{"created_at", "last_used_at"} {
		if !strings.Contains(deviceSQLCurrent, want) {
			t.Errorf("deviceSQLCurrent must select %s — the self-read exists to show these two "+
				"dates, got:\n%s", want, deviceSQLCurrent)
		}
	}

	// One row, by primary key, no locking and no transaction text. This is a
	// plain read of the caller's own row: FOR UPDATE / SKIP LOCKED would be the
	// claim's concurrency instinct reaching for a statement that needs no
	// concurrency story, and a hand-written BEGIN is how you get "there is
	// already a transaction in progress" under pgx's managed block.
	for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "BEGIN", "COMMIT", "ROLLBACK"} {
		if strings.Contains(deviceSQLCurrent, unwanted) {
			t.Errorf("deviceSQLCurrent contains %q; a single-row read of the caller's own device "+
				"needs no locking and no transaction text, got:\n%s", unwanted, deviceSQLCurrent)
		}
	}
}
