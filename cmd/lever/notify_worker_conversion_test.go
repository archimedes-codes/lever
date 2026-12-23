package main

import (
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// THE CONVERSION'S PINS: the typed-nil conversion is a NAMED function, and these are the
// two tests that name it. notifyQueueFor cannot put a nil *store.PG inside an interface,
// and buildNotifyQueue is nil without a database rather than a queue over a nil pool.
//
// SPLIT OUT OF notify_worker_test.go, which held five subjects in one 853-line file. Its
// siblings, each named for one subject: notify_worker_lifecycle_test.go (the goroutine's
// lifecycle and its shutdown drain), notify_worker_missing_table_test.go (the deployment
// arm), notify_worker_dead_letters_test.go (the boot count) and
// notify_worker_error_leaks_test.go (the two %T pins).

// Rule 4 and the typed-nil pin, which pairingSweeperFor's doc says is the reason the
// conversion is a NAMED function rather than an inlined assertion: an inlined assertion
// is unreachable by every test in cmd/lever, and assigning a nil *store.PG straight into
// an interface field makes the field NON-nil while holding a nil pointer — which would
// start a goroutine to drain a store that has no table.
//
// Both halves are asserted, because asserting only the nil half would pass on a function
// that always returned nil.
func TestNotifyQueueForPinsTheTypedNilConversion(t *testing.T) {
	if got := notifyQueueFor(store.NewDisabled()); got != nil {
		t.Errorf("notifyQueueFor(store.NewDisabled()) = %v, want nil: a disabled store has no "+
			"notification_queue table, and a non-nil result would start a worker to drain it", got)
	}
	if got := notifyQueueFor(nil); got != nil {
		t.Errorf("notifyQueueFor(nil) = %v, want nil", got)
	}
	if got := notifyQueueFor((*store.PG)(nil)); got != nil {
		t.Errorf("notifyQueueFor((*store.PG)(nil)) = %v, want nil", got)
	}

	// AND THE SUCCESS HALF, over a *store.PG a test can build without a pool: the
	// conversion is a type assertion, so a *store.PG yields itself whatever its unexported
	// pool holds. buildNotifyQueue below is the caller that would panic on a nil pool, and
	// it is never reached with one in production — store.Open is the only constructor.
	pg := &store.PG{}
	if got := notifyQueueFor(pg); got != pg {
		t.Errorf("notifyQueueFor(*store.PG) = %v, want the same pointer: the success half of the "+
			"conversion is what every configured-database boot takes", got)
	}
}

// buildNotifyQueue's nil branch is the no-database case, and the assertion is that it
// returns nil rather than a queue over a nil pool — the same fact one layer up from
// notifyQueueFor's.
func TestBuildNotifyQueueIsNilWithoutADatabase(t *testing.T) {
	if got := buildNotifyQueue(nil, quietLogger(), nil, nil); got != nil {
		t.Errorf("buildNotifyQueue(nil, …) = %v, want nil", got)
	}
}
