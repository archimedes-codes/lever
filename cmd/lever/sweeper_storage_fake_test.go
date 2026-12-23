// Shared test double for the storage sweeper, in its own file because six other test
// files in this package instantiate it: sweeper_background_test.go,
// notify_worker_lifecycle_test.go, notify_worker_missing_table_test.go, presence_test.go,
// sweeper_storage_test.go and sweeper_storage_loop_test.go. It is a helper, not a subject —
// the sweep/record tests and the loop/wiring tests live in sweeper_storage_test.go and
// sweeper_storage_loop_test.go.
package main

import (
	"context"
	"sync"

	"github.com/archimedes-codes/lever/internal/store"
)

// fakeStorageSweeper is a syncStorageSweeper that reports a fixed sample, mirroring
// fakePairingSweeper (sweeper_background_test.go) line for line: ONE mutex-guarded
// counter, sweptCount() as the read every test in this package uses, and no state a
// sweeper of production shape would have.
//
// IT CARRIES NO LATCH AND NO "RESET". A sweeper that remembered whether it had already
// complained would need mutable per-sweeper state, and sweepPairingCodes' "Logged PER SWEEP
// rather than once per process" paragraph is the
// record of why that is the worse failure: a latched record goes stale on a restart, so
// the one time an operator looks at a freshly booted process the line is missing.
type fakeStorageSweeper struct {
	mu    sync.Mutex
	swept int
	// stat is what every sweep reports. It is read under the same lock as the counter
	// so a test that sets it before starting a loop races nothing.
	stat  store.SyncStorageStat
	found bool
	// err, when non-nil, is returned INSTEAD of the sample: the failed-probe arm.
	err error
	// block, when set, is waited on with the sweeper's own context. It is the shape a
	// lock-blocked catalog read has — pg_relation_size takes ACCESS SHARE, so it waits
	// behind any ACCESS EXCLUSIVE holder — and it is what TestSweepStorageStatDoesNotOut-
	// liveItsDeadline parks the probe in.
	block bool
}

func (f *fakeStorageSweeper) SyncStorageStat(ctx context.Context) (store.SyncStorageStat, bool, error) {
	if f.block {
		// The real statement would return when the deadline hits. This does the same
		// thing and says nothing, because the property under test is WHEN sweepStorageStat
		// returns and not what it logs on the way out.
		<-ctx.Done()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.swept++
	return f.stat, f.found, f.err
}

// sweptCount reports how many probes the double has served, under its own lock.
func (f *fakeStorageSweeper) sweptCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.swept
}
