// The total-sync STORAGE PROBE: one sample of sync_records' storage, its three
// sizes split so TOAST is visible, and the autovacuum state that says whether
// the system is keeping up.
//
// WHY A METRIC THAT CANNOT SEE TOAST IS BLIND HERE, stated because it is the
// whole reason this file exists and the reason is arithmetic rather than
// style. `payload` is bytea (0007_total_sync.sql) against a 2,032-byte TOAST
// crossover — heaptoast.h at 8 kB pages, the same figure
// docs/research/total-sync-design.md:75-76 carries — so a dead heap version
// costs roughly 60 bytes plus a TOAST pointer while a dead payload costs a whole
// sealed record, around 2.3 kB per ADR 0007, in roughly two TOAST chunk rows.
// On that arithmetic the dead bytes sit in pg_toast rather than in the heap on
// the order of 40 times over, and EVERY reading of this table that reports a
// heap-only number cannot see the difference.
//
// AND IT IS AN ARITHMETIC, NOT A MEASUREMENT OF THIS TABLE, which is worth
// writing down beside it rather than leaving for the next reader to discover.
// The 2.3 kB sealed record is ADR 0007's figure and not a distribution over
// lever's rows, and the one measured distribution the research has — the corpus
// this feature was modelled on — puts its MEDIAN payload at 1,479 B
// (docs/research/total-sync-design.md:60), which is BELOW the crossover and so
// is not TOASTed at all. Both facts matter and they pull in opposite directions:
// the 40× is why a heap-only reading is blind, and the sub-crossover median is
// why a harness measuring this probe has to floor its payloads or it measures a
// shape production may never hold. What the probe can say is where the bytes
// ARE, and that is a fact about the table it is run against rather than about
// the corpus it was designed from.
//
// WHY THE COLUMNS ARE SPLIT INTO THREE SIZES AND NOT ONE. pg_relation_size is
// the MAIN FORK only; pg_total_relation_size already folds TOAST and the indexes
// in, so the difference between them IS the TOAST signal, and it is the only
// cheap one available. pg_stat_user_tables filters `schemaname !~ '^pg_toast'`,
// so the TOAST relation is never its own row there: n_dead_tup is a heap-only
// number and no amount of waiting makes it see the payload. n_tup_hot_upd is
// beside it because HOT is what keeps an update out of the heap's bloat in the
// first place — an update that cannot be HOT writes a new heap version and a new
// index entry for every column that changed — and last_autovacuum with
// autovacuum_count is the half that says whether the system is keeping up.
//
// THE ROW TYPE STAYS HERE AND THE STATEMENT DOES NOT, and that asymmetry is the
// subject seam rather than a line count. store_sync_records_sql.go is the file
// every tenant-predicate audit opens, so a statement whose whole argument is
// "this one is deliberately NOT tenant-scoped" belongs where a reader auditing
// the other statements meets it. What this file owns is the type and the method,
// which is one subject: the shape a caller receives and the read that produces
// it.
//
// IT IS A CATALOG READ AND NOT A HEAP SCAN: no table lock, no payload column in
// the projection, and it is the first catalog read in this tree outside the
// migration runner. That is also why ARCHITECTURE.md's ownership table gives
// cmd/lever "any handler or SQL statement" as the thing it does not own — the
// statement is here rather than at its call site.
//
// WHAT IT DELIBERATELY DOES NOT DO. No pgstattuple, no relallvisible and no
// extension function: pgstattuple is not in postgres:16-alpine and no migration
// in this tree creates an extension, so a probe that called one would fail on
// every deployment it was meant to measure. No DDL either — this card adds no
// index and no migration, and migrations.Down still returns DownUnsupported.

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// SyncStorageStat is one sample of sync_records' storage: the three sizes split
// so TOAST is visible, and the autovacuum state that says whether the system is
// keeping up.
type SyncStorageStat struct {
	// LiveEst is pg_class.reltuples — a planner estimate, not a count. It is
	// ANALYZE-maintained and can lag the table by any number of writes, so it is
	// carried for its shape rather than trusted as a total.
	LiveEst int64
	// Pages is pg_class.relpages: the main fork's extent in 8 kB pages, which is
	// the size the heap actually holds rather than the size its rows describe.
	Pages int64
	// HeapBytes is pg_relation_size — MAIN FORK ONLY. It cannot see TOAST by
	// definition, which is the whole reason the field beside it exists.
	HeapBytes int64
	// ToastBytes is pg_relation_size of reltoastrelid — the payload's own home.
	// Zero is ambiguous and must be read against Pages: a table with no TOASTed
	// value has a genuinely empty TOAST relation, while an untouched table has
	// one pg_relation_size has never been asked about.
	ToastBytes int64
	// TotalBytes is pg_total_relation_size — heap + TOAST + indexes. The gap
	// between it and HeapBytes is the non-heap footprint, and it is the cheap
	// reading of "where did the bytes go".
	TotalBytes int64
	// StatLiveTup is pg_stat_user_tables.n_live_tup.
	StatLiveTup int64
	// StatDeadTup is pg_stat_user_tables.n_dead_tup — EXCLUDES TOAST.
	// pg_stat_user_tables filters `schemaname !~ '^pg_toast'`, so this is a
	// heap-only count and a small one does NOT mean the table is clean.
	StatDeadTup int64
	// NTupUpd is n_tup_upd, every non-HOT-visible update the counter has seen.
	NTupUpd int64
	// NTupHotUpd is n_tup_hot_upd — the structural-non-HOT check. Comparing it
	// against NTupUpd is what says whether updates are landing as HOT (which
	// reuses the heap version and writes no index entry) or as full row moves
	// (which bloat both).
	NTupHotUpd int64
	// LastAutovacuum is when autovacuum last ran on the relation, and it is a
	// POINTER because last_autovacuum is NULL until the first run: scanning NULL
	// into a time.Time errors in pgx, which would fail the read on a fresh
	// database — the most likely time an operator runs it.
	LastAutovacuum *time.Time
	// AutovacuumCount is how many times autovacuum has run on the relation.
	AutovacuumCount int64
}

// SyncStorageStat samples sync_records' storage and autovacuum state. It returns
// found == false when the table is absent, which is NOT an error: a deployment
// that has not applied 0007 has nothing to report, and reporting it as a failure
// would make the sweeper log an Error per tick about a configuration that is
// legal.
//
// It is a CATALOG READ: no heap scan, no table lock, sub-millisecond, and it
// never touches `payload`. It is the first catalog read in this tree outside the
// migration runner.
//
// IT IS ON *PG AND NOT ON the four-method store.Store interface, for the rule
// every sync method follows and that
// TestSettingsSweepIsAbsentFromTheStoreInterface pins for the settings sweep:
// Disabled gains no stub, so "the server boots with no Postgres" holds by
// construction rather than by an ErrDisabled return someone could forget to
// write.
//
// There is no userID parameter and adding one would change the question rather
// than narrow it: this read answers "how big is the table" and a tenant filter
// would make it a per-user read that no catalog column can answer.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) SyncStorageStat(ctx context.Context) (SyncStorageStat, bool, error) {
	if p.pool == nil {
		return SyncStorageStat{}, false, fmt.Errorf("store: sync storage stat: %w", ErrDisabled)
	}

	var stat SyncStorageStat
	err := p.pool.QueryRow(ctx, selectSyncStorageStatSQL).Scan(
		&stat.LiveEst,
		&stat.Pages,
		&stat.HeapBytes,
		&stat.ToastBytes,
		&stat.TotalBytes,
		&stat.StatLiveTup,
		&stat.StatDeadTup,
		&stat.NTupUpd,
		&stat.NTupHotUpd,
		&stat.LastAutovacuum,
		&stat.AutovacuumCount,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		// to_regclass('sync_records') found nothing, so the join produced no row:
		// the table is absent, which is a fact about this deployment and not a
		// failure to read it. The zero struct is returned with it so a caller that
		// ignores found cannot mistake a size for a measurement.
		return SyncStorageStat{}, false, nil
	}
	if err != nil {
		return SyncStorageStat{}, false, fmt.Errorf("store: sync storage stat: %w", err)
	}
	return stat, true, nil
}
