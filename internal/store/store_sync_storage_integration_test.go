//go:build integration

package store

import (
	"context"
	"testing"
)

// The STORAGE PROBE against a real PostgreSQL: the three sizes split out of a
// table 0007 has created, and the same read against a deployment where the table
// is not there.
//
// ITS TWINS ARE store_sync_storage_test.go, which pins the statement's TEXT, the
// row type and the method's shape with no database, and
// TestSyncMethodsRejectADisconnectedStore in store_sync_test.go, which pins the
// no-pool guard. This file covers what only a real server can prove: that
// pg_total_relation_size really exceeds pg_relation_size once TOAST exists, that
// reltoastrelid resolves, and that an absent table is an empty scan rather than
// an error.
//
// openLivePG is the shared helper, defined in store_pairing_integration_test.go.
// It skips without LEVER_DATABASE_URL and it brings the two properties every
// test here depends on: the private schema lever_pairing_test rather than public
// (which matters to this file more than to any other — the probe resolves
// `sync_records` UNQUALIFIED, against the search path, so a probe that hardcoded
// a schema would report a present table as missing), and migrations.Up applied,
// which is what puts 0007's sync_records in the schema in the first place.
//
// It does not import internal/sync, and must not: a test file in package store
// that imported either that or internal/auth would create the exact import edge
// the production code is forbidden to have.

// TestSyncStorageStatSplitsTheThreeSizesAgainstALiveDatabase proves the probe
// reads a real relation: found is true, the main fork has bytes in it, and the
// total is not less than the main fork.
//
// THE THREE ASSERTIONS AND WHAT EACH ONE WOULD CATCH. found == true is the
// table's existence answered through the search path rather than through a
// hardcoded schema. HeapBytes > 0 is the main fork actually measured — 0007's
// CREATE TABLE plus whatever the fixture wrote, so a pg_relation_size that came
// back empty would mean the projection was reading the wrong relation.
// TotalBytes >= HeapBytes is the one inequality that must hold by construction,
// because pg_total_relation_size folds the main fork in with TOAST and the
// indexes and cannot subtract from either; a total BELOW the heap would mean the
// two size functions were reading different relations and the divergence the
// probe exists to report would be meaningless.
//
// THE OTHER TWO SIZES ARE NOT ASSERTED HERE, and the reason is that a floor
// would be a lie about this database rather than about the product: a handful of
// tiny records is far below the 2,032-byte TOAST crossover, so nothing in this
// schema is TOASTed and ToastBytes is legitimately 0 or 8192 depending on
// whether PostgreSQL has created the relation at all. That ambiguity is exactly
// what SyncStorageStat.ToastBytes's doc comment records, and the harness that
// needs a TOASTed corpus has to floor its payloads to get one — which is Task 4's
// job, not this test's.
func TestSyncStorageStatSplitsTheThreeSizesAgainstALiveDatabase(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const userLabel = "sync-storage-probe"
	syncTestUser(ctx, t, pg, userLabel)

	// A record is written so the relation is not an empty shell: the heap has a
	// row in it, the probe's own read does not care, and the assertion below is
	// about the table rather than about the corpus.
	user := syncTestUser(ctx, t, pg, userLabel).ID
	if _, err := pg.UpsertSyncRecords(ctx, user,
		[]SyncRecordIn{{RecordID: "r1", Payload: []byte("probe")}}); err != nil {
		t.Fatalf("the push returned an error: %v", err)
	}

	stat, found, err := pg.SyncStorageStat(ctx)
	if err != nil {
		t.Fatalf("SyncStorageStat() returned an error against a database that has "+
			"applied 0007: %v", err)
	}
	if !found {
		t.Fatal("SyncStorageStat() reported found == false against a database with a " +
			"sync_records table in it: the unqualified to_regclass('sync_records') did " +
			"not resolve through the search path")
	}
	if stat.HeapBytes <= 0 {
		t.Errorf("HeapBytes = %d, want > 0: pg_relation_size measured no main fork",
			stat.HeapBytes)
	}
	if stat.TotalBytes < stat.HeapBytes {
		t.Errorf("TotalBytes = %d is below HeapBytes = %d: pg_total_relation_size folds "+
			"the main fork in with TOAST and the indexes, so it cannot come back small"+
			"er — the two size functions are reading different relations",
			stat.TotalBytes, stat.HeapBytes)
	}

	// And the autovacuum columns came back at all. last_autovacuum is NULL until
	// the first autovacuum runs, so this asserts the scan survived the NULL rather
	// than that autovacuum has run: a non-pointer field would have failed here
	// with a scan error instead, on the one database shape an operator is most
	// likely to probe first.
	if stat.AutovacuumCount < 0 {
		t.Errorf("AutovacuumCount = %d, want >= 0: the scan did not read a counter",
			stat.AutovacuumCount)
	}
}

// TestSyncStorageStatReportsAnAbsentTableAsNotFound is the no-migrations case:
// a deployment that has not applied 0007 has nothing to report, and that is NOT
// an error.
//
// WHY IT IS A TEST AND NOT A COMMENT. `c.oid = to_regclass('sync_records')`
// returns zero rows when the table is absent, where `FROM sync_records` would
// answer SQLSTATE 42P01 — and the two read identically from a caller's side
// until something runs a sweeper against a database that predates the card, at
// which point the 42P01 form logs an Error per tick about a legal configuration.
// The shape is the contract, so it is proved against a server that has genuinely
// dropped the table rather than asserted from the statement's text.
//
// THE ABSENT TABLE IS BUILT BY DROP, AND THE SEARCH PATH IS WHAT MAKES THE DROP
// SAFE. The table is dropped from the private schema openLivePG created rather
// than from `public` — the migrations package's to break, and shared with the
// other test binary against this database — and this connection's search_path is
// then pointed at an empty schema that does NOT contain the shared one, so the
// unqualified `sync_records` in the statement resolves nowhere. The drop and the
// path are both undone by this test's cleanups, and the shared schema's own
// search_path parameter is left alone because it was set at connection time.
func TestSyncStorageStatReportsAnAbsentTableAsNotFound(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()

	// THE PREMISE FIRST: the table is there, or the case below proves nothing.
	if _, ok := scalarText(t, pg, `SELECT to_regclass('sync_records')::text`); !ok {
		t.Fatal("to_regclass('sync_records') resolved to nothing before the drop: the " +
			"fixture's schema has no sync_records, so this test would pass against a " +
			"table that was never there")
	}

	if _, err := pg.Pool().Exec(ctx, `DROP TABLE sync_records`); err != nil {
		t.Fatalf("dropping sync_records to build the absent-table case: %v", err)
	}
	t.Cleanup(func() {
		// THE SEARCH PATH IS STILL POINTED AT THE EMPTY SCHEMA at cleanup time, and
		// an unqualified statement against a path with no writable schema in it is
		// SQLSTATE 3F000 — which is what the first run of this test reported, from
		// inside a cleanup whose own error nobody would have read. So the path is
		// restored first, in its own statement, and the shared schema is left
		// exactly as freshTestSchema's cleanup finds it: the table it dropped is
		// gone with the schema, and re-creating it here would only duplicate 0007
		// inside a schema that is about to be dropped CASCADE.
		if _, err := pg.Pool().Exec(context.WithoutCancel(ctx),
			`SELECT set_config('search_path', $1, false)`, pairingTestSchema); err != nil {
			t.Errorf("restoring the search path to %s: %v", pairingTestSchema, err)
		}
	})

	// The search path is the mechanism the unqualified name resolves against, so
	// the case is completed by pointing this connection at a schema with no
	// sync_records in it AND no path back to the one that has it. set_config's
	// false argument scopes it to this session, which is what keeps it off every
	// other connection in the pool.
	const emptySchema = "lever_storage_empty_test"
	if _, err := pg.Pool().Exec(ctx,
		`DROP SCHEMA IF EXISTS `+emptySchema+` CASCADE; CREATE SCHEMA `+emptySchema); err != nil {
		t.Fatalf("creating the empty schema %s: %v", emptySchema, err)
	}
	t.Cleanup(func() {
		_, _ = pg.Pool().Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+emptySchema+` CASCADE`)
	})
	if _, err := pg.Pool().Exec(ctx,
		`SELECT set_config('search_path', $1, false)`, emptySchema); err != nil {
		t.Fatalf("pointing the search path at %s: %v", emptySchema, err)
	}

	// THE PREMISE AGAIN, read rather than assumed: with this search path there is
	// no reachable sync_records, so the case below is about an absent table and
	// not about a table that happens to be missing for some other reason.
	var reachable bool
	if err := pg.Pool().QueryRow(ctx,
		`SELECT to_regclass('sync_records') IS NOT NULL`).Scan(&reachable); err != nil {
		t.Fatalf("checking that sync_records is unreachable: %v", err)
	}
	if reachable {
		t.Fatalf("sync_records is reachable under search_path %q, so this test is not "+
			"proving the absent-table case", emptySchema)
	}

	stat, found, err := pg.SyncStorageStat(ctx)
	if err != nil {
		t.Fatalf("SyncStorageStat() returned an error for a deployment that has not "+
			"applied 0007: a missing table is not a failure and the sweeper would log "+
			"an Error per tick about it: %v", err)
	}
	if found {
		t.Errorf("SyncStorageStat() reported found == true with stat %+v against a "+
			"schema with no sync_records in it", stat)
	}
	if stat != (SyncStorageStat{}) {
		t.Errorf("SyncStorageStat() returned %+v alongside found == false; the zero "+
			"struct is what a caller that ignores found must be shown", stat)
	}
}
