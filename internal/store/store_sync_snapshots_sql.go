package store

// The SQL statements of the atomic corpus SNAPSHOT store, in one subject file
// beside store_sync_snapshots.go (the methods and row types) and
// store_sync_records_sql.go (the pull's statements). One subject per file, on
// AGENTS.md's rule: the methods change for transaction reasons, the statements
// for query-shape reasons, and keeping them apart is what lets each file be
// read in one pass. The statements are declared here so a statement-text pin
// in a _test.go file reads the REAL constant rather than a copy.
//
// EVERY STATEMENT CARRIES THE OWNERSHIP PREDICATE FIRST, on
// revokeOwnedDeviceSQL's rule: `user_id = $1` leads every WHERE clause, and
// the upserts carry user_id as the write key in the column list and the
// conflict target. A statement without the predicate would read or write
// another tenant's snapshot.
//
// NO STATEMENT HERE LOCKS OR NAMES AN ISOLATION LEVEL IN SQL TEXT: the one
// copy transaction is pgx's BeginTx with pgx.TxOptions, never hand-written
// BEGIN text, and no statement takes FOR UPDATE, FOR SHARE, SKIP LOCKED or
// SERIALIZABLE. The page read is keyset-only.

// selectSyncSnapshotBaseVersionSQL reads the owner's sequence counter in the
// copy's MVCC view. A missing row is NOT an error: it means base_version = 0,
// because the DDL default of 1 is not an allocated version — a user who has
// never pushed has no row at all.
//
// THE OWNERSHIP PREDICATE IS FIRST, per revokeOwnedDeviceSQL's rule.
const selectSyncSnapshotBaseVersionSQL = `SELECT next_ver
     FROM sync_record_versions
     WHERE user_id = $1`

// copySyncSnapshotRecordsSQL streams every visible current row for the owner
// in the copy's MVCC view, ordered by (version, record_id), at or below the
// base version. The version <= $2 predicate is the high-water mark the Go copy
// guards against: under RepeatableRead every row visible in this view has
// version <= the counter read in the first statement, so a row past it can only
// appear if the view and the counter disagreed — and the Go copy aborts on that
// rather than silently omitting it. THE UNFILTERED ASSERTION
// (assertSyncSnapshotHighWaterSQL) reads the owner's rows WITHOUT the version
// predicate so the guard is reachable: a filtered copy could never see the row
// it is meant to refuse.
//
// THE OWNERSHIP PREDICATE IS FIRST, per revokeOwnedDeviceSQL's rule. No
// locking clause: the copy is a read of the caller's own records inside the
// RepeatableRead transaction, and the settings file's forbidden-clause list
// (FOR UPDATE, FOR SHARE, SKIP LOCKED, SERIALIZABLE) applies unchanged.
const copySyncSnapshotRecordsSQL = `SELECT record_id, payload, version, updated_at
     FROM sync_records
     WHERE user_id = $1
       AND version <= $2
     ORDER BY version, record_id`

// assertSyncSnapshotHighWaterSQL reads the owner's rows at or above the base
// version WITHOUT the upper bound the copy applies, so the high-water guard in
// Go is reachable. Under RepeatableRead a committed push cannot produce a row
// with version >= baseVersion beyond the counter's own block; a row that does
// appear means the view and the counter disagreed, which is a bug the copy must
// refuse rather than paper over. The query is unfiltered on purpose: a
// `version <= $2`-filtered assertion could never see the row it exists to
// catch. It reads at most one row — the first disagreement is enough to abort.
//
// THE OWNERSHIP PREDICATE IS FIRST, per revokeOwnedDeviceSQL's rule.
const assertSyncSnapshotHighWaterSQL = `SELECT version
     FROM sync_records
     WHERE user_id = $1
       AND version > $2
     ORDER BY version, record_id
     LIMIT 1`

// deleteSyncSnapshotRecordsSQL removes every record of the owner's prior
// snapshot. It runs in the same short transaction as the new copy, so
// replacement is atomic: a reader holding an old snapshot id answers 404
// afterwards rather than reading a mixed corpus.
//
// THE OWNERSHIP PREDICATE IS FIRST, per revokeOwnedDeviceSQL's rule. The
// snapshot index (snapshot_id) serves the delete's snapshot-side lookup.
const deleteSyncSnapshotRecordsSQL = `DELETE FROM sync_snapshot_records
     WHERE user_id = $1`

// deleteSyncSnapshotMetaSQL removes the owner's prior snapshot metadata row,
// in the same transaction as the records cleanup and the new insert.
const deleteSyncSnapshotMetaSQL = `DELETE FROM sync_snapshot_meta
     WHERE user_id = $1`

// insertSyncSnapshotRecordsSQL copies every visible row of the owner into
// snapshot storage in ONE set-based statement, assigning the 1-based ordinal
// with row_number() over (version, record_id) — the same order the digest
// pass streamed, so ordinal order IS corpus order. The owner predicate is
// first, per revokeOwnedDeviceSQL's rule, and the version <= baseVersion
// predicate is the same high-water mark the streaming pass guarded in Go.
//
// THE STATEMENT IS SET-BASED ON PURPOSE: pgx gives one connection per
// transaction and cannot Exec while a rows iterator is open on it ("conn
// busy"), so the copy never inserts row by row while streaming. The
// streaming pass computes the digest and the high-water guard; this statement
// writes the rows, inside the same REPEATABLE READ transaction and the same
// MVCC view.
//
// THE PARAMETER BINDING IS THE OWNERSHIP GUARANTEE: $1 and $3 are BOTH the
// owner id (the write key in the column list and the source-row predicate),
// $2 is the snapshot id and $4 is the base version. A statement that bound
// the owner only in the column list and not in the WHERE clause would copy
// another tenant's rows into this owner's snapshot.
const insertSyncSnapshotRecordsSQL = `INSERT INTO sync_snapshot_records
     (user_id, snapshot_id, ordinal, record_id, payload, version, updated_at)
     SELECT $1, $2, row_number() OVER (ORDER BY version, record_id),
            record_id, payload, version, updated_at
     FROM sync_records
     WHERE user_id = $3
       AND version <= $4
     ORDER BY version, record_id`

// insertSyncSnapshotMetaSQL writes the snapshot's validation metadata: the
// opaque id, the boundary, the count and the digest. One row per user; the
// replacement cleanup above deleted the prior row in the same transaction.
const insertSyncSnapshotMetaSQL = `INSERT INTO sync_snapshot_meta
     (user_id, snapshot_id, base_version, record_count, digest)
     VALUES ($1, $2, $3, $4, $5)`

// insertSyncSnapshotMetaReturningSQL is the same insert with a RETURNING
// clause for created_at, so the creation metadata carries the SAME value every
// page read will return — the database's now(), never a Go zero. The creation
// path uses this form; the plain insert above stays for readers of the
// statement text.
const insertSyncSnapshotMetaReturningSQL = `INSERT INTO sync_snapshot_meta
     (user_id, snapshot_id, base_version, record_count, digest)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING created_at`

// selectSyncSnapshotMetaSQL reads one snapshot's metadata, predicated on BOTH
// the owner and the snapshot id. A miss is ErrSnapshotNotFound — unknown,
// foreign, or replaced are ONE answer, so a page request cannot enumerate
// another tenant's snapshots.
const selectSyncSnapshotMetaSQL = `SELECT snapshot_id, base_version, record_count, digest, created_at
     FROM sync_snapshot_meta
     WHERE user_id = $1
       AND snapshot_id = $2`

// selectSyncSnapshotRecordsSQL reads one bounded keyset page: ordinals
// strictly greater than the cursor, in ascending ordinal order, with one row
// of over-fetch so has_more comes from the query rather than from a length
// comparison against the cap.
//
// THE PAGE IS KEYSET AND NEVER A SKIP-N READ, on store_sync_records_sql.go's
// measured argument. The owner and snapshot predicates are FIRST, per
// revokeOwnedDeviceSQL's rule. No locking clause and no skip-n read: the page is a
// read of the caller's own snapshot inside one short read transaction.
const selectSyncSnapshotRecordsSQL = `SELECT ordinal, record_id, payload, version, updated_at
     FROM sync_snapshot_records
     WHERE user_id = $1
       AND snapshot_id = $2
       AND ordinal > $3
     ORDER BY ordinal
     LIMIT $4`

// syncSnapshotRecordsRemainSQL answers "is there more behind this cursor" for
// the one case the over-fetch cannot: the row cap was hit EXACTLY at the last
// fetched row. It is an EXISTS, not a COUNT, on rowsComesAfter's reasoning.
// It is retained for readers of the statement text; the page read now derives
// has_more from the over-fetch row alone, so no production caller uses it.
const syncSnapshotRecordsRemainSQL = `SELECT EXISTS (
         SELECT 1 FROM sync_snapshot_records
         WHERE user_id = $1
           AND snapshot_id = $2
           AND ordinal > $3
     )`
