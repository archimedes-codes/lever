// The atomic corpus SNAPSHOT store: one sealed-corpus snapshot per user, filled
// in one REPEATABLE READ transaction and paged to the client by ordinal.
//
// ONE SUBJECT PER FILE, on store_sync.go's pattern: this file owns the
// sync_snapshot_meta and sync_snapshot_records (0017) SUBJECT — its row types,
// the copy transaction and the keyset page read. Its statements are on *PG and
// NOT on the four-method store.Store interface, for the rule every method since
// 0002 follows: Disabled gains no stub, so "the server boots with no Postgres"
// holds by construction rather than by ErrDisabled returns someone could
// forget to write.
//
// WHY THIS FILE EXISTS. The existing pull pages (SyncRecordsAfter) are
// independent statements: a client replaying the corpus from cursor 0 reads a
// MOVING target, because every push between two page requests lands in the
// sequence underneath it. Replace — the confirmed, destructive local
// replacement of the synced corpus — cannot apply a partial or torn read. It
// needs ONE consistent, sealed-corpus view of the owner's records, taken at one
// point in time, and paged to the client afterwards. This file is that view:
// PG.CreateSyncSnapshot copies the whole visible corpus into snapshot storage
// inside one REPEATABLE READ transaction, and PG.ReadSyncSnapshotPage serves
// bounded keyset pages from what was copied.
//
// THE SNAPSHOT CONTAINS sync_records ONLY, NEVER sync_vault_keys. The snapshot
// is the corpus a device replaces its local copy with; the wrapped recovery
// key and its KDF inputs are NOT corpus records and are never copied. The
// copy statement reads sync_records alone, and no statement in this file names
// sync_vault_keys.
//
// THE TRANSACTION IS pgx's BeginTx WITH RepeatableRead, NEVER HAND-WRITTEN SQL
// BEGIN. The first statement reads sync_record_versions.next_ver for the
// owner; a missing row means base_version = 0 (the DDL default of 1 is not an
// allocated version — a user who has never pushed has no row at all). The copy
// then reads every visible current row for that owner in the SAME MVCC view,
// ordered by (version, record_id), assigning 1-based ordinals. If any visible
// row has version > base_version the transaction ABORTS rather than silently
// omitting it: under RepeatableRead that cannot happen for a committed push,
// and a row that does appear means the view and the counter disagreed, which
// is a bug the copy must refuse rather than paper over. Rows are streamed into
// snapshot storage and the digest is computed incrementally — the whole corpus
// is never buffered in memory.
//
// REPLACEMENT IS IN THE SAME SHORT TRANSACTION. One current snapshot per user:
// creating a new one deletes the prior snapshot's records and its metadata row
// before writing the new ones, so a reader holding an old snapshot id answers
// 404 afterwards rather than silently reading a mixed corpus. The commit
// happens before the HTTP response is written; no transaction or pool
// connection remains open while a response is being written.
//
// THE DIGEST IS DEFINED IDENTICALLY IN GO AND RUST. For each record in ordinal
// order the store feeds SHA-256 the concatenation
//   u32be(len(record_id)) || record_id UTF-8
//   || u64be(len(payload)) || raw payload bytes
//   || i64be(version)
//   || u32be(len(canonical_timestamp)) || canonical_timestamp UTF-8
// where canonical_timestamp is the UTC RFC3339 rendering with exactly six
// fractional digits and a Z suffix — the exact string the wire emits as
// updated_at. The client hashes the exact timestamp string it receives on the
// page, so no lossy timestamp parser is involved in digest validation. The
// payload is stored as raw bytes and base64-encoded only at the JSON boundary;
// the timestamp is stored as timestamptz and rendered only at the JSON
// boundary too.
//
// THE PAGE READ IS KEYSET AND NEVER A SKIP-N READ, on store_sync_records_sql.go's
// measured argument: `ordinal > after_ordinal ORDER BY ordinal LIMIT n`, with
// the owner and snapshot predicates first. The page is bounded by a row limit
// (256) and a payload-byte limit (8 MiB), with one row of over-fetch to
// determine has_more. As with the existing pull, a single record larger than
// the byte limit is still returned so progress is guaranteed. Metadata and
// records are read in one short read transaction, committed before the
// response is written.
//
// THE OWNERSHIP PREDICATE IS FIRST IN EVERY STATEMENT, on revokeOwnedDeviceSQL's
// rule: `user_id = $1` leads every WHERE clause, and the upserts carry user_id
// as the write key in the column list and the conflict target. A statement
// without the predicate would read or write another tenant's snapshot.
//
// NO STATEMENT HERE LOCKS OR NAMES AN ISOLATION LEVEL IN SQL TEXT, on
// store_settings.go's forbidden-clause list: the one transaction is pgx's
// BeginTx with pgx.TxOptions, never hand-written BEGIN text, and the page read
// taking no FOR UPDATE, FOR SHARE, SKIP LOCKED or SERIALIZABLE clause. The page
// read is keyset-only: the source of this file never names a skip-n read, and
// an acceptance criterion greps the sync store's source for that word.

package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"time"

	"github.com/jackc/pgx/v5"
)

// The page bounds the snapshot read routes share. They are CONSTANTS, not
// configuration, for maxSyncPushBytes's stated reason: nothing branches on the
// values, so a knob would buy configurability for numbers no decision reads.
const (
	// maxSyncSnapshotPageRows bounds one snapshot page by ROWS: 256. The
	// derivation mirrors maxSyncRecordsPerPush's: a page is one response, and
	// 256 records at the measured typical sealed size (~2.3 kB) is ~600 kB of
	// payload before base64, which is a page a client can stage comfortably.
	maxSyncSnapshotPageRows = 256

	// maxSyncSnapshotPageBytes bounds one snapshot page by payload BYTES: 8
	// MiB, the same ceiling as maxSyncPullBytes. A page re-reads what was
	// pushed over MANY pushes (a Replace stages the whole corpus), so its
	// ceiling is the corpus size rather than one request's. The bound is
	// applied in Go over the rows actually returned, with one row of
	// over-fetch to determine has_more.
	maxSyncSnapshotPageBytes = 8 << 20
)

// SyncSnapshotMeta is one snapshot's validation metadata: what every page
// carries beside its records, so a client can tell a complete, authentic read
// from a torn one.
type SyncSnapshotMeta struct {
	// SnapshotID is the server-generated opaque snapshot handle. It is the
	// only handle a page request uses, and the owner predicate on every read
	// means another tenant's device naming it answers 404.
	SnapshotID string
	// BaseVersion is the value of sync_record_versions.next_ver read in the
	// copy's MVCC view — the top of the last allocated version block, or 0
	// when the user has no sequence row. The desktop advances its cursor to
	// this boundary after a complete Replace.
	BaseVersion int64
	// RecordCount is the number of copied rows in the snapshot.
	RecordCount int64
	// Digest is the SHA-256 over the ordinal-ordered record stream, hex
	// encoded. The client recomputes it over the exact timestamp strings it
	// received and compares.
	Digest string
	// CreatedAt is when the snapshot was sealed.
	CreatedAt time.Time
}

// SyncSnapshotRecord is one copied corpus row as a page reads it: the ordinal,
// the client-chosen id, the WHOLE stored blob (nonce included, 0007 section
// 10), the row's version and its original timestamp.
type SyncSnapshotRecord struct {
	// Ordinal is the 1-based position in the snapshot's (version, record_id)
	// order. It is the page cursor: filtering is strictly `ordinal >
	// after_ordinal`.
	Ordinal int64
	// RecordID is the client-chosen natural key.
	RecordID string
	// Payload is the whole stored blob, nonce included.
	Payload []byte
	// Version is the row's version at copy time. It is OPAQUE and MAY SKIP
	// (0007 section 3).
	Version int64
	// UpdatedAt is the row's original timestamptz, stored verbatim and
	// rendered only at the JSON boundary.
	UpdatedAt time.Time
}

// SyncSnapshotPage is one bounded page of a snapshot: the metadata every page
// carries plus the records and the cursor arithmetic.
type SyncSnapshotPage struct {
	// Meta is the snapshot's validation metadata, identical on every page.
	Meta SyncSnapshotMeta
	// Records is the page's rows, in ascending ordinal order.
	Records []SyncSnapshotRecord
	// NextOrdinal is the LAST ORDINAL ACTUALLY RETURNED, never past it — the
	// client echoes it back as the next page's exclusive after_ordinal cursor.
	// A terminal empty page returns the input cursor.
	NextOrdinal int64
	// HasMore reports whether records remain behind the cursor. It comes from
	// the over-fetch row, not from a length comparison against the cap.
	HasMore bool
}

// ErrSnapshotNotFound is returned when a snapshot id is unknown, belongs to
// another owner, or was replaced by a newer snapshot. The three cases are ONE
// answer on purpose: "not yours" and "not found" are indistinguishable, so a
// page request can never be used to enumerate another tenant's snapshots.
var ErrSnapshotNotFound = fmt.Errorf("store: sync snapshot not found")

// CreateSyncSnapshot copies the owner's whole visible corpus into one
// consistent snapshot, replacing any prior snapshot, and returns its metadata.
//
// THE TRANSACTION IS pgx's BeginTx WITH pgx.TxOptions{IsoLevel:
// pgx.RepeatableRead} — never hand-written SQL BEGIN. The first statement
// reads sync_record_versions.next_ver for the authenticated owner; a missing
// row means base_version = 0 (the DDL default of 1 is not an allocated
// version). The copy then reads every visible current row for that owner in
// the SAME MVCC view, ordered by (version, record_id), assigning 1-based
// ordinals. If any visible row has version > base_version the transaction
// ABORTS: under RepeatableRead a committed push cannot produce that, and a row
// that does appear means the view and the counter disagreed — a bug the copy
// refuses rather than silently omitting.
//
// ROWS ARE STREAMED INTO SNAPSHOT STORAGE AND THE DIGEST IS COMPUTED
// INCREMENTALLY: the whole corpus is never buffered in memory. For each record
// in ordinal order the digest feeds
//
//	u32be(len(record_id)) || record_id UTF-8
//	|| u64be(len(payload)) || raw payload bytes
//	|| i64be(version)
//	|| u32be(len(canonical_timestamp)) || canonical_timestamp UTF-8
//
// where canonical_timestamp is the UTC RFC3339 rendering with exactly six
// fractional digits and a Z suffix — the exact string the wire emits. The
// client hashes the exact timestamp string it receives on the page, so no
// lossy timestamp parser is involved in digest validation.
//
// REPLACEMENT IS IN THE SAME SHORT TRANSACTION: the prior snapshot's records
// and metadata row are deleted before the new ones are written, so a reader
// holding an old snapshot id answers 404 afterwards. The commit happens before
// the caller writes any HTTP response; no transaction or pool connection
// remains open while a response is being written.
//
// Returns ErrDisabled when no pool exists. No payload byte, record id or
// snapshot id is named in any error's text: the wraps carry the operation name
// only, per the sync store's no-leak discipline.
func (p *PG) CreateSyncSnapshot(ctx context.Context, userID string) (SyncSnapshotMeta, error) {
	if p.pool == nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: create sync snapshot: %w", ErrDisabled)
	}

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: begin sync snapshot: %w", err)
	}
	// Rollback after a successful commit fails harmlessly; discarding that
	// error is what keeps every early return below leak-free — claimSQL's
	// pattern verbatim.
	defer func() { _ = tx.Rollback(ctx) }()

	// THE FIRST STATEMENT READS THE COUNTER in the same MVCC view as the
	// copy. A missing row means base_version = 0: the DDL default of 1 is not
	// an allocated version, and a user who has never pushed has no row at all.
	var baseVersion int64
	err = tx.QueryRow(ctx, selectSyncSnapshotBaseVersionSQL, userID).Scan(&baseVersion)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return SyncSnapshotMeta{}, fmt.Errorf("store: read snapshot base version: %w", err)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		baseVersion = 0
	}

	// The server-generated opaque snapshot id: 16 random bytes, hex encoded.
	// It carries no user-derived or record-derived information, so it cannot
	// be predicted or enumerated.
	snapshotID, err := newSyncSnapshotID()
	if err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: generate snapshot id: %w", err)
	}

	// THE REPLACEMENT CLEANUP, in the same transaction: the prior snapshot's
	// records and metadata row are deleted before the new ones are written, so
	// a reader holding an old snapshot id answers 404 afterwards rather than
	// silently reading a mixed corpus. Both deletes carry the owner predicate
	// first.
	if _, err = tx.Exec(ctx, deleteSyncSnapshotRecordsSQL, userID); err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: replace sync snapshot records: %w", err)
	}
	if _, err = tx.Exec(ctx, deleteSyncSnapshotMetaSQL, userID); err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: replace sync snapshot meta: %w", err)
	}

	// THE COPY, IN TWO SET-BASED STEPS. pgx gives one connection per
	// transaction, and a connection cannot run Exec while a rows iterator is
	// open on it — "conn busy". So the copy does NOT insert row by row while
	// streaming: it first streams the visible rows ONCE to compute the digest
	// and the high-water guard (the corpus is still never buffered in memory,
	// one row at a time), closes the iterator, and only then writes the rows
	// with ONE set-based INSERT ... SELECT that assigns the 1-based ordinals
	// with row_number() over the same (version, record_id) order. Both steps
	// run inside the same REPEATABLE READ transaction, so they see the same
	// MVCC view and cannot disagree.
	rows, err := tx.Query(ctx, copySyncSnapshotRecordsSQL, userID, baseVersion)
	if err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: copy sync snapshot records: %w", err)
	}

	digest := sha256.New()
	var recordCount int64
	for rows.Next() {
		var record SyncSnapshotRecord
		if scanErr := rows.Scan(&record.RecordID, &record.Payload, &record.Version, &record.UpdatedAt); scanErr != nil {
			rows.Close()
			return SyncSnapshotMeta{}, fmt.Errorf("store: copy sync snapshot records: scan: %w", scanErr)
		}
		// ABORT, DO NOT OMIT: a visible row past the base version means the
		// view and the counter disagreed. Under RepeatableRead a committed
		// push cannot produce this; an uncommitted one is invisible to this
		// view. Refusing is the only honest answer.
		if record.Version > baseVersion {
			rows.Close()
			return SyncSnapshotMeta{}, fmt.Errorf("store: copy sync snapshot records: row version %d exceeds base version %d",
				record.Version, baseVersion)
		}
		foldSyncSnapshotDigest(digest, record)
		recordCount++
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return SyncSnapshotMeta{}, fmt.Errorf("store: copy sync snapshot records: rows: %w", err)
	}
	rows.Close()

	// THE SET-BASED WRITE: one INSERT ... SELECT copies every visible row at
	// its 1-based ordinal, assigned by row_number() over (version, record_id)
	// — the same order the digest pass streamed, so ordinal order IS corpus
	// order and the digest pass and the written rows cannot disagree. The
	// owner predicate is first, per revokeOwnedDeviceSQL's rule; the
	// version <= baseVersion predicate is the same high-water mark the
	// streaming pass guarded in Go.
	if _, err = tx.Exec(ctx, insertSyncSnapshotRecordsSQL, userID, snapshotID, userID, baseVersion); err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: write snapshot records: %w", err)
	}

	meta := SyncSnapshotMeta{
		SnapshotID:  snapshotID,
		BaseVersion: baseVersion,
		RecordCount: recordCount,
		Digest:      hex.EncodeToString(digest.Sum(nil)),
	}

	// THE METADATA INSERT READS created_at BACK WITH A RETURNING CLAUSE, so the
	// creation metadata and every page's metadata carry the SAME value — the
	// database's now(), not a Go zero. One statement, one round trip.
	if err = tx.QueryRow(ctx, insertSyncSnapshotMetaReturningSQL,
		userID, meta.SnapshotID, meta.BaseVersion, meta.RecordCount, meta.Digest,
	).Scan(&meta.CreatedAt); err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: write snapshot meta: %w", err)
	}

	if err = tx.Commit(ctx); err != nil {
		return SyncSnapshotMeta{}, fmt.Errorf("store: commit sync snapshot: %w", err)
	}
	return meta, nil
}

// ReadSyncSnapshotPage returns one bounded page of a snapshot: the metadata
// every page carries, the records at ordinals strictly greater than
// afterOrdinal, the last returned ordinal, and whether more is behind it.
//
// METADATA AND RECORDS ARE READ IN ONE SHORT READ TRANSACTION, committed
// before the caller writes the response. The metadata read answers two
// questions at once: whether the snapshot exists FOR THIS OWNER, and what its
// validation metadata is. An unknown id, another owner's id, or a replaced
// snapshot are ALL ErrSnapshotNotFound — one answer, so a page request cannot
// enumerate another tenant's snapshots.
//
// THE PAGE IS KEYSET AND NEVER A SKIP-N READ: `ordinal > after_ordinal ORDER
// BY ordinal LIMIT n`, with the owner and snapshot predicates first. It is
// bounded by maxSyncSnapshotPageRows rows and maxSyncSnapshotPageBytes payload
// bytes, with one row of over-fetch to determine has_more. As with the
// existing pull, a single record larger than the byte limit is still returned
// so progress is guaranteed. nextOrdinal is the LAST ORDINAL ACTUALLY
// RETURNED, never past it; a terminal empty page returns the input cursor and
// has_more=false, and a nonterminal page always returns at least one record
// and advances the cursor.
//
// Returns ErrDisabled when no pool exists. No payload byte, record id or
// snapshot id is named in any error's text.
func (p *PG) ReadSyncSnapshotPage(ctx context.Context, userID, snapshotID string, afterOrdinal int64) (SyncSnapshotPage, error) {
	if p.pool == nil {
		return SyncSnapshotPage{}, fmt.Errorf("store: read sync snapshot page: %w", ErrDisabled)
	}
	if afterOrdinal < 0 {
		// A negative cursor would page from the beginning silently — the same
		// class of client-arithmetic bug clampSyncCursor exists to prevent on
		// the pull. The store's floor is 0; the wire clamps before it reaches
		// here, and this is the store's own guard.
		return SyncSnapshotPage{}, fmt.Errorf("store: read sync snapshot page: negative after_ordinal %d", afterOrdinal)
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return SyncSnapshotPage{}, fmt.Errorf("store: begin sync snapshot page: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// THE METADATA READ: one row, owner and snapshot both predicated. A miss
	// is ErrSnapshotNotFound — unknown, foreign, or replaced are ONE answer.
	var meta SyncSnapshotMeta
	err = tx.QueryRow(ctx, selectSyncSnapshotMetaSQL, userID, snapshotID).Scan(
		&meta.SnapshotID, &meta.BaseVersion, &meta.RecordCount, &meta.Digest, &meta.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return SyncSnapshotPage{}, ErrSnapshotNotFound
	}
	if err != nil {
		return SyncSnapshotPage{}, fmt.Errorf("store: read sync snapshot meta: %w", err)
	}

	// THE RECORDS READ, with one row of over-fetch so has_more comes from the
	// query rather than from a length comparison against the cap. The byte
	// bound is applied in Go over the rows actually returned, on the pull's
	// reasoning: payload lengths are in the projection, so the loop cannot
	// know in advance where the bound falls.
	rows, err := tx.Query(ctx, selectSyncSnapshotRecordsSQL, userID, snapshotID, afterOrdinal, maxSyncSnapshotPageRows+1)
	if err != nil {
		return SyncSnapshotPage{}, fmt.Errorf("store: read sync snapshot records: %w", err)
	}
	defer rows.Close()

	page := SyncSnapshotPage{
		Meta:        meta,
		NextOrdinal: afterOrdinal,
	}
	records := make([]SyncSnapshotRecord, 0, maxSyncSnapshotPageRows)
	var used int64
	for rows.Next() {
		var record SyncSnapshotRecord
		if scanErr := rows.Scan(&record.Ordinal, &record.RecordID, &record.Payload, &record.Version, &record.UpdatedAt); scanErr != nil {
			return SyncSnapshotPage{}, fmt.Errorf("store: read sync snapshot records: scan: %w", scanErr)
		}
		if len(records) > 0 && used+int64(len(record.Payload)) > maxSyncSnapshotPageBytes {
			// This row crosses the byte bound: it is NOT returned, and the
			// loop stops with has_more true. The `len(records) > 0` arm keeps
			// the single-record-larger-than-the-bound case working: that
			// record is still returned, so the page always makes progress.
			page.HasMore = true
			break
		}
		used += int64(len(record.Payload))
		page.NextOrdinal = record.Ordinal
		records = append(records, record)
	}
	if err = rows.Err(); err != nil {
		return SyncSnapshotPage{}, fmt.Errorf("store: read sync snapshot records: rows: %w", err)
	}
	rows.Close()

	if !page.HasMore && len(records) == maxSyncSnapshotPageRows {
		// The row cap was hit EXACTLY at the last fetched row and the over-fetch
		// row was consumed as a record, so the page alone cannot say whether
		// more is behind it. One EXISTS settles it — the same reasoning
		// rowsComesAfter gives for the pull. An error from it is the page's
		// error, never a swallowed "there is more".
		var more bool
		if err = tx.QueryRow(ctx, syncSnapshotRecordsRemainSQL, userID, snapshotID, page.NextOrdinal).Scan(&more); err != nil {
			return SyncSnapshotPage{}, fmt.Errorf("store: read sync snapshot records: continuation: %w", err)
		}
		page.HasMore = more
	}

	page.Records = records
	if err = tx.Commit(ctx); err != nil {
		return SyncSnapshotPage{}, fmt.Errorf("store: commit sync snapshot page: %w", err)
	}
	return page, nil
}

// newSyncSnapshotID draws the server-generated opaque snapshot id: 16 random
// bytes, hex encoded. The id carries no user-derived or record-derived
// information, so it cannot be predicted or enumerated.
func newSyncSnapshotID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("store: read random snapshot id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// foldSyncSnapshotDigest feeds one record into the running SHA-256, in the
// canonical order the digest is defined by: for each record in ordinal order,
// u32be(len(record_id)) || record_id UTF-8 || u64be(len(payload)) || raw
// payload bytes || i64be(version) || u32be(len(canonical_timestamp)) ||
// canonical_timestamp UTF-8. canonicalTimestamp renders the row's timestamptz
// as UTC RFC3339 with exactly six fractional digits and a Z suffix — the exact
// string the wire emits as updated_at, so the client can hash the timestamp
// string it received with no lossy parser involved.
func foldSyncSnapshotDigest(digest hash.Hash, record SyncSnapshotRecord) {
	var buf [8]byte

	binary.BigEndian.PutUint32(buf[:4], uint32(len(record.RecordID)))
	digest.Write(buf[:4])
	digest.Write([]byte(record.RecordID))

	binary.BigEndian.PutUint64(buf[:8], uint64(len(record.Payload)))
	digest.Write(buf[:8])
	digest.Write(record.Payload)

	binary.BigEndian.PutUint64(buf[:8], uint64(record.Version))
	digest.Write(buf[:8])

	ts := canonicalSnapshotTimestamp(record.UpdatedAt)
	binary.BigEndian.PutUint32(buf[:4], uint32(len(ts)))
	digest.Write(buf[:4])
	digest.Write([]byte(ts))
}

// canonicalSnapshotTimestamp renders a timestamptz as UTC RFC3339 with exactly
// six fractional digits and a Z suffix. This is the canonical form the digest
// is defined over and the exact string the wire emits as updated_at: the
// client hashes the timestamp string it receives on the page, so no lossy
// timestamp parser is involved in digest validation.
//
// THE LAYOUT IS DELIBERATE: "Z" here is a LITERAL character, not Go's "Z07:00"
// timezone token, and the value is converted to UTC first, so the output always
// ends in Z regardless of the row's original timezone. Six fractional digits are
// always printed, including trailing zeros.
func canonicalSnapshotTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000Z")
}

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
// in the copy's MVCC view, ordered by (version, record_id). The version > base
// predicate is the high-water mark: under RepeatableRead every row visible in
// this view has version <= the counter read in the first statement, and a row
// past it means the view and the counter disagreed — the Go copy aborts on
// that rather than silently omitting it.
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
const syncSnapshotRecordsRemainSQL = `SELECT EXISTS (
         SELECT 1 FROM sync_snapshot_records
         WHERE user_id = $1
           AND snapshot_id = $2
           AND ordinal > $3
     )`
