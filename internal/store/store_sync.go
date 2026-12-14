// The total-sync RECORD store: N sealed records per user and one version
// sequence per user — the methods behind /v1/sync's records, pull and manifest
// routes, and the version sequence's allocation.
//
// ONE SUBJECT PER FILE, on store_settings.go's pattern: this file owns the
// sync_records and sync_record_versions (0007) SUBJECT — its row types, its four
// methods and the sequence allocation — and its tests mirror it —
// store_sync_test.go with no database and
// store_sync_integration_test.go behind `integration`. THE VAULT KEY IS A
// SIBLING FILE, NOT A THIRD SUBJECT HERE: store_sync_vault.go owns
// sync_vault_keys and the two statements over it, because "the wrapped recovery
// key and the three columns a client needs to derive from it" is one subject
// read in one pass and the record table is another. The split is AGENTS.md's
// own rule — a file at 683 lines with the vault key's methods and constants
// appended at both ends is two files, and the reason for the seam was still
// obvious at the moment it was cut. Its statements are on
// *PG and NOT on the four-method store.Store interface, for the rule every
// method since 0002 follows: Disabled gains no stub, so "the server boots with
// no Postgres" holds by construction rather than by ErrDisabled returns
// someone could forget to write.
//
// THE OWNERSHIP PREDICATE IS IN EVERY STATEMENT, on the rule
// revokeOwnedDeviceSQL states: it lives in the SQL rather than in a Go check the
// next caller can forget. The count is EIGHT statements across the sync stores —
// six over the records and the sequence (allocateSyncVersionsSQL,
// upsertSyncRecordSQL, pullSyncRecordsSQL, syncRecordsRemainSQL,
// selectSyncRecordsForIDsSQL, selectSyncManifestSQL) and two over the vault key
// (selectVaultKeySQL, upsertVaultKeySQL) — and a statement without it would read
// or write another tenant's corpus. THREE OF THE SIX ARE UPSERTS AND CARRY NO
// `WHERE` CLAUSE AT ALL, which is not an omission: in an upsert the owner is the
// WRITE KEY and the conflict target, bound as $1 in the column list and named in
// `ON CONFLICT (user_id)` / `ON CONFLICT (user_id, record_id)`. THAT is what
// their ownership guarantee rests on — the conflict target is the table's primary
// key with user_id first, so a create cannot name another tenant's row and a
// re-push cannot reach one — and the predicate is a primary key rather than a
// filter precisely because on the create arm there is no row to filter.
//
// The six record-side statements live in three files by SUBJECT, not by count:
// the allocation and the by-id export read stay here; the record upsert, the
// keyset pull and the continuation EXISTS are in store_sync_records_sql.go; the
// manifest read and its cap are in store_sync_manifest.go. A reader who wants a
// statement's TEXT opens its file, and a reader who wants to know what a push
// does opens this one.
//
// THE VERSION BLOCK IS MONOTONIC, NOT CONTIGUOUS, and a naive reading of the
// sequence produces a WRONG CLIENT and a false justification for this file's
// transaction. 0007 section 3 is the authority: a push of N records allocates a
// block of N, and a record that already exists takes a NEW version when it is
// re-pushed, so the versions the unchanged records consumed are burned and
// carried by no row. THE ORDINARY RE-PUSH PATH PRODUCES THE GAPS, not only a
// crash between statements; that is correct, and it is why the version is opaque
// (SyncStorage 2.0's rule: the client must never assume version 5 is followed by
// version 6).
//
// WHY THE N INSERTS AND THE COUNTER SHARE ONE EXPLICIT READ-COMMITTED
// TRANSACTION — a departure from store_settings.go's "NO TRANSACTION HERE
// EITHER", and store_settings.go's header is the in-tree precedent for
// explaining such a departure rather than leaving the next reader to file it
// as an inconsistency. Two reasons that are NOT it, both worth writing down as
// refuted rather than silently deleted because each makes the transaction look
// removable: "a crash between the counter and the inserts hands out a version no
// row carries" (a transaction does not prevent it — the inserts are uncommitted
// either way, and a rolled-back block is burned whether or not the counter move
// was in the same transaction), and "a pull could observe rows at version 90
// while the counter still read 40" (under read-committed it cannot: every insert
// here is UNCOMMITTED until the commit below, and a concurrent pull's snapshot
// excludes uncommitted rows, so the block and the counter move become visible at
// the same instant with or without the explicit BEGIN). Read-committed being
// per-statement cuts the other way from that claim — without the transaction
// each insert would commit ALONE, which is what could actually show a row whose
// counter move has not landed.
//
// WHAT THE TRANSACTION ACTUALLY BUYS, and both halves are real:
//
//   - ATOMICITY — all N rows or none. Without it one failed insert leaves a
//     client told 500 with some rows written and no way to say which, and the
//     counter already advanced past the versions the unwritten rows would have
//     held.
//   - THE COUNTER'S ROW LOCK ACROSS THE BLOCK. The allocation's DO UPDATE arm
//     takes a row lock on the user's sync_record_versions row and holds it to
//     the commit, so two concurrent pushes by the same user serialise: the
//     second cannot allocate from the counter until the first commits, which is
//     what keeps two blocks from overlapping into a re-issued version. It is the
//     lock that serialises the ALLOCATION, not a visibility guarantee about the
//     rows.
//
// store_pairing.go's claimSQL is the in-tree precedent for a transaction over
// two statements, and its read-committed argument (no SERIALIZABLE, which buys
// nothing over the mechanism lever has here; no FOR UPDATE, which would hold a
// lock across a device's typing) applies unchanged.
//
// THE ALLOCATION IS AN UPSERT AND NOT A BARE UPDATE, for the reason 0007
// section 4 records: sync_record_versions has NO default row, so a bare
// `UPDATE … RETURNING` against a user's first push matches zero rows and pgx
// returns ErrNoRows — a 500 on the most ordinary request in the system. The
// upsert form creates the row and allocates in one statement, which is
// store_pairing.go's deviceSQL / store_users.go's upsertUserSQL shape.
//
// AND THE BLOCK IT ALLOCATES STARTS AT 1, which is worth a paragraph because an
// off-by-one here is silent data loss rather than a cosmetic one. next_ver HOLDS
// THE TOP OF THE LAST BLOCK ALLOCATED — DEFAULT 1 reads as "a user at the start
// of the sequence" — and the block is `returned - n + 1` through `returned`, so
// the create arm creates the row at n (block 1..n) and the advance arm adds n to
// the existing value (block V+1..V+n). An earlier form created the row at n + 1
// while reading that value as the top, so every first push allocated 2..n+1 and
// VERSION 1 WAS ALLOCATABLE BY NOBODY: silent, because the block was still
// monotonic and still n wide, and unrecoverable by a client, because the pull's
// predicate is `version > $cursor` and its documented default cursor is 0 — a
// record at version 1 is reachable only from there.
//
// THE PUSH IS BOUNDED BY BOTH, and the two bounds answer different questions:
// maxSyncPushBytes bounds the BODY (what one request may carry) and
// maxSyncRecordsPerPush bounds the STATEMENT COUNT (how many round trips one
// transaction may hold the user's counter lock for). The byte bound alone does
// not bound the second — 4 MiB of ~100-byte records is ~40,000 sequential
// QueryRow calls inside one transaction — which is what internal/server's
// record-count bound is for, and its derivation is in
// internal/server/handlers_sync.go beside the handler that reads the count.
//
// ENCRYPTION IS NOT IN THIS FILE, on store_settings.go's rule: the store
// stores and returns BYTES and must never import internal/sync or
// internal/settings. What is inside payload is whatever the client sealed —
// per 0007 section 10 the leading 12 bytes are the nonce and there is no
// separate nonce column — and this package cannot tell sealed plaintext from
// anything else without importing the package that knows. The same rule binds
// store_sync_vault.go, where it binds harder: the salt and the KDF parameters
// there are DERIVATION INPUTS and the package that derives is internal/sync,
// which the store may not import.
//
// TWO OF THIS SUBJECT'S STATEMENTS ARE NOW IN SIBLING FILES, on the rule that
// put the vault key there: one subject per file, and a file that crosses
// AGENTS.md's 600-line tripwire is split in the commit that grows it.
//
// THE COUNTER'S MEANING IS ONE SENTENCE, said in three places and read by every
// block calculation in this package: next_ver HOLDS THE TOP OF THE LAST BLOCK
// ALLOCATED, not the next version to hand out — here, in UpsertSyncRecords's note
// and in allocateSyncVersionsSQL's own.

// EVERY METHOD IN THIS FILE AND ITS VAULT SIBLING RETURNS ErrDisabled WHEN
// p.pool == nil, the precedent being ReadUserSettings at
// internal/store/store_settings.go:227-229 (cited by FILE and lines, not by a
// method count that moves with every card).

package store

import (
	"context"
	"fmt"
	"time"
)

// SyncRecordIn is one record of a push: the client-chosen id and the WHOLE
// stored blob as bytes.
//
// Payload is the ENTIRE blob including the leading 12-byte nonce — 0007 section
// 10 — because there is no separate nonce column and the wire carries no
// separate nonce field either. The store does not look inside it (see the file
// header), so the only thing it can be wrong about is its length.
type SyncRecordIn struct {
	// RecordID is the client-chosen natural key, unique within the user. It is
	// what the upsert's ON CONFLICT (user_id, record_id) matches on, so a
	// re-push of the same id UPDATES the row rather than colliding.
	RecordID string
	// Payload is the whole sealed blob, nonce included.
	Payload []byte
}

// SyncRecordOut is the per-record result of a push: what version the record
// landed at, and when.
type SyncRecordOut struct {
	// RecordID echoes the input's id, so a client can match results to inputs
	// without relying on slice order.
	RecordID string
	// Version is the version this record's row is now at, allocated from the
	// push's block. It is OPAQUE and MAY SKIP: monotonic-not-contiguous, see
	// the file header. It is READ BACK from the row's own RETURNING clause
	// rather than computed in Go, so what a client is told is what the stored
	// row carries.
	Version int64
	// UpdatedAt is when the row was written, per 0007's rule that one clock
	// writes a row — now() in this package's statements, never a Go clock.
	UpdatedAt time.Time
}

// SyncRecordView is one record as the pull reads it: the blob plus the
// metadata a client needs to place it in its own store.
type SyncRecordView struct {
	// RecordID is the client-chosen natural key.
	RecordID string
	// Payload is the whole stored blob, nonce included — SyncSealedRow's rule,
	// restated: no separate nonce column exists (0007 section 10).
	Payload []byte
	// Version is the row's version, which is what the client echoes back as
	// the next pull's cursor. nextCursor is this value at the last record
	// actually returned, never past it.
	Version int64
	// UpdatedAt is when the row was last written.
	UpdatedAt time.Time
}

// SyncSealedRow is the by-id read's row: the id and the WHOLE stored blob,
// nonce included (0007 section 10).
//
// It is the export shape the browser's download needs, and it exists because
// neither of the other two reads serves it: SyncRecordManifest deliberately
// selects no payload column, and SyncRecordsAfter is keyset-by-version rather
// than by id.
type SyncSealedRow struct {
	// RecordID is the client-chosen natural key.
	RecordID string
	// Payload is the whole stored blob, nonce included.
	Payload []byte
}

// SyncManifestRow is one record's METADATA, and it is the only projection a
// manifest may carry: the id, the version, the byte size and when it was
// written. It carries no payload — the manifest's job is to let a client
// decide what to fetch, and a response that carried payloads would make the
// manifest itself the multi-megabyte fetch the design bounds against.
//
// ITS OWN STATEMENT AND ITS CAP LIVE IN store_sync_manifest.go, which is the
// seam SyncRecordManifest's comment names; the type stays here because the type
// is the record subject's vocabulary and the manifest is one of its three reads.
type SyncManifestRow struct {
	// RecordID is the client-chosen natural key.
	RecordID string
	// Version is the row's current version.
	Version int64
	// UpdatedAt is when the row was last written.
	UpdatedAt time.Time
	// Size is length(payload) in bytes, taken by the database so the size and
	// the row cannot disagree.
	Size int64
}

// UpsertSyncRecords stores one push atomically: it allocates a block of
// len(records) versions from sync_record_versions, then writes every record at
// the version the allocation gives it, all inside ONE read-committed
// transaction.
//
// THE ALLOCATION IS THE UPSERT and not a bare UPDATE, per 0007 section 4: the
// sequence table has no default row, so an UPDATE … RETURNING against a user's
// first push matches zero rows and pgx returns ErrNoRows. The upsert creates the
// row and allocates in one statement, and BOTH of its arms leave next_ver
// holding the TOP OF THE BLOCK JUST ALLOCATED — the invariant the whole block
// arithmetic below reads, and the same sentence allocateSyncVersionsSQL states.
// On the create arm next_ver IS $2, the record count n, because a user at the
// sequence's start is allocated 1..n; on the advance arm it is the existing
// next_ver + n, a counter at V allocating V+1..V+n. So the block is
// `next_ver - n + 1` through `next_ver` on both arms: a first push returns n and
// a re-push returns V+n, no version is handed out twice or skipped, and
// `WHERE version > cursor` reaches every row both routes wrote.
//
// THE VERSION HANDED BACK IS THE ROW'S OWN. Each record's upsert returns
// `version, updated_at` and both are scanned, so what the client is told is what
// the row carries rather than what Go computed the block to be — the RETURNING
// clause is the database's confirmation, and an arithmetic-only version would
// make a disagreement between the two undetectable. (The two agree by
// construction; that is the point of returning one.)
//
// WHY THE TRANSACTION IS HERE AND store_settings.go's IS NOT: atomicity and the
// counter's row lock across the block — see the file header, which carries the
// full argument including the two reasons that are NOT it ("a crash hands out a
// version no row carries", and "a pull could observe rows the counter has not
// caught up with").
//
// A RE-PUSH DOES NOT COLLIDE: the record upsert's ON CONFLICT (user_id,
// record_id) DO UPDATE arm takes the new version over the existing row, which
// is exactly the ordinary re-push path that produces the sequence's gaps.
//
// THE BLOCK IS ALL-OR-NOTHING: one statement fails and the whole push rolls
// back, counter included. A partial push would leave a client told 500 with
// some rows written and no way to say which.
//
// The returned slice follows the input's order, so a client can zip the two.
//
// Returns ErrDisabled when no pool exists. No payload byte is named in any
// error's text: the wraps carry the operation name only, per
// store_settings.go's ReadUserSettings/WriteUserSettings discipline.
func (p *PG) UpsertSyncRecords(ctx context.Context, userID string, records []SyncRecordIn) ([]SyncRecordOut, error) {
	if p.pool == nil {
		return nil, fmt.Errorf("store: upsert sync records: %w", ErrDisabled)
	}
	if len(records) == 0 {
		// Nothing to allocate and nothing to write. The transaction is NOT
		// opened for an empty push: a round trip with nothing inside it, and a
		// counter move of zero is not an allocation anybody can observe.
		return []SyncRecordOut{}, nil
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("store: begin sync push: %w", err)
	}
	// Rollback after a successful commit fails harmlessly; discarding that
	// error is what keeps every early return below leak-free — claimSQL's
	// pattern verbatim.
	defer func() { _ = tx.Rollback(ctx) }()

	// The allocation: the counter moves by n and the new top of the block comes
	// back. One statement, so the create arm (no row yet) and the advance arm
	// cannot disagree about what they return — both leave the counter AT the top
	// of the block just allocated.
	var nextVer int64
	err = tx.QueryRow(ctx, allocateSyncVersionsSQL, userID, len(records)).Scan(&nextVer)
	if err != nil {
		return nil, fmt.Errorf("store: allocate sync versions: %w", err)
	}

	// The block is next_ver minus n plus 1 through next_ver on BOTH arms: the
	// create arm returns n, so a first push's block starts at 1 rather than at
	// 2, and the advance arm returns next_ver + n, so a re-push's block starts
	// just past the counter it found. Record i (zero-based) lands at
	// firstVersion + i.
	out := make([]SyncRecordOut, 0, len(records))
	firstVersion := nextVer - int64(len(records)) + 1
	for i, record := range records {
		version := firstVersion + int64(i)
		var rowVersion int64
		var updatedAt time.Time
		// The scan targets follow upsertSyncRecordSQL's RETURNING order: the
		// version and the timestamp, in that order.
		err = tx.QueryRow(ctx, upsertSyncRecordSQL,
			userID, record.RecordID, record.Payload, version).Scan(&rowVersion, &updatedAt)
		if err != nil {
			// The record id is NOT named in the wrap: it is client-chosen text
			// bound into the statement, and this error's text can reach a log
			// line. The operation name is the whole of it.
			return nil, fmt.Errorf("store: upsert sync record: %w", err)
		}
		out = append(out, SyncRecordOut{
			RecordID:  record.RecordID,
			Version:   rowVersion,
			UpdatedAt: updatedAt,
		})
	}

	if err = tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("store: commit sync push: %w", err)
	}
	return out, nil
}

// SyncRecordsAfter returns the user's records at versions strictly greater
// than afterVersion, in version order, up to maxBytes of payload — the
// keyset pull.
//
// KEYSET, NEVER A SKIP-N READ, and the measurement is in the file header: the
// skip-n form degraded 4.4× across an 86,000-row table where keyset was flat,
// and on an append-only corpus a skip-n read shifts underneath every append.
// The statement below is `WHERE user_id = $1 AND version > $2
// ORDER BY version, record_id LIMIT $3`;
// `version > $cursor` is correct across the sequence's gaps by construction,
// which is the property a client computing `cursor + 1` does not have. record_id
// is the TIE-BREAK WITHIN ONE VERSION and the manifest's tie-break too, so a
// manifest and a pull page in the same order — the reason is on
// pullSyncRecordsSQL.
//
// THE BYTE BOUND IS APPLIED IN GO AND THE LIMIT IS IN THE SQL, and both halves
// are needed: LIMIT fetches a bounded number of ROWS (the over-fetch below),
// maxBytes is the BOUND THE CLIENT ASKED FOR. Records here range from 1.5 kB
// to 129 kB, so a row-count bound would be meaningless across that spread —
// the design bounds by bytes for exactly that reason.
//
// THE OVER-FETCH IS TWO ROWS and the reasoning is the one maxBytes demands:
// payload lengths are not in the projection (selecting them is the point of
// the pull), so the loop cannot know in advance where the bound falls. Fetching
// one extra row lets the loop stop AS SOON AS a row crosses the bound rather
// than at an arbitrary count, and truncation is then reported against rows the
// server actually saw. The second extra row covers the bound being hit exactly
// at the last returned row, which the page alone cannot answer — see the
// EXISTS fallback below the loop.
//
// nextCursor IS THE LAST VERSION ACTUALLY RETURNED, never past it: a truncated
// pull's cursor is the last record in the response, so the client's next
// request re-asks for the record that did not fit rather than skipping it.
// A zero-record page returns the cursor it was given and truncated false,
// which is "you are caught up".
//
// A single record whose payload is larger than maxBytes IS STILL RETURNED:
// the bound is a floor on progress, not a refusal — Firefox's stated reason for
// the bound is "make progress for large collections", and a record that can
// never be returned because it alone exceeds the bound could never be synced
// at all. truncated is true in that case, and the client's next pull starts
// after it.
//
// AN UNREADABLE CONTINUATION IS A FAILURE AND NOT A TRUNCATION. The one case the
// over-fetch cannot answer — the bound hit EXACTLY at the last returned row —
// costs an EXISTS, and an error from it returns here as an error rather than as
// truncated true. The swallowed form of that lookup is a LIE IN BOTH DIRECTIONS
// and the caller cannot tell which it got: a broken database would answer
// "there is more" forever, and every client loop that trusts `truncated` would
// re-pull the same caught-up cursor forever with no failure anywhere.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) SyncRecordsAfter(ctx context.Context, userID string, afterVersion int64, maxBytes int64) (records []SyncRecordView, nextCursor int64, truncated bool, err error) {
	if p.pool == nil {
		return nil, 0, false, fmt.Errorf("store: pull sync records: %w", ErrDisabled)
	}
	if maxBytes < 0 {
		// A negative bound would return zero records and truncated forever —
		// a client stuck in a loop the server caused. The caller clamps to the
		// wire range; this is the store's own floor.
		return nil, afterVersion, false, fmt.Errorf("store: pull sync records: negative byte bound %d", maxBytes)
	}

	rows, err := p.pool.Query(ctx, pullSyncRecordsSQL, userID, afterVersion, maxBytes+2)
	if err != nil {
		return nil, 0, false, fmt.Errorf("store: pull sync records: %w", err)
	}
	defer rows.Close()

	records = make([]SyncRecordView, 0, 8)
	used := int64(0)
	for rows.Next() {
		var record SyncRecordView
		// The scan targets follow pullSyncRecordsSQL's projection order.
		if scanErr := rows.Scan(&record.RecordID, &record.Payload, &record.Version, &record.UpdatedAt); scanErr != nil {
			return nil, 0, false, fmt.Errorf("store: pull sync records: scan: %w", scanErr)
		}
		if len(records) > 0 && used+int64(len(record.Payload)) > maxBytes {
			// This row crosses the bound: it is NOT returned, and the loop
			// stops with nextCursor at the last record that WAS returned. The
			// `len(records) > 0` arm keeps the single-record-larger-than-the-
			// bound case working: that record is still returned (the doc above
			// states why), so the first iteration always fits.
			truncated = true
			break
		}
		used += int64(len(record.Payload))
		nextCursor = record.Version
		records = append(records, record)
	}
	if err = rows.Err(); err != nil {
		return nil, 0, false, fmt.Errorf("store: pull sync records: rows: %w", err)
	}

	if !truncated && len(records) > 0 && used == maxBytes {
		// The bound was hit EXACTLY at the last fetched row and the page ran
		// out without the over-fetch seeing a crossing row, so the page alone
		// cannot say whether more is behind it. One EXISTS settles it, and an
		// error from it is the pull's error — see rowsComesAfter's doc for why
		// the alternative (a swallowed error answering truncated true) is a lie
		// in both directions.
		more, existsErr := rowsComesAfter(ctx, p, userID, nextCursor)
		if existsErr != nil {
			return nil, 0, false, existsErr
		}
		truncated = more
	}
	return records, nextCursor, truncated, nil
}

// rowsComesAfter reports whether the table holds any record for userID at a
// version strictly greater than after. It exists for the one case the
// over-fetch cannot answer: the bound was hit EXACTLY at the last fetched row,
// so the server cannot tell from the page alone whether more is behind it.
//
// IT RETURNS AN ERROR RATHER THAN A BOOL ALONE, and the reason is that the only
// two answers a bool can give an unreadable database are both wrong. An earlier
// version returned `true` on error ("treat an unreadable continuation as there
// is more, never as you are caught up") — which is right about the DIRECTION and
// wrong about the FACT: `truncated true` is a claim that a record the client has
// not seen is waiting behind the cursor, so a broken database would have every
// client loop re-pulling the same caught-up cursor forever, with no 500 anywhere
// to end it. Surfacing the error makes the pull FAIL, which the handler answers
// as a 500 and a client can act on; a caller that prefers to guess can ignore
// the error, and none does.
func rowsComesAfter(ctx context.Context, p *PG, userID string, afterVersion int64) (bool, error) {
	var exists bool
	if err := p.pool.QueryRow(ctx, syncRecordsRemainSQL, userID, afterVersion).Scan(&exists); err != nil {
		return false, fmt.Errorf("store: pull sync records: continuation: %w", err)
	}
	return exists, nil
}

// SyncRecordsForIDs returns the named records' WHOLE stored blobs, the
// export shape.
//
// IT EXISTS BECAUSE NEITHER OF THE OTHER TWO READS SERVES IT: the manifest
// deliberately selects no payload column, and SyncRecordsAfter is
// keyset-by-version rather than by id. A by-id read is what a browser's export
// needs, and it is the ownership predicate here too — `user_id = $1` AND
// `record_id = ANY($2)`, so a caller who names another tenant's record id gets
// that record silently omitted rather than a leak.
//
// The returned rows follow the input's order where the input names rows that
// exist; an id the user does not hold is simply absent from the result.
//
// Returns ErrDisabled when no pool exists. No record id and no payload byte is
// named in any error's text.
func (p *PG) SyncRecordsForIDs(ctx context.Context, userID string, recordIDs []string) ([]SyncSealedRow, error) {
	if p.pool == nil {
		return nil, fmt.Errorf("store: read sync records by id: %w", ErrDisabled)
	}
	if len(recordIDs) == 0 {
		return []SyncSealedRow{}, nil
	}

	rows, err := p.pool.Query(ctx, selectSyncRecordsForIDsSQL, userID, recordIDs)
	if err != nil {
		return nil, fmt.Errorf("store: read sync records by id: %w", err)
	}
	defer rows.Close()

	out := make([]SyncSealedRow, 0, len(recordIDs))
	for rows.Next() {
		var row SyncSealedRow
		if scanErr := rows.Scan(&row.RecordID, &row.Payload); scanErr != nil {
			return nil, fmt.Errorf("store: read sync records by id: scan: %w", scanErr)
		}
		out = append(out, row)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read sync records by id: rows: %w", err)
	}
	return out, nil
}

// SyncRecordManifest returns the user's records' METADATA and nothing else:
// record_id, version, updated_at and length(payload) as the size.
//
// THE MANIFEST SELECTS NO payload COLUMN, and that is the statement's whole
// discipline rather than a projection choice: the manifest is how a client
// decides what to fetch, and a manifest that carried payloads would make the
// deciding request itself the multi-megabyte fetch the byte bound exists to
// prevent. TestManifestNeverCarriesThePayload checks the response side; this
// constant is the statement side.
//
// length(payload) is taken BY THE DATABASE so the size and the row cannot
// disagree — a Go-side length would require the payload, which is the one
// column this statement must not select.
//
// THE READ IS BOUNDED AT maxSyncManifestRows ROWS, and the statement, the cap's
// derivation and the loop that fills the rows all live in store_sync_manifest.go
// — this method is the guard and the call. It is bounded because a corpus of the
// size this file's own header measures (~86,000 records) would otherwise arrive
// as 86,000 rows in one slice, and the manifest is metadata-only, so what the cap
// bounds is latency and memory rather than a leak.
//
// IT DROPS THE TRUNCATED FLAG, and that is deliberate rather than an oversight:
// this signature is the one the record subject's other readers and the browser's
// adapter were written against, and a caller that wants to know whether the store
// held more uses ReadSyncManifest, which returns it. The flag is NOT invented
// here from a length comparison — see ReadSyncManifest's doc for why that would
// be wrong.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) SyncRecordManifest(ctx context.Context, userID string) ([]SyncManifestRow, error) {
	rows, _, err := p.ReadSyncManifest(ctx, userID)
	return rows, err
}

// allocateSyncVersionsSQL advances the user's sequence by n and returns the new
// top of the allocated block.
//
// IT IS AN UPSERT AND NOT A BARE UPDATE, for the reason 0007 section 4 records
// in as many words: the table has NO default row, so an UPDATE … RETURNING
// against a user's first push matches zero rows and pgx returns ErrNoRows — a
// 500 on the first request of every user's life. The upsert creates the row
// and allocates in ONE statement, which is deviceSQL's and upsertUserSQL's
// shape (QueryRow-with-RETURNING), and the DO UPDATE arm is not decoration:
// `DO NOTHING` + RETURNING returns ZERO rows on a conflict, which would make
// every push after the first fail exactly the way the bare UPDATE fails on the
// first.
//
// THE OWNERSHIP PREDICATE IS THE PRIMARY KEY here: user_id is $1 in both the
// column list and the conflict target, on revokeOwnedDeviceSQL's rule — a
// sequence row for the wrong tenant is an allocation nobody can observe.
//
// The conflict arithmetic is `next_ver = sync_record_versions.next_ver + $2`:
// the explicit table name is required, because inside DO UPDATE the bare
// column name resolves to the NEW row being inserted and PostgreSQL refuses
// it. WHAT next_ver MEANS is the part worth stating, because the whole bug lived
// in it: the column HOLDS THE TOP OF THE LAST BLOCK ALLOCATED, not the next
// version to hand out. DEFAULT 1 reads as "a user at the start of the sequence",
// and the block arithmetic — `returned - n + 1` through `returned`, in 0007
// section 4 and in UpsertSyncRecords alike — only makes sense of a returned
// value that IS the top. So a push of n from a counter at V allocates V+1..V+n
// and leaves the counter at V+n, and both arms have to land there: the create arm
// creates the row at `$2` (block 1..n) and the advance arm adds $2 to the
// existing value (block V+1..V+n).
//
// AN EARLIER FORM created the row at `$2 + 1` while the block arithmetic read
// that value as the top, so a first push allocated 2..n+1 and VERSION 1 WAS
// ALLOCATABLE BY NOBODY. TestSyncAllocationStartsAtVersionOne pins both arms
// with no database; the file header carries the derivation.
//
// updated_at is now() on both arms for the reason claimSQL uses now(): the
// app clock and the DB clock must not disagree about when the sequence moved.
// It is written on every allocation and read by nobody in v1 — 0007 section 5
// records why an unused column's reason is written into the file rather than
// left to a future reader to file as a bug.
const allocateSyncVersionsSQL = `INSERT INTO sync_record_versions (user_id, next_ver, updated_at)
     VALUES ($1, $2, now())
   ON CONFLICT (user_id) DO UPDATE
      SET next_ver = sync_record_versions.next_ver + $2, updated_at = now()
     RETURNING next_ver`
