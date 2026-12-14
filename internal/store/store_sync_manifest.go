// The total-sync MANIFEST read: the metadata projection, the cap that bounds
// it, and the loop that fills the rows.
//
// WHY THIS IS A FILE OF ITS OWN. The manifest is one of the record subject's
// three reads, so its type (SyncManifestRow) stays in store_sync.go — the type
// is that subject's vocabulary — while the read itself is all HERE: the
// statement, its cap, the loop that fills the rows, and the flag-dropping
// wrapper PG.SyncRecordManifest. That wrapper moved here in the commit that
// verified the integration suite for the first time, for the same reason this
// file exists: store_sync.go crossed AGENTS.md's 600-line tripwire the moment
// the empty page's cursor floor was added, and "what a read DOES is the method
// file's question" is the seam this file was cut along in the first place. The
// move was verbatim — nothing about the read changed, only where it is written.
// The precedent is store_sync_records_sql.go, and store_sync_vault.go is the
// in-tree precedent for cutting a statement subject out of store_sync.go by the
// same rule.
//
// THE READ IS METADATA-ONLY AND THAT IS THE STATEMENT'S DISCIPLINE, carried over
// verbatim from store_sync.go's manifest doc: a manifest that carried payloads
// would make the deciding request itself the multi-megabyte fetch the byte bound
// exists to prevent. TestManifestNeverCarriesThePayload (internal/server) pins
// the response side and TestSyncManifestSelectsNoPayloadColumn pins the
// statement side.
//
// AND THE MANIFEST IS BOUNDED BY ROW COUNT WHERE THE PULL IS BOUNDED BY BYTES,
// and the two bounds are not in tension because the two reads carry different
// things: the pull moves payloads ranging from 1.5 kB to 129 kB, where a count
// bound would be meaningless across that spread, while a manifest row carries no
// payload at all and its cost is the row count. maxSyncManifestRows (in
// store_sync.go, beside the derivation) is that count.
//
// THE OWNERSHIP PREDICATE IS FIRST, per revokeOwnedDeviceSQL's rule: without
// `user_id = $1` the manifest is a cross-tenant listing of every record in the
// table.
//
// THE CAP IS maxSyncManifestRows, declared BELOW in this file rather than in
// store_sync.go, and the reason is that a bound belongs beside the read it bounds
// — the same rule that put maxSyncVaultBodyBytes in handlers_sync_vault.go. Its
// derivation is against THREE things measured elsewhere, which is why the
// paragraph is here and not spread across two files: the ~86,000-record corpus
// store_sync.go's header measures, internal/server's maxSyncRecordsPerPush push
// bound over ~2.3 kB sealed records, and the unbounded form that was refused.

package store

import (
	"context"
	"fmt"
)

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

// maxSyncManifestRows is the largest number of metadata rows one manifest read
// returns: 5,000.
//
// THE DERIVATION, the way maxSyncPushBytes derives its own: the corpus this
// schema is built for measures at ~86,000 records per user (0007's header
// measurement, restated in store_sync.go's file header), and an unbounded read of
// that corpus is 86,000 rows into one slice on every browse-page render — not a
// number a handler may hold and not a table a human scrolls to. 5,000 is ~17×
// the largest single push the record bound allows (~290 records of typical size:
// internal/server's maxSyncRecordsPerPush over ~2.3 kB sealed records) and 5.8%
// of the measured corpus — past any first-run manifest a client pages through,
// and small enough that the response stays a few hundred kilobytes of metadata.
//
// THE UNBOUNDED FORM WAS THE ALTERNATIVE AND IT WAS REFUSED. These rows carry no
// payload, so an unbounded read is not a LEAK and the argument for bounding it is
// latency and memory rather than secrecy — but a manifest nobody can page through
// is a page that renders 86,000 rows, and this read backs the browser's browse
// table. The over-read that makes truncation claimable is ONE ROW past this cap,
// and readSyncManifest below is its only consumer.
const maxSyncManifestRows = 5000

// ReadSyncManifest is the manifest read PG.SyncRecordManifest answers from, and
// it returns the rows AND whether the store held more.
//
// IT FETCHES ONE ROW MORE THAN THE CAP AND DROPS IT, so `truncated` is a FACT
// ABOUT THE TABLE rather than an inference from a full page — see
// maxSyncManifestRows for why the extra row is what makes the difference. The
// dropped row is never returned, so a client is never handed a row it cannot name
// a cursor for: the manifest has no pagination, and the flag is the whole of what
// a caller is told about what it did not get.
//
// IT IS EXPORTED AND NOT ON the four-method store.Store interface, for the rule
// every sync method follows: the sync statements live on *PG rather than on the
// interface, so Disabled gains no stub and "the server boots with no Postgres"
// holds by construction.
func (p *PG) ReadSyncManifest(ctx context.Context, userID string) (rows []SyncManifestRow, truncated bool, err error) {
	if p.pool == nil {
		return nil, false, fmt.Errorf("store: read sync manifest: %w", ErrDisabled)
	}

	q, err := p.pool.Query(ctx, selectSyncManifestSQL, userID, maxSyncManifestRows+1)
	if err != nil {
		return nil, false, fmt.Errorf("store: read sync manifest: %w", err)
	}
	defer q.Close()

	out := make([]SyncManifestRow, 0, 16)
	for q.Next() {
		if len(out) == maxSyncManifestRows {
			// The over-read row arrived: the table holds more than this read may
			// return. The row itself is NOT scanned — a caller is never handed a
			// record it cannot page to — and the loop stops on the flag.
			truncated = true
			break
		}
		var row SyncManifestRow
		// The scan targets follow selectSyncManifestSQL's projection order.
		if scanErr := q.Scan(&row.RecordID, &row.Version, &row.UpdatedAt, &row.Size); scanErr != nil {
			return nil, false, fmt.Errorf("store: read sync manifest: scan: %w", scanErr)
		}
		out = append(out, row)
	}
	if err = q.Err(); err != nil {
		return nil, false, fmt.Errorf("store: read sync manifest: rows: %w", err)
	}
	return out, truncated, nil
}

// selectSyncManifestSQL reads the manifest, and SELECTS NO payload COLUMN.
//
// THAT ABSENCE IS THE STATEMENT'S DISCIPLINE, not a projection choice: the
// manifest is how a client decides what to fetch, and a manifest that carried
// payloads would make the deciding request itself the multi-megabyte fetch the
// byte bound exists to prevent. length(payload) is taken BY THE DATABASE so
// the size and the row cannot disagree — a Go-side length would require the
// payload, which is the one column this statement must not select.
//
// THE OWNERSHIP PREDICATE IS FIRST, per revokeOwnedDeviceSQL's rule. The
// order is (version, record_id) so a client paging through a large manifest
// sees a stable order that agrees with the pull's.
//
// THE TIE-BREAK IS record_id, AND THE PULL'S IS TOO, which is the half of this
// sentence that used to be true of only one of the two reads. `ORDER BY version`
// alone leaves the order WITHIN one version unspecified — and one push writes a
// whole block of versions at once, so a same-version pair is ordinary rather
// than exotic — and two same-version rows in unspecified order is two rows a
// client cannot page against: a manifest and a pull could name the same pair in
// opposite order, and a client comparing the two would see a disagreement that
// was really the database's freedom. `record_id` is the table's second primary
// key column, it is immutable, and it is already in the access path
// `(user_id, record_id)`, so breaking the tie costs no new scan. selectSyncManifestSQL
// orders `(version, record_id)` and pullSyncRecordsSQL now does too.
//
// `$2` IS THE CAP AND IT IS maxSyncManifestRows + 1, one row past the bound the
// read may return — the over-read that lets the caller claim truncation as a
// fact. The cap is a row count here and not a byte count for the reason
// maxSyncManifestRows gives: these rows carry no payload, so their size is
// bounded by their column count and the thing that has to be bounded is the row
// count itself.
const selectSyncManifestSQL = `SELECT record_id, version, updated_at, length(payload)
     FROM sync_records
     WHERE user_id = $1
     ORDER BY version, record_id
     LIMIT $2`
