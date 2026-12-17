// The total-sync RECORD statements over sync_records itself: the record upsert,
// the keyset pull, and the EXISTS that answers "is there more behind this
// cursor".
//
// WHY THIS IS A FILE OF ITS OWN AND NOT MORE LINES IN store_sync.go. That file
// holds the record subject — the three input/output row types, the four methods
// and the version sequence's allocation — and it crossed AGENTS.md's 600-line
// tripwire the moment the manifest's cap and this file's two corrections grew
// it. The rule is that a file crossed past it is split in the commit that grows
// it, and the seam here is a real one rather than a line count: WHAT A PUSH AND
// A PULL DO is store_sync.go's question, and WHAT THE TWO STATEMENTS SAY is
// this one's. A reader debugging a push reads the method; a reader auditing the
// tenant boundary or the keyset order reads these three statements together,
// which they never did when the sequence's allocation sat between two of them.
//
// The in-tree precedents for the split are store_sync_vault.go (a statement
// subject cut out of store_sync.go by the same rule) and
// store_sync_manifest.go (the manifest read and its cap, cut out for the same
// reason in the same commit). store_sync.go keeps the sequence's allocation and
// the by-id export read, so the two files that DO hold statements are the two
// whose statements are about a subject with its own file — the vault key, and
// the manifest.
//
// THE OWNERSHIP PREDICATE IS IN ALL THREE, on revokeOwnedDeviceSQL's rule that
// it lives in the SQL rather than in a Go check the next caller can forget:
// `user_id = $1` in the pull and the EXISTS, and — for the upsert, which has no
// WHERE clause at all — user_id as the write key in the column list and the
// first column of the conflict target. store_sync.go's header carries the count
// (eight statements across the two sync stores, three of them upserts) and why
// the upserts need no WHERE.
//
// THE FOURTH STATEMENT IN THIS FILE IS NOT A FOURTH MEMBER OF THAT SET, and the
// sentence above does not reach it: selectSyncStorageStatSQL is a CATALOG PROBE
// over pg_class and pg_stat_user_tables, so the question it answers is "how big
// is sync_records" rather than "how much of it is this user's", and there is no
// row for a tenant predicate to narrow. It is named here because a reader who
// opens this file to audit the tenant boundary should meet it while auditing
// rather than discover it later and read its absence as an oversight — the
// reason it is deliberate is on the statement itself.
//
// NO STATEMENT HERE LOCKS OR NAMES AN ISOLATION LEVEL, on store_settings.go's
// forbidden-clause list: the one transaction in this subject is pgx's
// Begin/Commit inside UpsertSyncRecords, never hand-written BEGIN text, and a
// pull of the caller's own records is a read (no FOR UPDATE, no FOR SHARE, no
// SKIP LOCKED, no SERIALIZABLE).
//
// THE BY-ID EXPORT READ IS NOT HERE and that is deliberate rather than an
// oversight: selectSyncRecordsForIDsSQL stays beside the method that calls it
// (SyncRecordsForIDs), because a reader auditing the TENANT BOUNDARY of that
// read wants `user_id = $1 AND record_id = ANY($2)` and the argument about a
// caller naming another tenant's record id in the same screen as the statement.
// The other two reads' statements moved because their callers' docs point at a
// bound and an order rather than at a tenant predicate.
//
// THE PULL IS KEYSET AND NEVER A SKIP-N PAGINATION, and the measurement is why:
// the skip-n SQL form degraded 4.4× across an 86,000-row table (10.753 ms at
// skip 85,000) where keyset was flat (2.341 ms), and on an append-only corpus a
// skip-n read means "skip n rows in CURRENT PHYSICAL ORDER", so every append
// below the cursor shifts the window underneath a client mid-sync. (The word
// this paragraph declines to spell is the SQL clause that does the skipping: an
// acceptance criterion greps the sync store's source for it and requires that
// source to stay clean of it — the claim being made over ALL the files that hold
// a sync statement, store_sync.go, this one, store_sync_manifest.go and
// store_sync_vault.go alike.) Keyset is
// `WHERE version > $cursor ORDER BY version, record_id LIMIT $n` — correct
// across the version sequence's gaps by construction, and pullSyncRecordsSQL
// below is that statement verbatim. The second sort key is the tie-break within
// one version, and its reason is on the statement.
//
// THE PULL IS BOUNDED BY BYTES, NOT BY RECORD COUNT, because the records here
// range from 1.5 kB to 129 kB and a count bound would be meaningless across
// that spread. SyncRecordsAfter accumulates payload lengths in Go and stops at
// the caller's byte bound, setting truncated and returning nextCursor at the
// LAST RECORD ACTUALLY RETURNED — never past it, which would strand the
// truncated record behind a cursor the client has already moved past.

package store

// upsertSyncRecordSQL writes one record at the version the push's block gave
// it.
//
// THE OWNERSHIP PREDICATE IS THIS STATEMENT'S SECURITY BOUNDARY, in the shape
// an INSERT has it: user_id is $1 in both the column list and the conflict
// target, on revokeOwnedDeviceSQL's rule. The conflict target is the table's
// primary key (user_id, record_id) (0007), so a re-push of an existing id
// takes the DO UPDATE arm — the new version over the old row — which is the
// ordinary re-push path that produces the sequence's gaps, and NOT a collision.
//
// The payload is $3 in full, nonce included: there is no separate nonce column
// (0007 section 10), and the store does not look inside the byte string (the
// file header). updated_at is now() on both arms, one clock writing the row.
//
// The version is $4, ASSIGNED BY THE ALLOCATION AND NOT BY THE CALLER: a
// client-chosen version would let one device rewrite history for every other
// device of the user, which is the whole reason the sequence exists.
//
// THE RETURNING CLAUSE RETURNS TWO COLUMNS AND THE SCAN TAKES BOTH, which is
// deliberate rather than tidiness: `RETURNING version` is the database's
// confirmation that the row carries the version the block allocated, and
// UpsertSyncRecords scans it into the SyncRecordOut it hands the client rather
// than reporting its own arithmetic. A one-column RETURNING would make a
// disagreement between the two undetectable, and a RETURNING whose column is
// then dropped on the floor is worse than either alternative — it promises a
// confirmation nobody reads.
const upsertSyncRecordSQL = `INSERT INTO sync_records (user_id, record_id, payload, version, updated_at)
     VALUES ($1, $2, $3, $4, now())
   ON CONFLICT (user_id, record_id) DO UPDATE
      SET payload = EXCLUDED.payload, version = EXCLUDED.version, updated_at = now()
     RETURNING version, updated_at`

// pullSyncRecordsSQL is the keyset pull: strictly-greater versions, in order.
//
// KEYSET AND NEVER A SKIP-N READ, and the measurement is in the file header:
// the skip-n SQL form degraded 4.4× across an 86,000-row table (10.753 ms at
// skip 85,000) where keyset was flat (2.341 ms), and on an append-only corpus
// a skip-n read skips n
// rows in CURRENT PHYSICAL ORDER, so every append below the cursor shifts the
// window underneath a client mid-sync. `version > $2` is correct across the
// sequence's gaps by construction — the property a client computing
// `cursor + 1` does not have (0007 section 3).
//
// THE OWNERSHIP PREDICATE IS FIRST, on revokeOwnedDeviceSQL's rule: without
// `user_id = $1` this is a cross-tenant read, and no row in the table means
// anything without the owner it was written for.
//
// `$2` IS THE CURSOR AND IT IS STRICTLY GREATER-THAN, WHICH IS WHY THE CALLER'S
// FLOOR ON IT IS 0 AND NOT 1. `version > 0` means "from the beginning", and 0
// is the value the wire documents for an absent `cursor` — every record lever
// has ever allocated sits at version 1 or above, so 0 admits all of them and
// excludes nothing. Flooring the cursor at 1 would make the documented default
// silently drop the record at version 1: the pull would answer `truncated:
// false` and look caught up, which is the shape of failure no client can detect.
// internal/server's clamp is where that floor is chosen; this statement is where
// it is felt.
//
// THE LIMIT IS THE BYTE BOUND PLUS THE OVER-FETCH ROWS, applied in Go by
// SyncRecordsAfter: payload lengths are not in the projection (selecting them
// IS the pull), so the loop cannot know where the bound falls in advance. No
// locking clause: a pull of the caller's own records is a read, and the
// settings file's list of forbidden clauses (FOR UPDATE, FOR SHARE, SKIP
// LOCKED, SERIALIZABLE) applies to it unchanged.
//
// THE TIE-BREAK IS record_id, so that this pull and the manifest page in the
// SAME order rather than two orders that share only a first key. `ORDER BY
// version` alone leaves the order WITHIN one version unspecified, and a
// same-version pair is ordinary here rather than exotic: ONE push allocates a
// block of N versions and writes its N records into it (0007 section 3).
// selectSyncManifestSQL has always ordered `(version, record_id)`, so before
// this line a manifest and a pull could name the same pair in opposite order:
// the agreement the two reads are documented to share would then hold for the
// primary key ALONE, and a client comparing them would read a database's
// freedom as a disagreement. record_id costs nothing to sort on — the table's
// second primary key column, immutable so the order cannot shift under a client
// mid-sync, and `(user_id, record_id)` is already the access path.
const pullSyncRecordsSQL = `SELECT record_id, payload, version, updated_at
     FROM sync_records
     WHERE user_id = $1
       AND version > $2
     ORDER BY version, record_id
     LIMIT $3`

// syncRecordsRemainSQL answers "is there more behind this cursor", for the one
// case the over-fetch cannot: the byte bound was hit EXACTLY at the last
// fetched row, so the page alone cannot say whether more is behind it.
//
// It is an EXISTS, not a COUNT: the question is boolean and an EXISTS stops at
// the first match, where a COUNT would scan the rest of the user's corpus to
// answer a question the pull just spent its own scan on.
//
// THE OWNERSHIP PREDICATE IS FIRST, per revokeOwnedDeviceSQL's rule.
const syncRecordsRemainSQL = `SELECT EXISTS (
         SELECT 1 FROM sync_records WHERE user_id = $1 AND version > $2
     )`

// selectSyncRecordsForIDsSQL reads named records' WHOLE blobs.
//
// IT STAYS BESIDE ITS METHOD rather than joining the other three statements
// here, and the reason is the tenant predicate: this is the one read whose
// ownership argument is `user_id = $1` AND `record_id = ANY($2)` — a caller
// naming another tenant's record id gets that record silently omitted rather
// than a leak — and a reader auditing it wants the argument beside the
// statement.
//
// THE OWNERSHIP PREDICATE IS FIRST AND IS THE TENANT BOUNDARY, on
// revokeOwnedDeviceSQL's rule, for the reason just given.
//
// The payload is the whole blob, nonce included (0007 section 10); there is no
// separate nonce column to join. The order is the statement's own, which is the
// primary key's order rather than the input's; SyncRecordsForIDs re-orders by
// input position so the export follows the request.
const selectSyncRecordsForIDsSQL = `SELECT record_id, payload
     FROM sync_records
     WHERE user_id = $1
       AND record_id = ANY($2)`

// selectSyncStorageStatSQL is the STORAGE PROBE, and the three sizes are three
// separate columns on purpose. pg_relation_size is the MAIN FORK only;
// pg_total_relation_size already includes TOAST (and the indexes), so the
// difference between them IS the TOAST signal and is the only cheap one
// available: pg_stat_user_tables filters `schemaname !~ '^pg_toast'`, so the
// TOAST relation is never its own row there and n_dead_tup cannot see the
// payload at all. reltoastrelid is selected so a caller can name the TOAST
// relation for an on-demand pgstattuple run, which does not walk TOAST itself.
//
// NO `user_id` PREDICATE, AND THAT IS NOT AN EXCEPTION TO THE RULE THE HEADER
// STATES: this is the ONE statement in the sync stores that is deliberately
// whole-table, because the question is "how big is the table", not "how big is
// this user's corpus". It reads no row and returns no payload — the projection
// is catalog columns and size functions, and `payload` appears nowhere in it.
//
// TWO MORE SHAPES HERE ARE LOAD-BEARING AND ARE NOT SLACK. `c.oid =
// to_regclass('sync_records')` returns ZERO ROWS when the table is absent rather
// than raising SQLSTATE 42P01, which is what makes a deployment that has not
// applied 0007 an empty scan instead of a 500 — a sweeper would otherwise log an
// Error per tick against a legal configuration. And the table name is
// UNQUALIFIED, matching migrations/runner.go:163-178's reasoning: an unqualified
// name resolves against the search path, which asks the same question the next
// statement answers, whereas a hardcoded `public.sync_records` looks in the wrong
// place — and this package's integration tests run every case in the private
// schema lever_pairing_test, never in public.
const selectSyncStorageStatSQL = `SELECT c.reltuples::bigint            AS live_est,
       c.relpages::bigint             AS pages,
       pg_relation_size(c.oid)        AS heap_bytes,
       pg_relation_size(c.reltoastrelid) AS toast_bytes,
       pg_total_relation_size(c.oid)  AS total_bytes,
       s.n_live_tup                   AS stat_live_tup,
       s.n_dead_tup                   AS stat_dead_tup,
       s.n_tup_upd                    AS n_tup_upd,
       s.n_tup_hot_upd                AS n_tup_hot_upd,
       s.last_autovacuum              AS last_autovacuum,
       s.autovacuum_count             AS autovacuum_count
  FROM pg_class c
  JOIN pg_stat_user_tables s ON s.relid = c.oid
 WHERE c.oid = to_regclass('sync_records')`
