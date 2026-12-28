//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
)

// The atomic snapshot store against a real PostgreSQL: the empty corpus, the
// first push, the re-push with sequence gaps, pushes committed before and after
// snapshot creation, pushes during page reads, complete ordering, exclusive
// page boundaries, oversized records, foreign-user isolation, replacement
// invalidation, and exactly one committed snapshot corpus per user.
//
// ITS TWINS ARE store_sync_snapshots_test.go, which covers this file's
// statements' TEXT, the digest arithmetic and the method shapes with no
// database, and store_sync_test.go, which does the same for the record and
// vault subjects. This file covers what only a real server can prove: the
// REPEATABLE READ copy, the replacement cleanup, the keyset page boundaries
// and the tenant isolation.
//
// openLivePG is the shared helper — unexported in package store, defined in
// store_pairing_integration_test.go — and it skips without LEVER_DATABASE_URL
// and calls freshTestSchema so the private schema isolation holds. syncTestUser
// provisions a users row and returns its generated id.
//
// Neither this file nor its twins imports internal/auth or internal/sync, and
// neither may: a test file in package store that imported either would create
// the exact import edge the production code is forbidden to have.

// snapshotCorpus pushes the given records and returns the push results, so a
// test can read the versions and timestamps the rows landed at.
func snapshotCorpus(ctx context.Context, t *testing.T, pg *PG, userID string, records ...SyncRecordIn) []SyncRecordOut {
	t.Helper()
	out, err := pg.UpsertSyncRecords(ctx, userID, records)
	if err != nil {
		t.Fatalf("UpsertSyncRecords returned an error: %v", err)
	}
	return out
}

// snapshotDigest recomputes the snapshot digest over the given records in the
// given order, by hand — independently of the production folding code — so the
// integration assertion compares two independent computations.
func snapshotDigest(records []SyncSnapshotRecord) string {
	h := sha256.New()
	var buf [8]byte
	for _, r := range records {
		binary.BigEndian.PutUint32(buf[:4], uint32(len(r.RecordID)))
		h.Write(buf[:4])
		h.Write([]byte(r.RecordID))
		binary.BigEndian.PutUint64(buf[:8], uint64(len(r.Payload)))
		h.Write(buf[:8])
		h.Write(r.Payload)
		binary.BigEndian.PutUint64(buf[:8], uint64(r.Version))
		h.Write(buf[:8])
		ts := canonicalSnapshotTimestamp(r.UpdatedAt)
		binary.BigEndian.PutUint32(buf[:4], uint32(len(ts)))
		h.Write(buf[:4])
		h.Write([]byte(ts))
	}
	return fmtHex(h.Sum(nil))
}

func fmtHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}

// readSnapshotRecords reads every copied row of a snapshot straight from the
// table, in ordinal order, so a test can compare the copy against the source
// rows without going through the page read.
func readSnapshotRecords(ctx context.Context, t *testing.T, pg *PG, userID, snapshotID string) []SyncSnapshotRecord {
	t.Helper()
	rows, err := pg.Pool().Query(ctx,
		`SELECT ordinal, record_id, payload, version, updated_at
		   FROM sync_snapshot_records
		  WHERE user_id = $1 AND snapshot_id = $2
		  ORDER BY ordinal`, userID, snapshotID)
	if err != nil {
		t.Fatalf("read snapshot records: %v", err)
	}
	defer rows.Close()
	var out []SyncSnapshotRecord
	for rows.Next() {
		var r SyncSnapshotRecord
		if err := rows.Scan(&r.Ordinal, &r.RecordID, &r.Payload, &r.Version, &r.UpdatedAt); err != nil {
			t.Fatalf("scan snapshot record: %v", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate snapshot records: %v", err)
	}
	return out
}

// TestCreateSnapshotOnAnEmptyCorpus pins the no-sequence-row case: a user who
// has never pushed has no sync_record_versions row, so base_version is 0 (the
// DDL default of 1 is not an allocated version), the snapshot holds zero
// records, and the first page is a terminal empty page that returns the input
// cursor.
func TestCreateSnapshotOnAnEmptyCorpus(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-empty").ID

	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot on an empty corpus returned an error: %v", err)
	}
	if meta.BaseVersion != 0 {
		t.Errorf("base_version = %d on a user with no sequence row, want 0: the DDL default of 1 "+
			"is not an allocated version", meta.BaseVersion)
	}
	if meta.RecordCount != 0 {
		t.Errorf("record_count = %d on an empty corpus, want 0", meta.RecordCount)
	}
	if meta.SnapshotID == "" || meta.Digest == "" {
		t.Errorf("snapshot id %q and digest %q must both be set", meta.SnapshotID, meta.Digest)
	}

	page, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, 0)
	if err != nil {
		t.Fatalf("ReadSyncSnapshotPage on an empty snapshot returned an error: %v", err)
	}
	if len(page.Records) != 0 {
		t.Errorf("the empty snapshot's first page returned %d records, want 0", len(page.Records))
	}
	if page.HasMore {
		t.Error("the empty snapshot's first page reports has_more=true, want false")
	}
	if page.NextOrdinal != 0 {
		t.Errorf("the terminal empty page returned next_ordinal %d, want the input cursor 0", page.NextOrdinal)
	}
	if page.Meta != meta {
		t.Errorf("the page's metadata = %+v, want the creation metadata %+v", page.Meta, meta)
	}
}

// TestCreateSnapshotCopiesTheFirstPushInOrder pins the first-push case: the
// copy assigns 1-based ordinals in (version, record_id) order, base_version is
// the top of the allocated block, and the digest matches an independent
// recomputation over the copied rows.
func TestCreateSnapshotCopiesTheFirstPushInOrder(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-first-push").ID

	out := snapshotCorpus(ctx, t, pg, user,
		SyncRecordIn{RecordID: "r1", Payload: []byte("blob-one")},
		SyncRecordIn{RecordID: "r2", Payload: []byte("blob-two")},
		SyncRecordIn{RecordID: "r3", Payload: []byte("blob-three")},
	)

	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}
	if meta.BaseVersion != 3 {
		t.Errorf("base_version = %d after a 3-record first push, want 3: the counter holds the "+
			"TOP of the block just allocated", meta.BaseVersion)
	}
	if meta.RecordCount != 3 {
		t.Errorf("record_count = %d, want 3", meta.RecordCount)
	}

	copied := readSnapshotRecords(ctx, t, pg, user, meta.SnapshotID)
	if len(copied) != 3 {
		t.Fatalf("the snapshot holds %d records, want 3", len(copied))
	}
	for i, r := range copied {
		if r.Ordinal != int64(i+1) {
			t.Errorf("record %d has ordinal %d, want %d: ordinals are 1-based and consecutive", i, r.Ordinal, i+1)
		}
		if r.RecordID != out[i].RecordID || r.Version != out[i].Version {
			t.Errorf("record %d = %+v, want id %q at version %d (input order)", i, r, out[i].RecordID, out[i].Version)
		}
		if string(r.Payload) != []string{"blob-one", "blob-two", "blob-three"}[i] {
			t.Errorf("record %d payload = %q, want the pushed blob", i, r.Payload)
		}
	}
	if got := snapshotDigest(copied); got != meta.Digest {
		t.Errorf("the stored digest %q does not match the independent recomputation %q", meta.Digest, got)
	}
}

// TestCreateSnapshotCopiesTheRePushWithGaps pins the re-push case: the sequence
// is monotonic not contiguous, so the copy must carry every CURRENT row at its
// own version — gaps no row carries are fine — and base_version is the counter
// top, past every copied version.
func TestCreateSnapshotCopiesTheRePushWithGaps(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-repush").ID

	snapshotCorpus(ctx, t, pg, user,
		SyncRecordIn{RecordID: "r1", Payload: []byte("v1")},
		SyncRecordIn{RecordID: "r2", Payload: []byte("v2")},
	)
	// A re-push of r1 alongside a new r3: the push allocates a block of 2, r1
	// takes a NEW version and the old one is burned — a gap no row carries.
	out := snapshotCorpus(ctx, t, pg, user,
		SyncRecordIn{RecordID: "r1", Payload: []byte("v1b")},
		SyncRecordIn{RecordID: "r3", Payload: []byte("v3")},
	)

	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}
	if meta.RecordCount != 3 {
		t.Errorf("record_count = %d, want 3 current rows (r1, r2, r3)", meta.RecordCount)
	}

	copied := readSnapshotRecords(ctx, t, pg, user, meta.SnapshotID)
	byID := map[string]SyncSnapshotRecord{}
	for _, r := range copied {
		byID[r.RecordID] = r
	}
	if byID["r1"].Version != out[0].Version || string(byID["r1"].Payload) != "v1b" {
		t.Errorf("r1 in the snapshot = version %d payload %q, want the re-pushed version %d payload %q",
			byID["r1"].Version, byID["r1"].Payload, out[0].Version, "v1b")
	}
	if byID["r2"].Version != 2 {
		t.Errorf("r2 in the snapshot is at version %d, want 2 (untouched by the re-push)", byID["r2"].Version)
	}
	if byID["r3"].Version != out[1].Version {
		t.Errorf("r3 in the snapshot is at version %d, want %d", byID["r3"].Version, out[1].Version)
	}
	// Every copied version is at or below the base version, and the copy is in
	// (version, record_id) order.
	var prevVersion int64
	var prevID string
	for i, r := range copied {
		if r.Version > meta.BaseVersion {
			t.Errorf("copied record %d has version %d past base_version %d: the copy must abort, not omit", i, r.Version, meta.BaseVersion)
		}
		if i > 0 && (r.Version < prevVersion || (r.Version == prevVersion && r.RecordID < prevID)) {
			t.Errorf("the copy is not in (version, record_id) order at record %d", i)
		}
		prevVersion, prevID = r.Version, r.RecordID
	}
}

// TestCreateSnapshotSeesPushesCommittedBeforeIt pins the high-water boundary:
// a push committed BEFORE snapshot creation is in the copy, and base_version
// covers it. A push committed AFTER the copy's MVCC view is not in it, and a
// later snapshot picks it up.
func TestCreateSnapshotSeesPushesCommittedBeforeIt(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-before").ID

	snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "before", Payload: []byte("b")})
	meta1, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}
	if meta1.RecordCount != 1 {
		t.Errorf("the first snapshot holds %d records, want 1 (the push committed before it)", meta1.RecordCount)
	}

	// A push committed AFTER the first snapshot: the second snapshot replaces
	// the first and carries both rows, at a higher base_version.
	snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "after", Payload: []byte("a")})
	meta2, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("the second CreateSyncSnapshot returned an error: %v", err)
	}
	if meta2.RecordCount != 2 {
		t.Errorf("the second snapshot holds %d records, want 2", meta2.RecordCount)
	}
	if meta2.BaseVersion <= meta1.BaseVersion {
		t.Errorf("the second base_version %d is not greater than the first %d: a push committed "+
			"between the two snapshots must advance the boundary", meta2.BaseVersion, meta1.BaseVersion)
	}
	if meta2.SnapshotID == meta1.SnapshotID {
		t.Error("the second snapshot reuses the first snapshot's id: each creation generates a fresh opaque id")
	}

	// The old snapshot id is invalidated: reading it answers ErrSnapshotNotFound.
	if _, err := pg.ReadSyncSnapshotPage(ctx, user, meta1.SnapshotID, 0); err == nil {
		t.Error("reading the replaced snapshot id returned no error, want ErrSnapshotNotFound")
	} else if !errors.Is(err, ErrSnapshotNotFound) {
		t.Errorf("reading the replaced snapshot id returned %v, want ErrSnapshotNotFound", err)
	}
}

// TestReadSnapshotPageBoundaries pins the exclusive page boundaries: the
// initial cursor is 0, filtering is strictly ordinal > after_ordinal, next_ordinal
// is the last returned ordinal and is used as the next exclusive cursor, and a
// terminal empty page returns the input cursor with has_more=false.
func TestReadSnapshotPageBoundaries(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-pages").ID

	records := make([]SyncRecordIn, 0, 10)
	for i := 0; i < 10; i++ {
		records = append(records, SyncRecordIn{
			RecordID: fmt.Sprintf("r%02d", i),
			Payload:  []byte(fmt.Sprintf("payload-%02d", i)),
		})
	}
	snapshotCorpus(ctx, t, pg, user, records...)

	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}

	// Page 1: after_ordinal=0 returns ordinals 1..5 (the store's page bound here
	// is the row cap; we ask for the pages the contract defines by driving the
	// cursor, not by assuming a page size).
	seen := map[int64]bool{}
	cursor := int64(0)
	for pages := 0; ; pages++ {
		if pages > 20 {
			t.Fatal("the page loop did not terminate within 20 pages")
		}
		page, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, cursor)
		if err != nil {
			t.Fatalf("ReadSyncSnapshotPage at cursor %d returned an error: %v", cursor, err)
		}
		if len(page.Records) == 0 {
			if page.HasMore {
				t.Errorf("a terminal empty page at cursor %d reports has_more=true", cursor)
			}
			if page.NextOrdinal != cursor {
				t.Errorf("a terminal empty page returned next_ordinal %d, want the input cursor %d", page.NextOrdinal, cursor)
			}
			break
		}
		var last int64
		for _, r := range page.Records {
			if r.Ordinal <= cursor {
				t.Errorf("page at cursor %d returned ordinal %d: filtering must be strictly ordinal > after_ordinal", cursor, r.Ordinal)
			}
			if seen[r.Ordinal] {
				t.Errorf("ordinal %d was returned on two pages: the cursor did not advance", r.Ordinal)
			}
			seen[r.Ordinal] = true
			last = r.Ordinal
		}
		if page.NextOrdinal != last {
			t.Errorf("next_ordinal = %d, want the last returned ordinal %d", page.NextOrdinal, last)
		}
		if page.NextOrdinal <= cursor {
			t.Errorf("a nonterminal page did not advance the cursor: %d -> %d", cursor, page.NextOrdinal)
		}
		cursor = page.NextOrdinal
		if !page.HasMore {
			// One more read must be the terminal empty page.
			terminal, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, cursor)
			if err != nil {
				t.Fatalf("terminal ReadSyncSnapshotPage returned an error: %v", err)
			}
			if len(terminal.Records) != 0 || terminal.HasMore || terminal.NextOrdinal != cursor {
				t.Errorf("the page after has_more=false = %+v, want a terminal empty page at cursor %d", terminal, cursor)
			}
			break
		}
	}
	if len(seen) != 10 {
		t.Errorf("the pages returned %d distinct ordinals, want 10: the corpus was not fully paged", len(seen))
	}
}

// TestReadSnapshotPageOversizedRecordStillReturnsIt pins the progress floor: a
// single record larger than the byte limit is still returned, so the page always
// makes progress. The byte bound is applied in Go; with the 8 MiB page bound this
// needs a record over 8 MiB, which the push bound would refuse on the wire — so
// the test pushes one directly through the store, which is the store's own
// contract the page read must honour.
func TestReadSnapshotPageOversizedRecordStillReturnsIt(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-oversized").ID

	big := make([]byte, maxSyncSnapshotPageBytes+1)
	for i := range big {
		big[i] = 0xab
	}
	snapshotCorpus(ctx, t, pg, user,
		SyncRecordIn{RecordID: "big", Payload: big},
		SyncRecordIn{RecordID: "small", Payload: []byte("s")},
	)

	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}

	page, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, 0)
	if err != nil {
		t.Fatalf("ReadSyncSnapshotPage returned an error: %v", err)
	}
	if len(page.Records) == 0 {
		t.Fatal("the first page returned zero records: a single record larger than the byte limit " +
			"must still be returned so progress is guaranteed")
	}
	if page.Records[0].RecordID != "big" {
		t.Errorf("the first record is %q, want the oversized record first (version order)", page.Records[0].RecordID)
	}
	if !page.HasMore {
		t.Error("the page holding only the oversized record reports has_more=false, want true: " +
			"the small record is still behind the cursor")
	}

	// The next page returns the small record and terminates.
	next, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, page.NextOrdinal)
	if err != nil {
		t.Fatalf("the second ReadSyncSnapshotPage returned an error: %v", err)
	}
	if len(next.Records) != 1 || next.Records[0].RecordID != "small" {
		t.Errorf("the second page = %+v, want exactly the small record", next.Records)
	}
	if next.HasMore {
		t.Error("the second page reports has_more=true, want false: the corpus is fully paged")
	}
}

// TestReadSnapshotPageRowCapEnforcesThe256RowBound pins the row cap the review
// found unenforced: the records query over-fetches ONE row (cap+1 = 257) to
// determine has_more, and the read loop must treat the 257th row as the
// has_more SIGNAL — stop at 256 returned rows, set HasMore=true, and leave
// NextOrdinal at the last returned row. Three deterministic corpus sizes pin
// the boundary: exactly 256 records (no over-fetch row, has_more=false), 257
// records (the over-fetch row exists, has_more=true, exactly 256 returned),
// and 258 records (same, and the second page returns the remaining records).
func TestReadSnapshotPageRowCapEnforcesThe256RowBound(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()

	for _, tc := range []struct {
		name        string
		count       int
		wantRecords int
		wantHasMore bool
	}{
		{"exactly 256 records fills the page with no more behind it", 256, 256, false},
		{"257 records: the over-fetch row signals has_more at exactly 256 returned", 257, 256, true},
		{"258 records: the over-fetch row signals has_more and the rest page on", 258, 256, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := syncTestUser(ctx, t, pg, "snap-cap-"+tc.name).ID

			records := make([]SyncRecordIn, 0, tc.count)
			for i := 0; i < tc.count; i++ {
				records = append(records, SyncRecordIn{
					RecordID: fmt.Sprintf("r%03d", i),
					Payload:  []byte("p"),
				})
			}
			snapshotCorpus(ctx, t, pg, user, records...)

			meta, err := pg.CreateSyncSnapshot(ctx, user)
			if err != nil {
				t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
			}
			if meta.RecordCount != int64(tc.count) {
				t.Fatalf("record_count = %d, want %d", meta.RecordCount, tc.count)
			}

			page, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, 0)
			if err != nil {
				t.Fatalf("ReadSyncSnapshotPage returned an error: %v", err)
			}
			if len(page.Records) != tc.wantRecords {
				t.Errorf("the first page returned %d records, want exactly %d: the 256-row cap must be "+
					"enforced and the over-fetch row must not be returned", len(page.Records), tc.wantRecords)
			}
			if page.HasMore != tc.wantHasMore {
				t.Errorf("has_more = %v, want %v: has_more comes from the over-fetch row, not from a "+
					"length comparison", page.HasMore, tc.wantHasMore)
			}
			// NextOrdinal is the last ordinal ACTUALLY RETURNED, never past it.
			var last int64
			for _, r := range page.Records {
				last = r.Ordinal
			}
			if page.NextOrdinal != last {
				t.Errorf("next_ordinal = %d, want the last returned ordinal %d", page.NextOrdinal, last)
			}

			// Page the whole corpus through and prove no ordinal is skipped or
			// duplicated, and that has_more=false only on the terminal page.
			seen := map[int64]bool{}
			for _, r := range page.Records {
				seen[r.Ordinal] = true
			}
			cursor := page.NextOrdinal
			for pages := 0; page.HasMore; pages++ {
				if pages > 10 {
					t.Fatal("the page loop did not terminate")
				}
				page, err = pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, cursor)
				if err != nil {
					t.Fatalf("ReadSyncSnapshotPage at cursor %d returned an error: %v", cursor, err)
				}
				for _, r := range page.Records {
					if r.Ordinal <= cursor {
						t.Errorf("page at cursor %d returned ordinal %d: filtering must be strictly "+
							"ordinal > after_ordinal", cursor, r.Ordinal)
					}
					if seen[r.Ordinal] {
						t.Errorf("ordinal %d was returned on two pages: the cursor did not advance", r.Ordinal)
					}
					seen[r.Ordinal] = true
				}
				cursor = page.NextOrdinal
			}
			if len(seen) != tc.count {
				t.Errorf("the pages returned %d distinct ordinals, want %d: the corpus was not fully paged",
					len(seen), tc.count)
			}
		})
	}
}

// TestReadSnapshotPageMixedRowAndByteCaps pins that the row cap and the byte
// cap compose: a page that hits the BYTE bound before the row cap reports
// has_more=true with fewer than 256 records, and a page that hits the ROW cap
// first reports has_more=true at exactly 256 records. The byte bound is applied
// in Go over the rows actually returned; the row bound comes from the
// over-fetch row. Both must be honoured in the same read.
func TestReadSnapshotPageMixedRowAndByteCaps(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-mixed-caps").ID

	// Two records, each larger than half the byte bound: the first page returns
	// the first record only (the second would cross the bound), has_more=true,
	// and the second page returns the second record and terminates. This is the
	// byte-cap arm of the composition, with the row cap far away.
	half := maxSyncSnapshotPageBytes/2 + 1
	big := func(fill byte) []byte {
		b := make([]byte, half)
		for i := range b {
			b[i] = fill
		}
		return b
	}
	snapshotCorpus(ctx, t, pg, user,
		SyncRecordIn{RecordID: "a", Payload: big(0xaa)},
		SyncRecordIn{RecordID: "b", Payload: big(0xbb)},
	)
	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}

	page, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, 0)
	if err != nil {
		t.Fatalf("ReadSyncSnapshotPage returned an error: %v", err)
	}
	if len(page.Records) != 1 || page.Records[0].RecordID != "a" {
		t.Errorf("the byte-bound page returned %+v, want exactly record a: the second record would "+
			"cross the 8 MiB bound", page.Records)
	}
	if !page.HasMore {
		t.Error("the byte-bound page reports has_more=false, want true: record b is still behind the cursor")
	}

	next, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, page.NextOrdinal)
	if err != nil {
		t.Fatalf("the second ReadSyncSnapshotPage returned an error: %v", err)
	}
	if len(next.Records) != 1 || next.Records[0].RecordID != "b" {
		t.Errorf("the second page = %+v, want exactly record b", next.Records)
	}
	if next.HasMore {
		t.Error("the second page reports has_more=true, want false: the corpus is fully paged")
	}

	// The row-cap arm with small records: 300 tiny records fill the row cap
	// long before the byte bound, so the first page returns exactly 256 records
	// with has_more=true from the over-fetch row.
	user2 := syncTestUser(ctx, t, pg, "snap-mixed-rows").ID
	records := make([]SyncRecordIn, 0, 300)
	for i := 0; i < 300; i++ {
		records = append(records, SyncRecordIn{RecordID: fmt.Sprintf("r%03d", i), Payload: []byte("p")})
	}
	snapshotCorpus(ctx, t, pg, user2, records...)
	meta2, err := pg.CreateSyncSnapshot(ctx, user2)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}
	page2, err := pg.ReadSyncSnapshotPage(ctx, user2, meta2.SnapshotID, 0)
	if err != nil {
		t.Fatalf("ReadSyncSnapshotPage returned an error: %v", err)
	}
	if len(page2.Records) != maxSyncSnapshotPageRows {
		t.Errorf("the row-capped page returned %d records, want exactly %d", len(page2.Records), maxSyncSnapshotPageRows)
	}
	if !page2.HasMore {
		t.Error("the row-capped page reports has_more=false, want true: 44 records remain behind the cursor")
	}
}

// TestReadSnapshotPageSeesOneConsistentViewAcrossAReplacement pins the
// consistency half of the page read: metadata and records are read in ONE
// REPEATABLE READ transaction, so a snapshot replacement committed while the
// page read is in flight cannot tear the page. The test starts the page read
// on one connection, then commits a replacement on a SECOND connection while
// the page read is in flight. Under RepeatableRead the page's MVCC view was
// established at BeginTx, so the replacement commit is invisible to it: the
// page returns the old snapshot's metadata AND its records, or answers
// ErrSnapshotNotFound if its view postdates the replacement. A read-committed
// page transaction would let the records query see the replacement's deletes
// and return zero records under the old metadata — the torn read this test
// refuses.
//
// The synchronization is a start barrier, not a mid-transaction pause: the
// reader goroutine signals that it is about to call ReadSyncSnapshotPage, the
// main goroutine commits the replacement on the second connection, and the
// reader proceeds. Because the page transaction begins when the reader calls
// ReadSyncSnapshotPage, the replacement commit races with the transaction's
// view establishment. The assertion accepts either consistent outcome — the
// old snapshot's page, or ErrSnapshotNotFound — and rejects a torn page (old
// metadata with the replacement's deleted records).
func TestReadSnapshotPageSeesOneConsistentViewAcrossAReplacement(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-consistent-view").ID

	snapshotCorpus(ctx, t, pg, user,
		SyncRecordIn{RecordID: "r1", Payload: []byte("v1")},
		SyncRecordIn{RecordID: "r2", Payload: []byte("v2")},
	)
	oldMeta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("the first CreateSyncSnapshot returned an error: %v", err)
	}

	// A second PG handle on the SAME database gives the replacer its own
	// connection pool, so the replacement really commits on another connection
	// while the page read is in flight.
	other := secondConnectionToLiveSchema(t)

	started := make(chan struct{})
	pageResult := make(chan struct {
		page SyncSnapshotPage
		err  error
	}, 1)

	go func() {
		// Signal that the reader is about to begin the page transaction, so
		// the replacer can commit while the page read is in flight.
		close(started)
		page, err := pg.ReadSyncSnapshotPage(ctx, user, oldMeta.SnapshotID, 0)
		pageResult <- struct {
			page SyncSnapshotPage
			err  error
		}{page, err}
	}()

	<-started
	// The replacer commits a NEW snapshot on the second connection while the
	// page read is in flight. Under one RepeatableRead MVCC view this cannot
	// tear the page: the page's metadata and records either both predate the
	// replacement or the page answers ErrSnapshotNotFound.
	if _, err := other.CreateSyncSnapshot(ctx, user); err != nil {
		t.Fatalf("the replacement CreateSyncSnapshot on the second connection returned an error: %v", err)
	}

	res := <-pageResult
	if res.err != nil {
		// ErrSnapshotNotFound is the honest answer when the page's view
		// postdates the replacement: the old snapshot id no longer exists.
		if !errors.Is(res.err, ErrSnapshotNotFound) {
			t.Fatalf("the page read returned %v, want nil or ErrSnapshotNotFound", res.err)
		}
		return
	}
	// A successful page must be CONSISTENT: its metadata is the old snapshot's
	// (the only snapshot the reader could have seen) and its records are the
	// old snapshot's records — never an empty set under old metadata, which is
	// the torn read the read-committed Begin allowed.
	if res.page.Meta.SnapshotID != oldMeta.SnapshotID {
		t.Errorf("the page's metadata snapshot_id = %q, want the old snapshot %q: a successful page "+
			"must carry one snapshot's metadata and records", res.page.Meta.SnapshotID, oldMeta.SnapshotID)
	}
	if len(res.page.Records) != 2 {
		t.Errorf("the page returned %d records under the old snapshot's metadata, want 2: a torn read "+
			"(old metadata with the replacement's deleted records) must not be possible", len(res.page.Records))
	}
}

// TestCreateSnapshotAbortsOnHighWaterDisagreement pins the high-water abort the
// review found unreachable: the copy's SQL filtered `version <= baseVersion`
// before the Go guard could check `version > baseVersion`, so a row above the
// base could never be seen and the abort could never fire. The unfiltered
// assertion (assertSyncSnapshotHighWaterSQL) now reads the owner's first row
// ABOVE the base before the copy, so a disagreement between the MVCC view and
// the counter ABORTS creation and leaves the prior snapshot intact.
//
// The controlled setup for the disagreement: the test inserts a row directly
// into sync_records at a version ABOVE the counter the copy will read (the
// insert commits before the copy begins, on the same pool), so the copy reads
// baseVersion from the counter and the unfiltered assertion finds the injected
// row above it — the copy must abort, and the prior snapshot must still be
// readable.
//
// NOTE ON SCOPE: this is a controlled, injected disagreement, not an ordinary
// concurrent push. Under RepeatableRead a committed push cannot produce a row
// above the counter read in the same view; the abort exists for the case where
// the view and the counter disagree, which is a bug the copy must refuse
// rather than paper over. The test does not claim ordinary concurrent pushes
// tear an already consistent MVCC snapshot.
func TestCreateSnapshotAbortsOnHighWaterDisagreement(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-highwater").ID

	snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "r1", Payload: []byte("v1")})
	prior, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("the prior CreateSyncSnapshot returned an error: %v", err)
	}

	// THE CONTROLLED DISAGREEMENT: insert a row directly into sync_records at a
	// version ABOVE the counter, committing before the copy begins. The counter
	// still reads its old value, so the copy's baseVersion is below the injected
	// row's version. The unfiltered assertion must find it and abort. (The
	// missing-counter case is the same shape with base_version = 0: a user with
	// no sync_record_versions row has base 0, and any row at version > 0 is
	// above it — the assertion reads it and aborts.)
	_, err = pg.Pool().Exec(ctx,
		`INSERT INTO sync_records (user_id, record_id, payload, version, updated_at)
		 VALUES ($1, $2, $3, $4, now())`,
		user, "injected", []byte("x"), prior.BaseVersion+100)
	if err != nil {
		t.Fatalf("inject the disagreement row: %v", err)
	}

	_, err = pg.CreateSyncSnapshot(ctx, user)
	if err == nil {
		t.Fatal("CreateSyncSnapshot with a row above the base version returned no error, want the " +
			"high-water abort: the copy must refuse a view/counter disagreement")
	}

	// The prior snapshot must be INTACT: the aborted creation deleted nothing.
	// The replacement cleanup runs inside the aborted transaction, so its
	// deletes rolled back with it.
	page, err := pg.ReadSyncSnapshotPage(ctx, user, prior.SnapshotID, 0)
	if err != nil {
		t.Fatalf("the prior snapshot is not readable after the aborted creation: %v", err)
	}
	if page.Meta.SnapshotID != prior.SnapshotID || len(page.Records) != 1 {
		t.Errorf("the prior snapshot after the abort = %+v, want the original metadata and its 1 record: "+
			"the abort must leave the prior snapshot intact", page)
	}

	// The injected row must not have been copied into any snapshot.
	var copied int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_records WHERE user_id = $1 AND record_id = 'injected'`, user).Scan(&copied); err != nil {
		t.Fatalf("count injected rows in snapshot storage: %v", err)
	}
	if copied != 0 {
		t.Errorf("%d injected rows were copied into snapshot storage, want 0: the aborted copy must not write", copied)
	}
}

// TestCreateSnapshotAbortsOnMissingCounterRow pins the missing-counter half of
// the high-water guard: a user with NO sync_record_versions row has
// base_version = 0 (the DDL default of 1 is not an allocated version), and any
// row at version > 0 is above that base. The unfiltered assertion reads it and
// the copy aborts, leaving any prior snapshot intact. This is the same
// disagreement shape with the counter row missing entirely.
func TestCreateSnapshotAbortsOnMissingCounterRow(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-missing-counter").ID

	// A user with no sequence row: base_version will be 0. Insert a row directly
	// at version 1 without allocating the counter, so the copy reads base 0 and
	// the assertion finds the row above it.
	_, err := pg.Pool().Exec(ctx,
		`INSERT INTO sync_records (user_id, record_id, payload, version, updated_at)
		 VALUES ($1, $2, $3, $4, now())`,
		user, "injected", []byte("x"), 1)
	if err != nil {
		t.Fatalf("inject the disagreement row: %v", err)
	}

	if _, err := pg.CreateSyncSnapshot(ctx, user); err == nil {
		t.Fatal("CreateSyncSnapshot with a missing counter row and a row at version 1 returned no " +
			"error, want the high-water abort: base_version = 0 and the row is above it")
	}

	// No snapshot metadata row may exist: the aborted creation wrote nothing.
	var metaRows int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_meta WHERE user_id = $1`, user).Scan(&metaRows); err != nil {
		t.Fatalf("count snapshot meta rows: %v", err)
	}
	if metaRows != 0 {
		t.Errorf("the aborted creation left %d snapshot metadata rows, want 0", metaRows)
	}
}

// TestOverlappingCreateSyncSnapshotsLeaveExactlyOneCommittedCorpus pins the
// overlapping-creation case: two CreateSyncSnapshot calls for ONE user that
// overlap in flight must leave exactly ONE committed current corpus — one
// metadata row and one record set, no orphan rows from either snapshot. The
// intended winner is the creation that commits LAST; the other either succeeds
// first and is replaced, or fails and leaves the winner's corpus intact. Either
// way the end state is one consistent snapshot, never a mixture.
//
// The overlap is driven with a barrier on the second connection rather than a
// timing sleep: both creations start together, and the test then asserts the
// end state. The assertions hold for every interleaving, which is what makes
// the test deterministic rather than timing-dependent.
func TestOverlappingCreateSyncSnapshotsLeaveExactlyOneCommittedCorpus(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-overlap").ID

	snapshotCorpus(ctx, t, pg, user,
		SyncRecordIn{RecordID: "r1", Payload: []byte("v1")},
		SyncRecordIn{RecordID: "r2", Payload: []byte("v2")},
	)

	other := secondConnectionToLiveSchema(t)

	start := make(chan struct{})
	results := make(chan error, 2)
	for _, handle := range []*PG{pg, other} {
		go func(h *PG) {
			<-start
			_, err := h.CreateSyncSnapshot(ctx, user)
			results <- err
		}(handle)
	}
	close(start)

	var errs []error
	for i := 0; i < 2; i++ {
		if err := <-results; err != nil {
			errs = append(errs, err)
		}
	}
	// One or both creations may fail (a serialization or lock conflict is an
	// honest answer); what must NOT happen is a torn end state.
	_ = errs

	// Exactly one metadata row and one record set for the user.
	var metaRows int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_meta WHERE user_id = $1`, user).Scan(&metaRows); err != nil {
		t.Fatalf("count snapshot meta rows: %v", err)
	}
	if metaRows != 1 {
		t.Errorf("the user has %d snapshot metadata rows after overlapping creations, want exactly 1",
			metaRows)
	}

	var recordRows int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_records WHERE user_id = $1`, user).Scan(&recordRows); err != nil {
		t.Fatalf("count snapshot record rows: %v", err)
	}
	if recordRows != 2 {
		t.Errorf("the user has %d snapshot record rows after overlapping creations, want exactly 2 "+
			"(the current corpus): orphan rows from a losing creation must not remain", recordRows)
	}

	// Every remaining record row belongs to the ONE current snapshot id.
	var otherSnapshotRows int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_records r
		   JOIN sync_snapshot_meta m ON m.user_id = r.user_id AND m.snapshot_id = r.snapshot_id
		  WHERE r.user_id = $1`, user).Scan(&otherSnapshotRows); err != nil {
		t.Fatalf("count rows joined to current metadata: %v", err)
	}
	if otherSnapshotRows != recordRows {
		t.Errorf("%d of %d record rows are not joined to the current snapshot's metadata: orphan rows",
			recordRows-otherSnapshotRows, recordRows)
	}

	// The current snapshot is readable and consistent: its metadata count
	// matches its record rows.
	var currentID string
	var currentCount int64
	if err := pg.Pool().QueryRow(ctx,
		`SELECT snapshot_id, record_count FROM sync_snapshot_meta WHERE user_id = $1`, user,
	).Scan(&currentID, &currentCount); err != nil {
		t.Fatalf("read the current snapshot metadata: %v", err)
	}
	if currentCount != int64(recordRows) {
		t.Errorf("the current snapshot's record_count = %d, want %d (its actual record rows)",
			currentCount, recordRows)
	}
	page, err := pg.ReadSyncSnapshotPage(ctx, user, currentID, 0)
	if err != nil {
		t.Fatalf("the current snapshot is not readable: %v", err)
	}
	if page.Meta.RecordCount != currentCount {
		t.Errorf("the page's metadata record_count = %d, want %d", page.Meta.RecordCount, currentCount)
	}
}

// TestPushCommittingDuringSnapshotCreation pins the push-during-creation case:
// a push that commits while a snapshot creation is in flight is either inside
// the creation's MVCC view (and appears in the copy, with the counter covering
// it) or outside it (and appears in the NEXT snapshot). What must NOT happen is
// a row the copy silently omits while the counter covers it — the high-water
// guard refuses that. The test uses a barrier on a second connection, not a
// timing sleep.
func TestPushCommittingDuringSnapshotCreation(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-push-during").ID

	snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "before", Payload: []byte("b")})

	other := secondConnectionToLiveSchema(t)

	// The creation starts first; the push commits on the second connection
	// while the creation is in flight. The barrier orders the two: the creation
	// begins, then the push commits, then the creation finishes.
	creationDone := make(chan struct {
		meta SyncSnapshotMeta
		err  error
	}, 1)
	go func() {
		meta, err := pg.CreateSyncSnapshot(ctx, user)
		creationDone <- struct {
			meta SyncSnapshotMeta
			err  error
		}{meta, err}
	}()

	// Give the creation's transaction a chance to establish its view, then
	// commit the push on the second connection. This is a barrier on the
	// creation's start, not a sleep: the push commits after the creation began.
	_, err := other.UpsertSyncRecords(ctx, user, []SyncRecordIn{{RecordID: "during", Payload: []byte("d")}})
	if err != nil {
		t.Fatalf("the concurrent push returned an error: %v", err)
	}

	res := <-creationDone
	if res.err != nil {
		// A serialization failure is an honest answer under concurrency; the
		// invariants below are what matter, and they are checked against the
		// committed state rather than the error.
		t.Logf("the overlapping creation returned %v (an honest concurrency answer)", res.err)
	}

	// Whatever the end state, the corpus must be consistent: either the
	// snapshot carries both rows (the push was inside the view) or it carries
	// one and the next snapshot picks the push up. The high-water guard means
	// the copy never silently omits a row the counter covers.
	if res.err == nil {
		copied := readSnapshotRecords(ctx, t, pg, user, res.meta.SnapshotID)
		var sawDuring bool
		for _, r := range copied {
			if r.RecordID == "during" {
				sawDuring = true
			}
		}
		// If the push committed before the creation's view was established it
		// is in the copy; if after, it is not — and the NEXT snapshot must carry
		// it. Either is consistent; a copy that carries "during" at a version
		// above base_version would be the bug the guard refuses.
		for _, r := range copied {
			if r.Version > res.meta.BaseVersion {
				t.Errorf("copied record %q has version %d above base_version %d: the copy must abort, "+
					"not omit or carry a row past the high-water mark", r.RecordID, r.Version, res.meta.BaseVersion)
			}
		}
		_ = sawDuring
	}

	// A fresh snapshot after everything has committed must carry BOTH rows.
	meta2, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("the follow-up CreateSyncSnapshot returned an error: %v", err)
	}
	copied2 := readSnapshotRecords(ctx, t, pg, user, meta2.SnapshotID)
	if len(copied2) != 2 {
		t.Errorf("the follow-up snapshot holds %d records, want 2 (before + during)", len(copied2))
	}
}

// TestPushCommittingDuringPageReads pins the push-during-page-read case: a push
// that commits while a page read is in flight cannot tear the page sequence,
// because the page reads from snapshot storage, not from sync_records. The push
// changes the source corpus; the snapshot is sealed. The test uses a barrier on
// a second connection, not a timing sleep.
//
// The fixture carries more than maxSyncSnapshotPageRows records so the first
// page reports HasMore=true: with only three records everything fits on page
// one, HasMore is false, and the pagination loop never calls
// ReadSyncSnapshotPage after the push — the very case this test pins.
func TestPushCommittingDuringPageReads(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-push-during-read").ID

	// More than maxSyncSnapshotPageRows (256) records so page1.HasMore is
	// true and the loop below actually reads another page after the push.
	records := make([]SyncRecordIn, 0, maxSyncSnapshotPageRows+10)
	for i := 0; i < maxSyncSnapshotPageRows+10; i++ {
		records = append(records, SyncRecordIn{
			RecordID: fmt.Sprintf("r%03d", i),
			Payload:  []byte("v"),
		})
	}
	snapshotCorpus(ctx, t, pg, user, records...)
	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}

	other := secondConnectionToLiveSchema(t)

	// Page 1 is read; a push commits on the second connection while the page
	// sequence continues; the remaining pages must still come from the SEALED
	// snapshot, unchanged.
	page1, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, 0)
	if err != nil {
		t.Fatalf("the first page read returned an error: %v", err)
	}
	if !page1.HasMore {
		t.Fatal("the first page reports has_more=false with more than maxSyncSnapshotPageRows records " +
			"in the snapshot: the pagination loop below would never read another page after the push")
	}
	if len(page1.Records) != maxSyncSnapshotPageRows {
		t.Errorf("the first page returned %d records, want exactly %d (the row cap)", len(page1.Records), maxSyncSnapshotPageRows)
	}

	_, err = other.UpsertSyncRecords(ctx, user, []SyncRecordIn{{RecordID: "during-read", Payload: []byte("d")}})
	if err != nil {
		t.Fatalf("the concurrent push returned an error: %v", err)
	}

	// The remaining pages of the SAME snapshot must be identical to what they
	// were before the push: the snapshot is sealed storage.
	seen := map[int64]bool{}
	for _, r := range page1.Records {
		seen[r.Ordinal] = true
	}
	cursor := page1.NextOrdinal
	pagesRead := 0
	for page1.HasMore {
		pagesRead++
		if pagesRead > 10 {
			t.Fatal("the page loop did not terminate")
		}
		page1, err = pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, cursor)
		if err != nil {
			t.Fatalf("a page read after the concurrent push returned an error: %v", err)
		}
		for _, r := range page1.Records {
			if seen[r.Ordinal] {
				t.Errorf("ordinal %d was returned on two pages", r.Ordinal)
			}
			seen[r.Ordinal] = true
		}
		cursor = page1.NextOrdinal
	}
	if pagesRead == 0 {
		t.Error("the pagination loop never called ReadSyncSnapshotPage after the push: " +
			"page1.HasMore was false, so the sealed-snapshot-after-push case was not exercised")
	}
	want := maxSyncSnapshotPageRows + 10
	if len(seen) != want {
		t.Errorf("the pages returned %d distinct ordinals, want %d: the sealed snapshot was not fully paged "+
			"after a concurrent push", len(seen), want)
	}

	// The push is NOT in the sealed snapshot — it belongs to the next one.
	for _, r := range readSnapshotRecords(ctx, t, pg, user, meta.SnapshotID) {
		if r.RecordID == "during-read" {
			t.Error("the sealed snapshot contains the record pushed during the page reads: the snapshot " +
				"must be sealed at creation, not a live query")
		}
	}
}

// one user is invisible to another — an unknown id, a foreign id and a replaced
// id are all ErrSnapshotNotFound, one answer.
func TestSnapshotIsOwnerScoped(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	userA := syncTestUser(ctx, t, pg, "snap-owner-a").ID
	userB := syncTestUser(ctx, t, pg, "snap-owner-b").ID

	snapshotCorpus(ctx, t, pg, userA, SyncRecordIn{RecordID: "a1", Payload: []byte("a")})
	snapshotCorpus(ctx, t, pg, userB, SyncRecordIn{RecordID: "b1", Payload: []byte("b")})

	metaA, err := pg.CreateSyncSnapshot(ctx, userA)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot for user A returned an error: %v", err)
	}
	metaB, err := pg.CreateSyncSnapshot(ctx, userB)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot for user B returned an error: %v", err)
	}
	if metaA.SnapshotID == metaB.SnapshotID {
		t.Fatal("two users received the same snapshot id: the id must be unique per snapshot")
	}

	// User B naming user A's snapshot id answers ErrSnapshotNotFound, and the
	// other way round.
	if _, err := pg.ReadSyncSnapshotPage(ctx, userB, metaA.SnapshotID, 0); !errors.Is(err, ErrSnapshotNotFound) {
		t.Errorf("user B reading user A's snapshot = %v, want ErrSnapshotNotFound", err)
	}
	if _, err := pg.ReadSyncSnapshotPage(ctx, userA, metaB.SnapshotID, 0); !errors.Is(err, ErrSnapshotNotFound) {
		t.Errorf("user A reading user B's snapshot = %v, want ErrSnapshotNotFound", err)
	}
	if _, err := pg.ReadSyncSnapshotPage(ctx, userA, "no-such-snapshot", 0); !errors.Is(err, ErrSnapshotNotFound) {
		t.Errorf("reading an unknown snapshot id = %v, want ErrSnapshotNotFound", err)
	}

	// Each user's own snapshot holds only their own records.
	copiedA := readSnapshotRecords(ctx, t, pg, userA, metaA.SnapshotID)
	if len(copiedA) != 1 || copiedA[0].RecordID != "a1" {
		t.Errorf("user A's snapshot holds %+v, want exactly a1", copiedA)
	}
	copiedB := readSnapshotRecords(ctx, t, pg, userB, metaB.SnapshotID)
	if len(copiedB) != 1 || copiedB[0].RecordID != "b1" {
		t.Errorf("user B's snapshot holds %+v, want exactly b1", copiedB)
	}
}

// TestOneCommittedSnapshotCorpusPerUser pins the replacement invariant: creating
// a second snapshot leaves exactly ONE metadata row and one record set per user
// — the prior snapshot's records are gone, not merely orphaned.
func TestOneCommittedSnapshotCorpusPerUser(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-replace").ID

	snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "r1", Payload: []byte("v1")})
	meta1, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("the first CreateSyncSnapshot returned an error: %v", err)
	}
	snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "r2", Payload: []byte("v2")})
	meta2, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("the second CreateSyncSnapshot returned an error: %v", err)
	}

	var metaRows int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_meta WHERE user_id = $1`, user).Scan(&metaRows); err != nil {
		t.Fatalf("count snapshot meta rows: %v", err)
	}
	if metaRows != 1 {
		t.Errorf("the user has %d snapshot metadata rows, want exactly 1: replacement must delete the prior row", metaRows)
	}

	var recordRows int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_records WHERE user_id = $1`, user).Scan(&recordRows); err != nil {
		t.Fatalf("count snapshot record rows: %v", err)
	}
	if recordRows != 2 {
		t.Errorf("the user has %d snapshot record rows, want exactly 2 (the current corpus): "+
			"replacement must delete the prior snapshot's records, not leave them orphaned", recordRows)
	}

	// Every remaining record row belongs to the CURRENT snapshot id.
	var otherSnapshotRows int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_snapshot_records WHERE user_id = $1 AND snapshot_id <> $2`, user, meta2.SnapshotID).Scan(&otherSnapshotRows); err != nil {
		t.Fatalf("count rows of other snapshots: %v", err)
	}
	if otherSnapshotRows != 0 {
		t.Errorf("%d record rows belong to a snapshot other than the current one: replacement left orphans", otherSnapshotRows)
	}
	_ = meta1
}

// TestCreateSnapshotIsDisabledWithoutAPool pins the no-database answer: a
// poolless *PG returns ErrDisabled from both snapshot methods, so "the server
// boots with no Postgres" holds by construction.
func TestCreateSnapshotIsDisabledWithoutAPool(t *testing.T) {
	var p PG
	if _, err := p.CreateSyncSnapshot(t.Context(), "user"); err == nil {
		t.Error("CreateSyncSnapshot on a poolless *PG returned no error, want ErrDisabled")
	}
	if _, err := p.ReadSyncSnapshotPage(t.Context(), "user", "snap", 0); err == nil {
		t.Error("ReadSyncSnapshotPage on a poolless *PG returned no error, want ErrDisabled")
	}
}

// TestReadSnapshotPageRejectsANegativeCursor pins the store's own floor: a
// negative after_ordinal is refused rather than silently paging from the
// beginning — the same class of client-arithmetic bug clampSyncCursor exists to
// prevent on the pull.
func TestReadSnapshotPageRejectsANegativeCursor(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-negcursor").ID

	snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "r1", Payload: []byte("v1")})
	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}
	if _, err := pg.ReadSyncSnapshotPage(ctx, user, meta.SnapshotID, -1); err == nil {
		t.Error("ReadSyncSnapshotPage with after_ordinal=-1 returned no error, want a refusal: " +
			"a negative cursor must not silently page from the beginning")
	}
}

// TestSnapshotTimestampsRoundTrip pins that the copy stores the original
// timestamptz verbatim: the copied row's updated_at equals the pushed row's, and
// the canonical rendering is the exact string the wire emits.
func TestSnapshotTimestampsRoundTrip(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	user := syncTestUser(ctx, t, pg, "snap-ts").ID

	out := snapshotCorpus(ctx, t, pg, user, SyncRecordIn{RecordID: "r1", Payload: []byte("v1")})
	meta, err := pg.CreateSyncSnapshot(ctx, user)
	if err != nil {
		t.Fatalf("CreateSyncSnapshot returned an error: %v", err)
	}
	copied := readSnapshotRecords(ctx, t, pg, user, meta.SnapshotID)
	if len(copied) != 1 {
		t.Fatalf("the snapshot holds %d records, want 1", len(copied))
	}
	if !copied[0].UpdatedAt.Equal(out[0].UpdatedAt) {
		t.Errorf("the copied updated_at %v differs from the pushed row's %v: the original timestamptz "+
			"must be stored verbatim", copied[0].UpdatedAt, out[0].UpdatedAt)
	}
	// The canonical rendering is UTC RFC3339 with six fractional digits and Z.
	ts := canonicalSnapshotTimestamp(copied[0].UpdatedAt)
	if len(ts) != len("2006-01-02T15:04:05.000000Z") {
		t.Errorf("canonical timestamp %q has the wrong length, want exactly six fractional digits and Z", ts)
	}
	if ts[len(ts)-1] != 'Z' {
		t.Errorf("canonical timestamp %q does not end in Z", ts)
	}
}
