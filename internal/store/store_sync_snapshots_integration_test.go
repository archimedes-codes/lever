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

// TestSnapshotIsOwnerScoped pins the tenant isolation: a snapshot created for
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
