//go:build integration

package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// The total-sync statements against a real PostgreSQL: the first push's
// upsert-created sequence row, the re-push path that produces the sequence's
// gaps, the keyset pull's order and its byte bound, and the vault key's round
// trip — params, version and salt together, plus the ownership predicate on a
// table whose primary key is the owner.
//
// ITS TWINS ARE store_sync_test.go, which covers this file's statements' TEXT and
// the record methods' shapes with no database, and store_sync_vault_test.go,
// which does the same for the vault key's two. This file covers what only a real
// server can prove.
//
// openLivePG is the shared helper — unexported in package store, defined in
// store_pairing_integration_test.go — and it brings the two properties this
// file depends on: it skips without LEVER_DATABASE_URL, and it calls
// freshTestSchema so the private schema isolation holds. THE HAZARD IT DEFUSES
// is recorded there and must not be re-litigated: internal/store/migrations'
// helper drops the `public` schema wholesale, and internal/store compiles to
// TWO test binaries sharing one LEVER_DATABASE_URL, so a test that held its
// tables in `public` would be destroyed mid-run by the other binary.
// freshTestSchema(t, pg) is the existing isolation mechanism and every test
// here gets it through openLivePG rather than re-implementing it.
//
// Neither this file nor its twin imports internal/auth or internal/sync, and
// neither may: a test file in package store that imported either would create
// the exact import edge the production code is forbidden to have, and
// `go list -tags integration` would catch it.

// syncTestUser provisions a users row for the tests below and returns its id.
// sync_records.user_id is a foreign key to users (id), so a push for a user
// that does not exist fails with SQLSTATE 23503 — the tenant check is the
// database's, per store_users.go's rule, and these tests need the row to exist
// before any statement can run.
func syncTestUser(t *testing.T, pg *PG, ctx context.Context, id string) {
	t.Helper()

	if _, err := pg.UpsertUser(ctx, "sync-integration-test", id); err != nil {
		t.Fatalf("UpsertUser(%q) returned an error: %v", id, err)
	}
}

// TestFirstPushSucceedsWithNoSequenceRow is THE UPSERT'S REASON, proved:
// sync_record_versions has no default row (0007 section 4), so a writer that
// used a bare UPDATE … RETURNING would get pgx.ErrNoRows on a user's very
// first push — a 500 on the most ordinary request in the system. The
// assertion is that a first push to a user with no sequence row SUCCEEDS, and
// that the versions it reports are the block the upsert allocated.
func TestFirstPushSucceedsWithNoSequenceRow(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const user = "sync-first-push"
	syncTestUser(t, pg, ctx, user)

	// The premise: no sequence row exists for this user yet. Read straight
	// from the table so the test cannot pass for the wrong reason.
	var count int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_record_versions WHERE user_id = $1`, user).Scan(&count); err != nil {
		t.Fatalf("counting sequence rows: %v", err)
	}
	if count != 0 {
		t.Fatalf("the fixture's user already has %d sequence rows, want 0: the first-push "+
			"assertion below would prove nothing", count)
	}

	out, err := pg.UpsertSyncRecords(ctx, user, []SyncRecordIn{
		{RecordID: "r1", Payload: []byte("blob-one")},
		{RecordID: "r2", Payload: []byte("blob-two")},
	})
	if err != nil {
		t.Fatalf("the FIRST push for a user with no sequence row returned an error — the "+
			"allocation is not the upsert (0007 section 4): %v", err)
	}
	if len(out) != 2 {
		t.Fatalf("the push returned %d results, want 2", len(out))
	}
	// The block is 1..2, and the sequence row now holds 2 — the top of the block
	// it just allocated. This is THE
	// assertion the version block's off-by-one broke: the allocation's create arm
	// used to create the row at `$2 + 1` while this test's arithmetic reads the
	// returned value as the TOP of the block, so a first push allocated 2..3 and
	// version 1 was allocatable by nobody — which no client could see, because the
	// pull answers truncated false and looks caught up from a cursor of 0.
	//
	// IT HAS NEVER RUN HERE: no PostgreSQL exists in this environment, which is how
	// the statement and this assertion stayed disagreeing for as long as they did.
	// The unit twin that CAN run without a server is
	// TestSyncAllocationStartsAtVersionOne in store_sync_allocation_test.go, and it
	// pins the same block's arithmetic; this one pins the behaviour against a real
	// sequence row and must not be weakened to accommodate a writer that skips a
	// version.
	if out[0].Version != 1 || out[1].Version != 2 {
		t.Errorf("the first push allocated versions %d and %d, want 1 and 2",
			out[0].Version, out[1].Version)
	}
	if out[0].RecordID != "r1" || out[1].RecordID != "r2" {
		t.Errorf("the results are out of the input's order: %+v", out)
	}
	if out[0].UpdatedAt.IsZero() {
		t.Error("the first result carries a zero UpdatedAt: the row's clock did not write")
	}

	// And the sequence row now exists, holding the TOP of the block it just
	// allocated — 1..2 leaves it at 2, not at 3. That is the same sentence the
	// non-integration twin states, and it is the sentence the create arm's `+ 1`
	// broke: a first push read the counter as "one past the last allocated" and
	// therefore allocated 2..3, leaving version 1 to nobody.
	var nextVer int64
	if err := pg.Pool().QueryRow(ctx,
		`SELECT next_ver FROM sync_record_versions WHERE user_id = $1`, user).Scan(&nextVer); err != nil {
		t.Fatalf("reading the sequence row: %v", err)
	}
	if nextVer != 2 {
		t.Errorf("next_ver = %d after a 2-record first push, want 2: the counter holds "+
			"the TOP of the block just allocated, so 1..2 leaves it AT 2", nextVer)
	}
}

// TestRePushDoesNotCollideOnAVersion is the ordinary re-push path: pushing a
// record that already exists takes a NEW version over the existing row rather
// than colliding on the primary key. The same test proves the sequence's
// versions are MONOTONIC AND MAY SKIP — the counter advances by the push's
// record count, so the versions the re-push consumes leave gaps no row
// carries (0007 section 3) — and that `WHERE version > cursor` is still
// correct across the skip, which is the property a client computing
// `cursor + 1` does not have.
func TestRePushDoesNotCollideOnAVersion(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const user = "sync-repush"
	syncTestUser(t, pg, ctx, user)

	first, err := pg.UpsertSyncRecords(ctx, user, []SyncRecordIn{
		{RecordID: "r1", Payload: []byte("v1")},
		{RecordID: "r2", Payload: []byte("v2")},
	})
	if err != nil {
		t.Fatalf("the first push returned an error: %v", err)
	}

	// A re-push of ONE of the two records, alongside a NEW one: the push
	// allocates a block of 2, so the re-push of r1 takes a new version and r3
	// takes the next — the version r1 had is burned and carried by no row.
	second, err := pg.UpsertSyncRecords(ctx, user, []SyncRecordIn{
		{RecordID: "r1", Payload: []byte("v1b")},
		{RecordID: "r3", Payload: []byte("v3")},
	})
	if err != nil {
		t.Fatalf("the re-push returned an error — a re-push collided on a version: %v", err)
	}
	if second[0].Version <= first[0].Version {
		t.Errorf("the re-pushed r1 is at version %d, want strictly greater than %d: a "+
			"re-push must take a NEW version", second[0].Version, first[0].Version)
	}
	if second[1].Version <= second[0].Version {
		t.Errorf("r3 is at version %d, want strictly greater than r1's %d: the block's "+
			"versions must increase with the input's order", second[1].Version, second[0].Version)
	}

	// THE GAP, read at the row: the record r2 was NOT re-pushed, so its
	// version is unchanged, and the sequence moved past versions no row
	// carries. The counter is at the TOP OF THE BLOCK the re-push allocated, so
	// it reads max(version) + 2 and not + 3: the largest row version is one
	// below the top, and the version in between is burned.
	var maxVersion int64
	if err := pg.Pool().QueryRow(ctx,
		`SELECT max(version) FROM sync_records WHERE user_id = $1`, user).Scan(&maxVersion); err != nil {
		t.Fatalf("reading max(version): %v", err)
	}
	var nextVer int64
	if err := pg.Pool().QueryRow(ctx,
		`SELECT next_ver FROM sync_record_versions WHERE user_id = $1`, user).Scan(&nextVer); err != nil {
		t.Fatalf("reading the sequence row: %v", err)
	}
	if nextVer != maxVersion+2 {
		t.Errorf("next_ver = %d and max(row version) = %d: the counter holds the TOP of "+
			"the block the re-push allocated and one of its two versions belongs to r2, "+
			"which was NOT re-pushed, so the counter is expected TWO past the largest row "+
			"version, got a difference of %d",
			nextVer, maxVersion, nextVer-maxVersion)
	}

	// THE PULL'S CORRECTNESS ACROSS THE SKIP: a cursor at the FIRST push's
	// last version returns exactly the two records the second push wrote —
	// strictly greater, in order, with the gap's versions invisible to it
	// rather than fatal to it.
	pulled, cursor, truncated, err := pg.SyncRecordsAfter(ctx, user, first[1].Version, 1<<20)
	if err != nil {
		t.Fatalf("the keyset pull returned an error: %v", err)
	}
	if truncated {
		t.Error("truncated = true on a two-record pull under a 1 MiB bound")
	}
	if len(pulled) != 2 {
		t.Fatalf("the pull returned %d records, want 2: `version > cursor` must skip the "+
			"burned versions and return everything above the cursor", len(pulled))
	}
	if pulled[0].RecordID != "r1" || pulled[1].RecordID != "r3" {
		t.Errorf("the pull returned %q and %q, want r1 and r3 in version order",
			pulled[0].RecordID, pulled[1].RecordID)
	}
	if pulled[0].Version >= pulled[1].Version {
		t.Errorf("the pull's versions are not strictly increasing: %d then %d",
			pulled[0].Version, pulled[1].Version)
	}
	if cursor != pulled[1].Version {
		t.Errorf("nextCursor = %d, want the last returned version %d", cursor, pulled[1].Version)
	}
	// The re-pushed record's payload is the NEW one: the upsert's DO UPDATE
	// arm replaced the row rather than appending a second one.
	if string(pulled[0].Payload) != "v1b" {
		t.Errorf("the re-pushed record's payload = %q, want %q: the upsert did not replace "+
			"the row", string(pulled[0].Payload), "v1b")
	}
}

// TestKeysetPullOrdersStrictlyIncreasingVersions proves the pull's order and
// its strictness: every record comes back at a version strictly greater than
// the cursor, in ascending order, and a cursor PAST THE END returns zero
// records with truncated false and the cursor it was given.
func TestKeysetPullOrdersStrictlyIncreasingVersions(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const user = "sync-keyset"
	syncTestUser(t, pg, ctx, user)

	const recordCount = 5
	input := make([]SyncRecordIn, 0, recordCount)
	for i := range recordCount {
		input = append(input, SyncRecordIn{
			RecordID: fmt.Sprintf("r%d", i),
			Payload:  []byte(fmt.Sprintf("payload-%d", i)),
		})
	}
	if _, err := pg.UpsertSyncRecords(ctx, user, input); err != nil {
		t.Fatalf("the push returned an error: %v", err)
	}

	pulled, cursor, truncated, err := pg.SyncRecordsAfter(ctx, user, 0, 1<<20)
	if err != nil {
		t.Fatalf("the pull returned an error: %v", err)
	}
	if truncated {
		t.Error("truncated = true on a five-tiny-record pull under a 1 MiB bound")
	}
	if len(pulled) != recordCount {
		t.Fatalf("the pull returned %d records, want %d", len(pulled), recordCount)
	}
	for i := 1; i < len(pulled); i++ {
		if pulled[i].Version <= pulled[i-1].Version {
			t.Fatalf("the pull's versions are not strictly increasing at index %d: %d then %d",
				i, pulled[i-1].Version, pulled[i].Version)
		}
	}
	if cursor != pulled[len(pulled)-1].Version {
		t.Errorf("nextCursor = %d, want the last returned version %d",
			cursor, pulled[len(pulled)-1].Version)
	}

	// A cursor PAST THE END: zero records, truncated false, and the cursor
	// echoed back unchanged — "you are caught up", not an error and not a
	// truncation.
	past := pulled[len(pulled)-1].Version + 100
	empty, next, truncated, err := pg.SyncRecordsAfter(ctx, user, past, 1<<20)
	if err != nil {
		t.Fatalf("the past-the-end pull returned an error: %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("the past-the-end pull returned %d records, want 0", len(empty))
	}
	if truncated {
		t.Error("truncated = true on an empty past-the-end pull: caught up is not truncated")
	}
	if next != past {
		t.Errorf("the past-the-end pull's cursor = %d, want the cursor it was given (%d)",
			next, past)
	}
}

// TestPullTruncatesAtTheByteBound proves the bound's contract against real
// rows: nextCursor is the LAST VERSION ACTUALLY RETURNED, never past it, and
// the record that did not fit is returned by the NEXT pull rather than being
// stranded behind a cursor the client has already moved past.
func TestPullTruncatesAtTheByteBound(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const user = "sync-bound"
	syncTestUser(t, pg, ctx, user)

	const (
		payloadSize = 100
		bound       = 250 // two 100-byte records fit; the third crosses the bound
		recordCount = 5
	)
	payload := make([]byte, payloadSize)
	input := make([]SyncRecordIn, 0, recordCount)
	for i := range recordCount {
		input = append(input, SyncRecordIn{
			RecordID: fmt.Sprintf("r%d", i),
			Payload:  payload,
		})
	}
	if _, err := pg.UpsertSyncRecords(ctx, user, input); err != nil {
		t.Fatalf("the push returned an error: %v", err)
	}

	pulled, cursor, truncated, err := pg.SyncRecordsAfter(ctx, user, 0, bound)
	if err != nil {
		t.Fatalf("the bounded pull returned an error: %v", err)
	}
	if !truncated {
		t.Fatal("truncated = false, want true: the bound stopped the page with records " +
			"behind it")
	}
	if len(pulled) != 2 {
		t.Fatalf("the bounded pull returned %d records, want 2: the bound must stop the "+
			"page at the last record that FITS", len(pulled))
	}
	if cursor != pulled[1].Version {
		t.Errorf("nextCursor = %d, want the last returned version %d: the cursor must never "+
			"run past the page", cursor, pulled[1].Version)
	}

	// The next pull starts exactly where this one stopped, and the record the
	// bound withheld comes back rather than being skipped.
	rest, _, _, err := pg.SyncRecordsAfter(ctx, user, cursor, bound)
	if err != nil {
		t.Fatalf("the follow-up pull returned an error: %v", err)
	}
	if len(rest) != 2 {
		t.Fatalf("the follow-up pull returned %d records, want 2 (the bound withheld the "+
			"third record, not dropped it)", len(rest))
	}
	if rest[0].RecordID != pulled[1].RecordID {
		// The follow-up is strictly greater than the cursor, so the FIRST
		// record of it is the one AFTER the page — the withheld record is the
		// third input record, which is the next one in version order.
		t.Errorf("the follow-up pull starts at %q, want %q: the record after the page",
			rest[0].RecordID, "r2")
	}
}

// TestSyncRecordsForIDsIsTheExportRead proves the by-id read: the named
// records' WHOLE blobs come back, an id the user does not hold is silently
// omitted (the tenant boundary — "no such record for you" and "not telling you
// this exists" are one answer), and another tenant's record id never leaks.
func TestSyncRecordsForIDsIsTheExportRead(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const (
		user  = "sync-export"
		other = "sync-export-other"
	)
	syncTestUser(t, pg, ctx, user)
	syncTestUser(t, pg, ctx, other)

	if _, err := pg.UpsertSyncRecords(ctx, user, []SyncRecordIn{
		{RecordID: "r1", Payload: []byte("mine-one")},
		{RecordID: "r2", Payload: []byte("mine-two")},
	}); err != nil {
		t.Fatalf("the push returned an error: %v", err)
	}
	if _, err := pg.UpsertSyncRecords(ctx, other, []SyncRecordIn{
		{RecordID: "r1", Payload: []byte("theirs")},
	}); err != nil {
		t.Fatalf("the other tenant's push returned an error: %v", err)
	}

	// The named reads, including an id the user does not hold and the OTHER
	// tenant's record id.
	rows, err := pg.SyncRecordsForIDs(ctx, user, []string{"r1", "r2", "missing", "r1"})
	if err != nil {
		t.Fatalf("SyncRecordsForIDs returned an error: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("the by-id read returned %d rows, want 2 (the missing id and the "+
			"duplicate resolve to the same two records): %+v", len(rows), rows)
	}
	byID := map[string]string{}
	for _, row := range rows {
		byID[row.RecordID] = string(row.Payload)
	}
	if byID["r1"] != "mine-one" || byID["r2"] != "mine-two" {
		t.Errorf("the by-id read returned %v, want r1=mine-one and r2=mine-two: another "+
			"tenant's row leaked or the payloads were mangled", byID)
	}
	// The blob is returned WHOLE: the store stores and returns bytes and does
	// not slice the nonce off (0007 section 10).
	if len(byID) != 2 {
		t.Errorf("the by-id read's rows = %v, want two distinct records", byID)
	}

	// An empty id list is a no-op, not an error and not a full-table read.
	empty, err := pg.SyncRecordsForIDs(ctx, user, nil)
	if err != nil {
		t.Fatalf("SyncRecordsForIDs(nil) returned an error: %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("SyncRecordsForIDs(nil) returned %d rows, want 0", len(empty))
	}
}

// TestEmptyPushIsANoOp pins the empty-push arm: no records, no error, no
// results, and NO sequence row created — an empty push allocates nothing, and
// a counter move of zero is not an allocation anybody can observe.
func TestEmptyPushIsANoOp(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const user = "sync-empty"
	syncTestUser(t, pg, ctx, user)

	out, err := pg.UpsertSyncRecords(ctx, user, nil)
	if err != nil {
		t.Fatalf("the empty push returned an error: %v", err)
	}
	if len(out) != 0 {
		t.Errorf("the empty push returned %d results, want 0", len(out))
	}
	var count int
	if err := pg.Pool().QueryRow(ctx,
		`SELECT count(*) FROM sync_record_versions WHERE user_id = $1`, user).Scan(&count); err != nil {
		t.Fatalf("counting sequence rows: %v", err)
	}
	if count != 0 {
		t.Errorf("the empty push created %d sequence rows, want 0", count)
	}
}

// TestPushForAMissingUserFailsOnTheForeignKey pins the tenant check's
// location: sync_records.user_id is a foreign key to users (id), so a push
// for a user that does not exist fails with SQLSTATE 23503 rather than
// creating an orphan — the check is the database's, per store_users.go's rule.
func TestPushForAMissingUserFailsOnTheForeignKey(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()

	_, err := pg.UpsertSyncRecords(ctx, "no-such-user-here", []SyncRecordIn{
		{RecordID: "r1", Payload: []byte("x")},
	})
	if err == nil {
		t.Fatal("a push for a user that does not exist returned no error: the foreign key " +
			"is not doing its job")
	}
	// The error is a real failure and carries no payload or record id in its
	// text — the store's wraps name the operation only. (errors.As on the
	// pgx error would name the SQLSTATE; asserting on the text here would be
	// the string comparison AGENTS.md forbids, so the assertion is that an
	// error exists and that it is not ErrDisabled.)
	if errors.Is(err, ErrDisabled) {
		t.Errorf("the missing-user push answered ErrDisabled: %v", err)
	}
}

// TestSyncRecordViewsCarryTheWholeBlob pins the payload contract at the read:
// what the pull returns is the WHOLE stored blob, byte-for-byte what the push
// wrote — the store does not slice, re-frame or re-encode anything (0007
// section 10: the nonce is the leading 12 bytes of the blob and there is no
// separate column).
func TestSyncRecordViewsCarryTheWholeBlob(t *testing.T) {
	pg := openLivePG(t)
	ctx := t.Context()
	const user = "sync-blob"
	syncTestUser(t, pg, ctx, user)

	// A blob with the nonce-shaped prefix and non-ASCII bytes throughout, so a
	// re-encoding anywhere in the round trip would be visible.
	blob := make([]byte, 40)
	for i := range blob {
		blob[i] = byte(i * 7)
	}
	if _, err := pg.UpsertSyncRecords(ctx, user, []SyncRecordIn{{RecordID: "r1", Payload: blob}}); err != nil {
		t.Fatalf("the push returned an error: %v", err)
	}

	pulled, _, _, err := pg.SyncRecordsAfter(ctx, user, 0, 1<<20)
	if err != nil {
		t.Fatalf("the pull returned an error: %v", err)
	}
	if len(pulled) != 1 {
		t.Fatalf("the pull returned %d records, want 1", len(pulled))
	}
	if len(pulled[0].Payload) != len(blob) {
		t.Fatalf("the pulled payload is %d bytes, want %d: the store re-framed the blob",
			len(pulled[0].Payload), len(blob))
	}
	for i := range blob {
		if pulled[0].Payload[i] != blob[i] {
			t.Fatalf("the pulled payload differs from the pushed blob at byte %d", i)
		}
	}
	// And the manifest's size agrees with the blob's length — length(payload)
	// is taken by the database, so the two cannot disagree.
	manifest, err := pg.SyncRecordManifest(ctx, user)
	if err != nil {
		t.Fatalf("the manifest returned an error: %v", err)
	}
	if len(manifest) != 1 || manifest[0].Size != int64(len(blob)) {
		t.Errorf("the manifest row = %+v, want one row of size %d", manifest, len(blob))
	}
	if !manifest[0].UpdatedAt.After(time.Time{}) {
		t.Error("the manifest row carries a zero UpdatedAt")
	}
}
