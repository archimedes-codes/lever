// The snapshot store's unit tests, mirroring store_sync_snapshots.go the way
// store_sync_test.go mirrors store_sync.go. They need no database; the ones
// that do live in store_sync_snapshots_integration_test.go behind the
// `integration` build tag.
//
// WHY THESE ARE TEXT, SHAPE AND PURE-FUNCTION ASSERTIONS: internal/store has
// ZERO fakes — there is no fake pool and no interface to stand in for one — so
// what a unit test here can pin is the statement text, the method shapes, the
// digest arithmetic and the timestamp rendering. Whether a REPEATABLE READ
// transaction really copies one consistent corpus, and whether a replaced
// snapshot really answers 404, are provable only against a real server.
//
// IT DOES NOT IMPORT internal/auth or internal/sync, and must not: internal/store
// imports nothing of ours except internal/config (ARCHITECTURE.md's dependency
// rule), and a test file here that named a sync symbol would create the very
// import edge the production code is forbidden to have.

package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestCanonicalSnapshotTimestampPinsTheWireRendering pins the exact timestamp
// string the digest is defined over and the wire emits as updated_at: UTC
// RFC3339 with exactly six fractional digits and a Z suffix.
func TestCanonicalSnapshotTimestampPinsTheWireRendering(t *testing.T) {
	cases := []struct {
		name string
		in   time.Time
		want string
	}{
		{
			name: "UTC with no fractional part",
			in:   time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC),
			want: "2026-12-14T09:30:00.000000Z",
		},
		{
			name: "UTC with microseconds",
			in:   time.Date(2026, 12, 14, 9, 30, 0, 123456000, time.UTC),
			want: "2026-12-14T09:30:00.123456Z",
		},
		{
			name: "a non-UTC offset is converted to UTC and still ends in Z",
			in:   time.Date(2026, 12, 14, 11, 30, 0, 0, time.FixedZone("X", 2*60*60)),
			want: "2026-12-14T09:30:00.000000Z",
		},
		{
			name: "nanoseconds are truncated to six fractional digits",
			in:   time.Date(2026, 12, 14, 9, 30, 0, 123456789, time.UTC),
			want: "2026-12-14T09:30:00.123456Z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := canonicalSnapshotTimestamp(tc.in); got != tc.want {
				t.Errorf("canonicalSnapshotTimestamp(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestFoldSyncSnapshotDigestMatchesTheHandComputedStream pins the digest
// arithmetic byte for byte: for each record in ordinal order, u32be(len(record_id))
// || record_id UTF-8 || u64be(len(payload)) || raw payload bytes || i64be(version)
// || u32be(len(canonical_timestamp)) || canonical_timestamp UTF-8. The expected
// digest is computed by hand in the test, independently of the production
// folding code, so a field-order or endianness slip fails here.
func TestFoldSyncSnapshotDigestMatchesTheHandComputedStream(t *testing.T) {
	record := SyncSnapshotRecord{
		Ordinal:   1,
		RecordID:  "rec-1",
		Payload:   []byte{0xde, 0xad, 0xbe, 0xef},
		Version:   42,
		UpdatedAt: time.Date(2026, 12, 14, 9, 30, 0, 123456000, time.UTC),
	}

	// Hand-computed stream, written out field by field rather than by calling
	// foldSyncSnapshotDigest, so the two cannot share a bug.
	h := sha256.New()
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[:4], uint32(len("rec-1")))
	h.Write(buf[:4])
	h.Write([]byte("rec-1"))
	binary.BigEndian.PutUint64(buf[:8], uint64(4))
	h.Write(buf[:8])
	h.Write([]byte{0xde, 0xad, 0xbe, 0xef})
	binary.BigEndian.PutUint64(buf[:8], uint64(42))
	h.Write(buf[:8])
	ts := "2026-12-14T09:30:00.123456Z"
	binary.BigEndian.PutUint32(buf[:4], uint32(len(ts)))
	h.Write(buf[:4])
	h.Write([]byte(ts))
	want := h.Sum(nil)

	got := sha256.New()
	foldSyncSnapshotDigest(got, record)
	if !reflect.DeepEqual(got.Sum(nil), want) {
		t.Errorf("foldSyncSnapshotDigest produced %x, want the hand-computed %x",
			got.Sum(nil), want)
	}

	// A second record must extend the stream, not replace it: the digest is over
	// the ordinal-ordered concatenation of ALL records.
	second := SyncSnapshotRecord{
		Ordinal:   2,
		RecordID:  "rec-2",
		Payload:   []byte{0x01},
		Version:   43,
		UpdatedAt: time.Date(2026, 12, 14, 9, 31, 0, 0, time.UTC),
	}
	both := sha256.New()
	foldSyncSnapshotDigest(both, record)
	foldSyncSnapshotDigest(both, second)
	if reflect.DeepEqual(both.Sum(nil), got.Sum(nil)) {
		t.Error("folding a second record did not change the digest: the stream must be cumulative")
	}
}

// TestNewSyncSnapshotIDProducesOpaqueDistinctIds pins the snapshot id
// generator: 32 hex characters (16 random bytes), and two draws differ.
func TestNewSyncSnapshotIDProducesOpaqueDistinctIds(t *testing.T) {
	first, err := newSyncSnapshotID()
	if err != nil {
		t.Fatalf("newSyncSnapshotID() returned an error: %v", err)
	}
	second, err := newSyncSnapshotID()
	if err != nil {
		t.Fatalf("newSyncSnapshotID() returned an error: %v", err)
	}
	if len(first) != 32 {
		t.Errorf("snapshot id %q is %d characters, want 32 (16 random bytes hex encoded)", first, len(first))
	}
	if first == second {
		t.Errorf("two snapshot ids are equal (%q): the id must be unpredictable and unique", first)
	}
	for _, r := range first {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Errorf("snapshot id %q contains %q, want lowercase hex only", first, r)
		}
	}
}

// TestSnapshotStatementsOwnTheirUser pins the ownership predicate on every
// snapshot statement: $1 is the owner in every statement, and every statement
// names user_id. The snapshot statements are a NEW subject beside the ten the
// sync store already counts, so this pin is the snapshot file's own copy of
// TestSyncStatementsOwnTheirUser — it enumerates THIS file's statements rather
// than the record and vault ones.
func TestSnapshotStatementsOwnTheirUser(t *testing.T) {
	statements := map[string]string{
		"selectSyncSnapshotBaseVersionSQL":   selectSyncSnapshotBaseVersionSQL,
		"copySyncSnapshotRecordsSQL":         copySyncSnapshotRecordsSQL,
		"assertSyncSnapshotHighWaterSQL":     assertSyncSnapshotHighWaterSQL,
		"deleteSyncSnapshotRecordsSQL":       deleteSyncSnapshotRecordsSQL,
		"deleteSyncSnapshotMetaSQL":          deleteSyncSnapshotMetaSQL,
		"insertSyncSnapshotRecordsSQL":       insertSyncSnapshotRecordsSQL,
		"insertSyncSnapshotMetaSQL":          insertSyncSnapshotMetaSQL,
		"insertSyncSnapshotMetaReturningSQL": insertSyncSnapshotMetaReturningSQL,
		"selectSyncSnapshotMetaSQL":          selectSyncSnapshotMetaSQL,
		"selectSyncSnapshotRecordsSQL":       selectSyncSnapshotRecordsSQL,
		"syncSnapshotRecordsRemainSQL":       syncSnapshotRecordsRemainSQL,
	}
	for name, sql := range statements {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(sql, "$1") {
				t.Errorf("%s does not bind $1 (the owner):\n%s", name, sql)
			}
			lower := strings.ToLower(sql)
			if !strings.Contains(lower, "user_id") {
				t.Errorf("%s never names user_id: the ownership predicate is missing:\n%s", name, sql)
			}
		})
	}
}

// TestInsertSnapshotRecordsBindsTheOwnerInTheSourcePredicate strengthens the
// ownership pin for insertSyncSnapshotRecordsSQL beyond "user_id occurs
// somewhere": the statement must bind the owner as the WRITE KEY in the column
// list ($1) AND as the SOURCE-ROW PREDICATE in the WHERE clause ($3), and the
// CreateSyncSnapshot call must pass the owner id in BOTH positions. A statement
// that bound the owner only in the column list would copy another tenant's
// rows into this owner's snapshot; a call that passed the owner in only one
// position would bind a different value to the predicate. Both halves are
// pinned here so the two cannot drift apart.
func TestInsertSnapshotRecordsBindsTheOwnerInTheSourcePredicate(t *testing.T) {
	sql := insertSyncSnapshotRecordsSQL
	for _, want := range []string{
		// The write key: user_id is the first column and $1 is its value.
		"(user_id, snapshot_id, ordinal, record_id, payload, version, updated_at)",
		"SELECT $1, $2,",
		// The source-row ownership predicate: user_id = $3 leads the WHERE.
		"WHERE user_id = $3",
		// The high-water predicate the streaming pass guarded in Go.
		"AND version <= $4",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("insertSyncSnapshotRecordsSQL is missing %q:\n%s", want, sql)
		}
	}

	// The call site must bind the owner id in BOTH the write key ($1) and the
	// source predicate ($3) positions, with the snapshot id at $2 and the base
	// version at $4. This is read from the REAL source file, so a call-site
	// change that swaps a parameter fails here rather than at runtime.
	src := storeSyncSnapshotsSourceText(t)
	call := "insertSyncSnapshotRecordsSQL, userID, snapshotID, userID, baseVersion"
	if !strings.Contains(src, call) {
		t.Errorf("CreateSyncSnapshot must call insertSyncSnapshotRecordsSQL with the owner id in both "+
			"the write-key ($1) and source-predicate ($3) positions; want the call %q in store_sync_snapshots.go",
			call)
	}
}

// TestSnapshotPageIsKeysetAndNeverOffset pins the page read's shape: keyset on
// the ordinal, never OFFSET. The word appears nowhere in this file's source —
// an acceptance criterion greps the sync store's source for it — and the
// statement itself must carry the strict-greater predicate, the order and the
// limit.
func TestSnapshotPageIsKeysetAndNeverOffset(t *testing.T) {
	src := storeSyncSnapshotsSourceText(t)
	if strings.Contains(strings.ToLower(src), "offset") {
		t.Error("store_sync_snapshots.go mentions OFFSET somewhere: the snapshot page is keyset-only " +
			"and the word must appear nowhere in the sync store's source")
	}

	sql := selectSyncSnapshotRecordsSQL
	for _, want := range []string{
		"user_id = $1",
		"snapshot_id = $2",
		"ordinal > $3",
		"ORDER BY ordinal",
		"LIMIT $4",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("selectSyncSnapshotRecordsSQL is missing %q:\n%s", want, sql)
		}
	}
}

// TestSnapshotCopyAbortsOnVersionPastBase pins the high-water guard's SQL
// half: the copy reads only rows at or below the base version, so a visible row
// past it can only appear if the view and the counter disagreed — the Go copy
// aborts on that rather than silently omitting it. The UNFILTERED ASSERTION
// (assertSyncSnapshotHighWaterSQL) is what makes the guard reachable: it reads
// the owner's first row ABOVE the base with no upper-bound filter, so a
// disagreement is seen and refused instead of filtered away.
func TestSnapshotCopyAbortsOnVersionPastBase(t *testing.T) {
	sql := copySyncSnapshotRecordsSQL
	for _, want := range []string{
		"user_id = $1",
		"version <= $2",
		"ORDER BY version, record_id",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("copySyncSnapshotRecordsSQL is missing %q:\n%s", want, sql)
		}
	}

	// The unfiltered assertion must read rows ABOVE the base with NO upper
	// bound: a `version <= $2`-filtered assertion could never see the row the
	// guard exists to catch.
	assert := assertSyncSnapshotHighWaterSQL
	for _, want := range []string{
		"user_id = $1",
		"version > $2",
		"LIMIT 1",
	} {
		if !strings.Contains(assert, want) {
			t.Errorf("assertSyncSnapshotHighWaterSQL is missing %q:\n%s", want, assert)
		}
	}
	if strings.Contains(assert, "version <=") {
		t.Errorf("assertSyncSnapshotHighWaterSQL carries an upper-bound filter: the assertion must be "+
			"unfiltered so the high-water guard is reachable:\n%s", assert)
	}
}

// TestSnapshotStatementsCarryNoLockingClauses pins the no-lock rule on the
// snapshot statements: no FOR UPDATE, FOR SHARE, SKIP LOCKED or SERIALIZABLE in
// any statement text. The one transaction is pgx's BeginTx with
// pgx.TxOptions, never hand-written SQL.
func TestSnapshotStatementsCarryNoLockingClauses(t *testing.T) {
	for name, sql := range map[string]string{
		"selectSyncSnapshotBaseVersionSQL":   selectSyncSnapshotBaseVersionSQL,
		"copySyncSnapshotRecordsSQL":         copySyncSnapshotRecordsSQL,
		"assertSyncSnapshotHighWaterSQL":     assertSyncSnapshotHighWaterSQL,
		"deleteSyncSnapshotRecordsSQL":       deleteSyncSnapshotRecordsSQL,
		"deleteSyncSnapshotMetaSQL":          deleteSyncSnapshotMetaSQL,
		"insertSyncSnapshotRecordsSQL":       insertSyncSnapshotRecordsSQL,
		"insertSyncSnapshotMetaSQL":          insertSyncSnapshotMetaSQL,
		"insertSyncSnapshotMetaReturningSQL": insertSyncSnapshotMetaReturningSQL,
		"selectSyncSnapshotMetaSQL":          selectSyncSnapshotMetaSQL,
		"selectSyncSnapshotRecordsSQL":       selectSyncSnapshotRecordsSQL,
		"syncSnapshotRecordsRemainSQL":       syncSnapshotRecordsRemainSQL,
	} {
		upper := strings.ToUpper(sql)
		for _, unwanted := range []string{"FOR UPDATE", "FOR SHARE", "SKIP LOCKED", "SERIALIZABLE", "BEGIN", "COMMIT", "ROLLBACK"} {
			if strings.Contains(upper, unwanted) {
				t.Errorf("%s contains %q: the transaction is pgx's BeginTx, never hand-written SQL\n%s",
					name, unwanted, sql)
			}
		}
	}
}

// TestSnapshotMethodsAreAbsentFromTheStoreInterface pins why the snapshot
// methods live on *PG and not on Store: Disabled gains no stub, so "the server
// boots with no Postgres" holds by construction rather than by an ErrDisabled
// return someone could forget to write — the precedent
// TestSyncStorageStatIsAbsentFromTheStoreInterface sets.
func TestSnapshotMethodsAreAbsentFromTheStoreInterface(t *testing.T) {
	storeIface := reflect.TypeOf((*Store)(nil)).Elem()
	for _, method := range []string{"CreateSyncSnapshot", "ReadSyncSnapshotPage"} {
		if _, ok := storeIface.MethodByName(method); ok {
			t.Errorf("Store has a %s method; the snapshot methods belong on *PG so Disabled gains "+
				"no stub and store.Store stays the four methods it has been since 0002", method)
		}
	}

	pgType := reflect.TypeOf((*PG)(nil))
	for _, method := range []string{"CreateSyncSnapshot", "ReadSyncSnapshotPage"} {
		if _, ok := pgType.MethodByName(method); !ok {
			t.Errorf("*PG has no %s method: the snapshot store must expose it on *PG", method)
		}
	}
}

// TestSnapshotMethodShapesArePinned pins the two methods' signatures against
// ordinary function literals, on TestSyncStorageStatShapeIsPinned's pattern: a
// method value's type does NOT carry the receiver, so the literal is a plain
// function of (ctx, …), and a change to either side reads as a diff.
func TestSnapshotMethodShapesArePinned(t *testing.T) {
	var p PG

	create := reflect.TypeOf(p.CreateSyncSnapshot)
	if want := reflect.TypeOf(func(context.Context, string) (SyncSnapshotMeta, error) {
		return SyncSnapshotMeta{}, nil
	}); create != want {
		t.Errorf("(*PG).CreateSyncSnapshot has type %v, want %v", create, want)
	}

	page := reflect.TypeOf(p.ReadSyncSnapshotPage)
	if want := reflect.TypeOf(func(context.Context, string, string, int64) (SyncSnapshotPage, error) {
		return SyncSnapshotPage{}, nil
	}); page != want {
		t.Errorf("(*PG).ReadSyncSnapshotPage has type %v, want %v", page, want)
	}
}

// TestSnapshotPageReadUsesOneRepeatableReadView pins the page read's
// consistency half: metadata and records are read in ONE pgx.RepeatableRead
// transaction, never the pool's default read-committed Begin, so a snapshot
// replacement between the two statements cannot tear the page. The pin reads
// the REAL source file and extracts ONLY the ReadSyncSnapshotPage method body:
// CreateSyncSnapshot also uses pgx.RepeatableRead, so a file-wide search could
// be satisfied by the create method even when the page method regresses to
// read-committed. The page method must begin with
// pgx.TxOptions{IsoLevel: pgx.RepeatableRead} and must not fall back to the
// pool's default Begin anywhere in its body.
func TestSnapshotPageReadUsesOneRepeatableReadView(t *testing.T) {
	src := storeSyncSnapshotsSourceText(t)
	pageBody, ok := funcBody(src, "func (p *PG) readSyncSnapshotPage(")
	if !ok {
		t.Fatal("store_sync_snapshots.go no longer declares the internal page-read implementation")
	}
	if !strings.Contains(pageBody, "p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})") {
		t.Error("the page read must begin one pgx.RepeatableRead transaction for metadata AND " +
			"records, so both statements see one consistent MVCC view")
	}
	if strings.Contains(pageBody, "p.pool.Begin(ctx)") {
		t.Error("the page read still uses the pool's default read-committed Begin: metadata and " +
			"records could see different snapshot replacements")
	}
	beginAt := strings.Index(pageBody, "p.pool.BeginTx(")
	if beginAt < 0 {
		t.Fatal("the page read does not begin a transaction")
	}
	optionsAt := strings.Index(pageBody[beginAt:], "pgx.TxOptions{IsoLevel: pgx.RepeatableRead}")
	if optionsAt < 0 {
		t.Error("the page read's BeginTx does not explicitly select pgx.RepeatableRead")
	}
}

// TestSnapshotPageTreatsTheOverFetchRowAsASignal pins the row cap: the records
// query asks for maxSyncSnapshotPageRows+1 rows, and the read loop must stop at
// maxSyncSnapshotPageRows RETURNED rows, treating the (cap+1)-th row as the
// has_more signal rather than appending it. The loop guard is read from the
// REAL source file so a regression that appends the over-fetch row fails here.
func TestSnapshotPageTreatsTheOverFetchRowAsASignal(t *testing.T) {
	src := storeSyncSnapshotsSourceText(t)
	pageStart := strings.Index(src, "func (p *PG) ReadSyncSnapshotPage")
	if pageStart < 0 {
		t.Fatal("store_sync_snapshots.go no longer declares ReadSyncSnapshotPage")
	}
	pageBody := src[pageStart:]
	if !strings.Contains(pageBody, "if len(records) == maxSyncSnapshotPageRows {") {
		t.Error("ReadSyncSnapshotPage must stop at maxSyncSnapshotPageRows returned rows and treat the " +
			"over-fetch row as the has_more signal, not append it")
	}
	if !strings.Contains(pageBody, "maxSyncSnapshotPageRows+1") {
		t.Error("ReadSyncSnapshotPage must over-fetch exactly one row (maxSyncSnapshotPageRows+1) to " +
			"derive has_more from the query")
	}
}

// storeSyncSnapshotsFile is the production file the source assertions are
// about, on store_sync_test.go's readSyncSubjectFile pattern.
const storeSyncSnapshotsFile = "store_sync_snapshots.go"

// storeSyncSnapshotsSourceText reads store_sync_snapshots.go, the snapshot
// store's file, so the source pins read the REAL file rather than a copy that
// could drift.
func storeSyncSnapshotsSourceText(t *testing.T) string {
	t.Helper()
	return readSyncSubjectFile(t, storeSyncSnapshotsFile)
}
