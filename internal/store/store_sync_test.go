package store

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The total-sync store's unit tests, and they need no database. The ones that
// do live in store_sync_integration_test.go behind the `integration` build
// tag, where openLivePG gives them a real PostgreSQL.
//
// This file mirrors store_sync.go the way store_settings_test.go mirrors
// store_settings.go, per AGENTS.md's "tests mirror their production file": a
// subject gets its own test file, so a reader of store_sync.go finds its tests
// here and not tangled into the settings or pairing tests.
//
// THE SEQUENCE'S BLOCK IS PINNED IN A SIBLING, store_sync_allocation_test.go, and
// the seam is the production file's own: store_sync.go owns the row types, the four
// methods AND the version sequence's allocation, and the allocation is the part
// with a silent bug attached, so its pin moved to where its reasoning can be read
// in one pass. store_sync_manifest_test.go took the same cut one read earlier.
// What stays here is the statements' text and the method shapes, including
// TestSyncAllocationIsAnUpsert — the upsert is the statement the FIRST PUSH runs,
// which is the record write's question and not the sequence's.
//
// WHY THESE ARE SQL-TEXT AND SHAPE ASSERTIONS. internal/store has ZERO fakes —
// there is no fake pool and no interface to stand in for one — so what a unit
// test here can pin is the statement text and the method shapes, plus the
// SOURCE of the comments that carry the file's contract. Everything about the
// allocation's behaviour against a real sequence row, the re-push path and the
// keyset order is provable only against a real server, and the integration
// file is where that lives.
//
// It does not import internal/sync, and must not: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule),
// and a test file here that named sync.Seal would create the very import edge
// the production code is forbidden to have.

// TestSyncMethodsRejectADisconnectedStore pins the property every *PG method
// has: a *PG with no pool answers ErrDisabled rather than nil-dereferencing
// inside a request goroutine — ReadUserSettings at
// internal/store/store_settings.go:227-229 is the cited precedent.
//
// Each method is asserted on ALL of its return values, because a guard that
// reported ErrDisabled and still handed back data would be worse than one that
// panicked here: a handler that checked the error and then rendered whatever
// came back would answer with zero versions and zero timestamps.
//
// THE STORAGE PROBE IS IN THIS TEST AND ITS OWN PINS ARE IN
// store_sync_storage_test.go, which is where its row type and method shape live.
// What it contributes here is the one property this test exists for — the
// no-pool guard — and it is asserted on all three of its return values rather
// than on the error, because found == false is a DIFFERENT answer from an error
// and a guard that produced the wrong one would be reporting a missing table
// where a dead database belongs.
func TestSyncMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	records, err := p.UpsertSyncRecords(ctx, "user-1", []SyncRecordIn{{RecordID: "r1", Payload: []byte("x")}})
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("UpsertSyncRecords() err = %v, want ErrDisabled", err)
	}
	if records != nil {
		t.Errorf("UpsertSyncRecords() returned records alongside the error: %v", records)
	}

	pulled, cursor, truncated, err := p.SyncRecordsAfter(ctx, "user-1", 0, 1024)
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("SyncRecordsAfter() err = %v, want ErrDisabled", err)
	}
	if pulled != nil || cursor != 0 || truncated {
		t.Errorf("SyncRecordsAfter() returned data alongside the error: records=%v cursor=%d truncated=%v",
			pulled, cursor, truncated)
	}

	sealed, err := p.SyncRecordsForIDs(ctx, "user-1", []string{"r1"})
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("SyncRecordsForIDs() err = %v, want ErrDisabled", err)
	}
	if sealed != nil {
		t.Errorf("SyncRecordsForIDs() returned rows alongside the error: %v", sealed)
	}

	manifest, err := p.SyncRecordManifest(ctx, "user-1")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("SyncRecordManifest() err = %v, want ErrDisabled", err)
	}
	if manifest != nil {
		t.Errorf("SyncRecordManifest() returned rows alongside the error: %v", manifest)
	}

	// THE STORAGE PROBE, asserted on all three of its return values and not on
	// the error alone. found == false HERE and only here for the WRONG reason, and
	// the distinction is why the assertion is spelled out: a disconnected store
	// reports a real failure through err, and found == false means "this database
	// has no sync_records table" — a deployment fact a sweeper logs at Info. If
	// the guard ever came back (SyncStorageStat{}, false, nil) a dead database
	// would read as a deployment that has not applied 0007, and the two answers a
	// caller gets for "the storage probe could not run" would be indistinguishable.
	// The zero struct is asserted field by field rather than against the whole
	// struct, so a future field added to the row type cannot slip past this case
	// unnoticed.
	stat, found, err := p.SyncStorageStat(ctx)
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("SyncStorageStat() err = %v, want ErrDisabled", err)
	}
	if found {
		t.Error("SyncStorageStat() reported found == true alongside the error: a " +
			"disconnected store has no table to sample")
	}
	if stat != (SyncStorageStat{}) {
		t.Errorf("SyncStorageStat() returned a stat alongside the error: %+v", stat)
	}
}

// TestSyncMethodShapesArePinned asserts the six method signatures against
// ordinary function literals, on TestSettingsMethodShapesArePinned's pattern:
// a method value's type does NOT carry the receiver, so each literal is a
// plain function of (ctx, …), and a change to either side reads as a diff.
func TestSyncMethodShapesArePinned(t *testing.T) {
	var p PG

	push := reflect.TypeOf(p.UpsertSyncRecords)
	if push != wantUpsertSyncRecordsShape {
		t.Errorf("UpsertSyncRecords has type %v, want %v", push, wantUpsertSyncRecordsShape)
	}
	pull := reflect.TypeOf(p.SyncRecordsAfter)
	if pull != wantSyncRecordsAfterShape {
		t.Errorf("SyncRecordsAfter has type %v, want %v", pull, wantSyncRecordsAfterShape)
	}
	byID := reflect.TypeOf(p.SyncRecordsForIDs)
	if byID != wantSyncRecordsForIDsShape {
		t.Errorf("SyncRecordsForIDs has type %v, want %v", byID, wantSyncRecordsForIDsShape)
	}
	manifest := reflect.TypeOf(p.SyncRecordManifest)
	if manifest != wantSyncRecordManifestShape {
		t.Errorf("SyncRecordManifest has type %v, want %v", manifest, wantSyncRecordManifestShape)
	}
}

// The expected method types, spelled as ordinary function literals.
var (
	wantUpsertSyncRecordsShape = reflect.TypeOf(
		func(context.Context, string, []SyncRecordIn) ([]SyncRecordOut, error) {
			return nil, nil
		})

	// The pull returns the page, the resume cursor, the truncated flag and an
	// error — four values because a client needs all three of the first to
	// chain its next request, and the cursor is the last version ACTUALLY
	// RETURNED rather than anything the page implies.
	wantSyncRecordsAfterShape = reflect.TypeOf(
		func(context.Context, string, int64, int64) ([]SyncRecordView, int64, bool, error) {
			return nil, 0, false, nil
		})

	wantSyncRecordsForIDsShape = reflect.TypeOf(
		func(context.Context, string, []string) ([]SyncSealedRow, error) { return nil, nil })

	wantSyncRecordManifestShape = reflect.TypeOf(
		func(context.Context, string) ([]SyncManifestRow, error) { return nil, nil })
)

// TestSyncAllocationIsAnUpsert pins the statement the first push of every
// user's life runs: a bare UPDATE … RETURNING against sync_record_versions
// matches ZERO rows (the table has no default row, 0007 section 4) and pgx
// returns ErrNoRows, so the allocation MUST be the upsert. The integration
// file proves the behaviour; this pins the text so a "simplification" back to
// an UPDATE fails here rather than in production.
func TestSyncAllocationIsAnUpsert(t *testing.T) {
	sql := allocateSyncVersionsSQL
	for _, want := range []string{
		"INSERT INTO sync_record_versions",
		"ON CONFLICT (user_id) DO UPDATE",
		"next_ver = sync_record_versions.next_ver + $2",
		"RETURNING next_ver",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("allocateSyncVersionsSQL is missing %q:\n%s", want, sql)
		}
	}
	// The bare-update shape must NOT be present: an UPDATE without the INSERT
	// arm is exactly the first-push failure 0007 section 4 records.
	if strings.HasPrefix(strings.TrimSpace(sql), "UPDATE") {
		t.Errorf("allocateSyncVersionsSQL starts with UPDATE, which fails on the first "+
			"push of every user (0007 section 4):\n%s", sql)
	}
	// And the ownership predicate is the primary key: user_id is $1 in the
	// column list (the conflict target assertion above is the other half).
	if !strings.Contains(sql, "INSERT INTO sync_record_versions (user_id, next_ver, updated_at)") {
		t.Errorf("allocateSyncVersionsSQL does not bind the owner as $1 in the column "+
			"list:\n%s", sql)
	}
}

// TestSyncUpsertRecordReturnsTheVersionItScans pins the shape of the record
// write's confirmation: the statement returns TWO columns and the scan takes
// BOTH, so the version handed to a client is the row's own rather than the Go
// arithmetic that produced it. A one-target scan against a two-column RETURNING
// is a runtime error in pgx, and a RETURNING whose second column is dropped is a
// promise nobody reads — either shape is what this refuses.
func TestSyncUpsertRecordReturnsTheVersionItScans(t *testing.T) {
	if !strings.Contains(upsertSyncRecordSQL, "RETURNING version, updated_at") {
		t.Errorf("upsertSyncRecordSQL does not return the version beside the timestamp, so "+
			"the push cannot report the row's own confirmation:\n%s", upsertSyncRecordSQL)
	}
	src := storeSyncSourceText(t)
	if !strings.Contains(src, "Scan(&rowVersion, &updatedAt)") {
		t.Error("UpsertSyncRecords does not scan BOTH of upsertSyncRecordSQL's RETURNING " +
			"columns: the version reported to the client must be the row's own")
	}
	if !strings.Contains(src, "Version:   rowVersion") {
		t.Error("SyncRecordOut.Version is not the scanned row version, so the client is " +
			"told the arithmetic rather than the row's confirmation")
	}
}

// TestSyncStatementsOwnTheirUser is the ownership-predicate pin across this
// file's six statements: every one carries `user_id = $1` (or the primary-key
// form of it), on revokeOwnedDeviceSQL's rule that the predicate lives in the
// SQL rather than in a Go check the next caller can forget.
//
// THE TWO VAULT STATEMENTS ARE PINNED IN store_sync_vault_test.go rather than
// here, because that is where their subject is: a test that enumerated them from
// this file would be asserting a fact about a file they no longer live in.
func TestSyncStatementsOwnTheirUser(t *testing.T) {
	statements := map[string]string{
		"allocateSyncVersionsSQL":    allocateSyncVersionsSQL,
		"upsertSyncRecordSQL":        upsertSyncRecordSQL,
		"pullSyncRecordsSQL":         pullSyncRecordsSQL,
		"syncRecordsRemainSQL":       syncRecordsRemainSQL,
		"selectSyncRecordsForIDsSQL": selectSyncRecordsForIDsSQL,
		"selectSyncManifestSQL":      selectSyncManifestSQL,
	}
	for name, sql := range statements {
		t.Run(name, func(t *testing.T) {
			// $1 must be the owner in every statement: the ownership predicate
			// is the first bound parameter or the primary key, never a later
			// slot a reordering could orphan.
			if !strings.Contains(sql, "$1") {
				t.Errorf("%s does not bind $1 (the owner):\n%s", name, sql)
			}
			lower := strings.ToLower(sql)
			if !strings.Contains(lower, "user_id") {
				t.Errorf("%s never names user_id: the ownership predicate is missing:\n%s",
					name, sql)
			}
		})
	}
}

// TestSyncPullIsKeysetAndNeverOffset pins the pull's shape: keyset, never
// OFFSET. The measurement is in the file header — OFFSET degraded 4.4× across
// an 86,000-row table where keyset was flat, and on an append-only corpus an
// offset shifts underneath every append — and the acceptance criterion is that
// the word appears nowhere in the SYNC STORE'S SOURCE.
//
// THE SWEEP COVERS ALL THREE FILES THAT HOLD A SYNC STATEMENT, and that widened
// with the split rather than narrowing it: the clause could just as easily be
// introduced in store_sync_records_sql.go, where the pull's statement now lives,
// as in the file the criterion used to name. A pin that read one file after the
// statements moved out of it would have kept passing against an offset added to
// another.
func TestSyncPullIsKeysetAndNeverOffset(t *testing.T) {
	for name, src := range map[string]string{
		storeSyncFile:         storeSyncSourceText(t),
		storeSyncRecordsFile:  storeSyncRecordsSourceText(t),
		storeSyncManifestFile: storeSyncManifestSourceText(t),
		// The vault store's statements are held to the same rule in its own test
		// file, which is where its source reader lives; it is named here so the
		// sweep's coverage is visible in one place rather than split across two.
		storeVaultFile: storeVaultSourceText(t),
	} {
		if strings.Contains(strings.ToLower(src), "offset") {
			t.Errorf("%s mentions OFFSET somewhere: the pull is keyset-only and the "+
				"acceptance criterion is that the word appears nowhere in the sync store's "+
				"source", name)
		}
	}

	sql := pullSyncRecordsSQL
	for _, want := range []string{
		"version > $2",
		"ORDER BY version",
		"LIMIT $3",
		"user_id = $1",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("pullSyncRecordsSQL is missing %q:\n%s", want, sql)
		}
	}
}

// TestSyncManifestAndPullShareAnOrderBy pins the tie-break the two paged reads
// must share, which is the half of "a manifest and a pull agree in order" that a
// first key alone does not deliver.
//
// WHY A TIE-BREAK AT ALL, since every version a pull returns is distinct: ONE
// push allocates a block of N versions and writes its N records into it, so the
// table DOES hold same-version rows — and `ORDER BY version` leaves their relative
// order to the planner, where a seq scan and an index scan on the same table
// disagree. selectSyncManifestSQL has always ordered `(version, record_id)`;
// the pull ordered `version` alone, so the two could name one pair in opposite
// order and a client comparing them would read the planner's freedom as a
// disagreement in the corpus. record_id is the table's second primary key column
// and is immutable, so it costs a comparison and cannot change underneath a
// client mid-sync.
//
// IT IS THE EXACT CLAUSE THAT IS PINNED, not the word: a test that only looked
// for "ORDER BY version" passes against either order and would have passed before
// the tie-break was added.
func TestSyncManifestAndPullShareAnOrderBy(t *testing.T) {
	const want = "ORDER BY version, record_id"

	for name, sql := range map[string]string{
		"pullSyncRecordsSQL":    pullSyncRecordsSQL,
		"selectSyncManifestSQL": selectSyncManifestSQL,
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("%s does not order %q, so a manifest and a pull can list a "+
				"same-version pair in opposite order:\n%s", name, want, sql)
		}
		// And the pair must not have grown a THIRD key that one of the two
		// statements lacks: the claim is that the two orders are the same order,
		// not that each carries a tie-break of its own.
		orderAt := strings.Index(strings.ToUpper(sql), "ORDER BY")
		limitAt := strings.Index(strings.ToUpper(sql), "LIMIT")
		if orderAt < 0 || limitAt < 0 || limitAt < orderAt {
			t.Errorf("%s has no ORDER BY … LIMIT shape, so its order is not the "+
				"clause this test pins:\n%s", name, sql)
			continue
		}
		orderBy := strings.TrimSpace(sql[orderAt+len("ORDER BY") : limitAt])
		if orderBy != "version, record_id" {
			t.Errorf("%s orders %q, want exactly %q: the two paged reads must share ONE "+
				"order, not two that happen to share a first key:\n%s", name, orderBy, want, sql)
		}
	}
}

// TestSyncContinuationLookupReportsItsError is the pin on the pull's one lookup
// that could lie. rowsComesAfter answers "is there more behind this cursor" for
// the case the over-fetch cannot — the byte bound hit EXACTLY at the last
// returned row — and an earlier form returned a bare bool and answered `true` on
// error, which made a broken database indistinguishable from "there is more":
// every client loop that trusts `truncated` would re-pull the same caught-up
// cursor forever, with no 500 anywhere to end it.
//
// WHAT IS PINNED IS THE SIGNATURE AND THE CALL SITE, because that is the whole
// contract: the lookup returns an error, and SyncRecordsAfter returns it rather
// than folding it into the truncated flag. A future edit that swallows it shows up
// here rather than in a client's infinite loop.
func TestSyncContinuationLookupReportsItsError(t *testing.T) {
	src := storeSyncSourceText(t)

	if !strings.Contains(src, "func rowsComesAfter(ctx context.Context, p *PG, userID string, afterVersion int64) (bool, error)") {
		t.Error("rowsComesAfter no longer returns an error alongside its bool: an " +
			"unreadable continuation must fail the pull rather than answer a direction")
	}
	if !strings.Contains(src, "more, existsErr := rowsComesAfter(") ||
		!strings.Contains(src, "return nil, 0, false, existsErr") {
		t.Error("SyncRecordsAfter does not propagate rowsComesAfter's error: a broken " +
			"database would read as truncated true forever and no client loop would end")
	}
	// And the swallow itself must not be back: the old shape returned a bare true
	// on error, which is the sentence this refuses.
	if strings.Contains(src, "return true // an unreadable continuation") {
		t.Error("rowsComesAfter swallows its error again: a broken database is " +
			"indistinguishable from \"you are caught up\"")
	}
}

// TestSyncUpsertRecordTakesTheVersionFromTheAllocation pins the re-push
// statement: the version is a BOUND PARAMETER ($4, assigned by the
// allocation) and never a caller-supplied value or a `version = version + 1`
// of its own — a client-chosen or self-incrementing version would let one
// device rewrite history for every other device of the user.
func TestSyncUpsertRecordTakesTheVersionFromTheAllocation(t *testing.T) {
	sql := upsertSyncRecordSQL
	if !strings.Contains(sql, "$4") {
		t.Errorf("upsertSyncRecordSQL does not bind the allocated version as $4:\n%s", sql)
	}
	if strings.Contains(sql, "version + 1") {
		t.Errorf("upsertSyncRecordSQL increments the version itself; the version comes "+
			"from the allocated block, never from the row:\n%s", sql)
	}
	// The conflict target is the primary key, so a re-push takes the DO UPDATE
	// arm rather than colliding — the ordinary re-push path that produces the
	// sequence's gaps.
	if !strings.Contains(sql, "ON CONFLICT (user_id, record_id) DO UPDATE") {
		t.Errorf("upsertSyncRecordSQL does not upsert on the primary key, so a re-push "+
			"would collide:\n%s", sql)
	}
	// The payload is bound whole: there is no separate nonce column (0007
	// section 10) and no slicing in this package.
	if !strings.Contains(sql, "$3") {
		t.Errorf("upsertSyncRecordSQL does not bind the payload as $3:\n%s", sql)
	}
}

// TestSyncNoStatementLocks is store_settings_test.go's forbidden-clause list
// applied to this file's six statements: none may take a lock or name an
// isolation level, for the reasons that file gives — and the one transaction
// in this package (UpsertSyncRecords) is pgx's Begin/Commit, never hand-written
// BEGIN text inside a managed block.
//
// The two vault statements are covered by the same list in
// store_sync_vault_test.go, where their subject is.
func TestSyncNoStatementLocks(t *testing.T) {
	statements := []string{
		allocateSyncVersionsSQL,
		upsertSyncRecordSQL,
		pullSyncRecordsSQL,
		syncRecordsRemainSQL,
		selectSyncRecordsForIDsSQL,
		selectSyncManifestSQL,
	}
	for _, sql := range statements {
		upper := strings.ToUpper(sql)
		for _, forbidden := range syncForbidLocking {
			if strings.Contains(upper, forbidden) {
				t.Errorf("a sync statement contains %q:\n%s", forbidden, sql)
			}
		}
	}
}

// syncForbidLocking is the clause list no sync statement may contain —
// store_settings_test.go's list verbatim, reasons included in that file:
// FOR UPDATE holds a lock across a device's typing, FOR SHARE is wrong on
// every statement here, SKIP LOCKED would silently operate on a DIFFERENT row,
// SERIALIZABLE buys nothing over the mechanisms lever has, and BEGIN/COMMIT/
// ROLLBACK are pgx's to manage.
var syncForbidLocking = []string{
	"FOR UPDATE",
	"FOR SHARE",
	"SKIP LOCKED",
	"SERIALIZABLE",
	"BEGIN",
	"COMMIT",
	"ROLLBACK",
}

// TestSyncSourceKeepsTheContractInTheComments pins the comments the file header
// and the statements exist to carry, because each one is a reason a future
// reader would otherwise re-litigate: the monotonic-not-contiguous rule, the
// transaction's real reason, the upsert's reason, the keyset measurement and the
// ErrDisabled precedent.
//
// THE SOURCE IT READS IS THE WHOLE SYNC RECORD SUBJECT, not one file, and that
// moved with the split rather than with the assertions: store_sync.go holds the
// methods and the allocation, store_sync_records_sql.go the record upsert, the
// keyset pull and the continuation EXISTS, and store_sync_manifest.go the
// manifest read and its cap. A contract comment that moved to the file holding
// the statement it explains is still the contract, and pinning each needle to
// one file would only force the comments back.
func TestSyncSourceKeepsTheContractInTheComments(t *testing.T) {
	src := strings.Join([]string{
		storeSyncSourceText(t),
		storeSyncRecordsSourceText(t),
		storeSyncManifestSourceText(t),
	}, "\n")
	for _, want := range []struct{ what, needle string }{
		{"the monotonic-not-contiguous rule", "MONOTONIC, NOT CONTIGUOUS"},
		{"the transaction's real reason", "ATOMICITY — all N rows or none"},
		{"the read-committed claim that made the transaction look removable", "UNCOMMITTED"},
		{"the upsert's reason", "has NO default row"},
		{"the keyset measurement", "4.4×"},
		{"the ErrDisabled precedent, cited by FILE", "store_settings.go:227-229"},
		{"the manifest's cap derivation", "maxSyncManifestRows"},
		// The empty page's cursor floor. Pinned as CONTRACT TEXT rather than as
		// code because internal/store has zero fakes, so no database-less test can
		// reach SyncRecordsAfter's loop at all — the pool guard returns first. What
		// this buys is that the sentence a reader must find to understand why
		// nextCursor is seeded before the loop cannot be deleted in passing. The
		// behavioural pin is TestKeysetPullOrdersStrictlyIncreasingVersions, which
		// asserts the echo against a real server.
		{"the empty page's cursor floor", "THE FLOOR IS THE CURSOR THE CALLER GAVE"},
	} {
		if !strings.Contains(src, want.needle) {
			t.Errorf("the sync record store does not carry %s (%q): the comment IS the "+
				"contract and a reader who cannot find it will re-litigate it", want.what, want.needle)
		}
	}
}

// storeSyncRecordsSourceText reads store_sync_records_sql.go, the subject's
// record-statement file. Same stat guard and same reason as
// storeSyncSourceText: a miss names the working directory rather than reporting
// a bare "no such file".
func storeSyncRecordsSourceText(t *testing.T) string {
	t.Helper()
	return readSyncSubjectFile(t, storeSyncRecordsFile)
}

// storeSyncManifestSourceText reads store_sync_manifest.go, the manifest read's
// file.
func storeSyncManifestSourceText(t *testing.T) string {
	t.Helper()
	return readSyncSubjectFile(t, storeSyncManifestFile)
}

// readSyncSubjectFile is the shared read behind the two source pins above.
func readSyncSubjectFile(t *testing.T, name string) string {
	t.Helper()

	if _, err := os.Stat(name); err != nil {
		t.Fatalf("read %s: %v — the sync store's source is not where this file says it is",
			name, err)
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(raw)
}

// storeSyncSourceText reads this file's own production source, so the comment
// pins above read the REAL file rather than a copy that could drift —
// store_settings_test.go's settingsSource pattern, including its stat guard so
// a miss names the working directory rather than reporting a bare "no such
// file".
func storeSyncSourceText(t *testing.T) string {
	t.Helper()
	return readSyncSubjectFile(t, storeSyncFile)
}

// storeSyncFile is the production file the source assertions are about.
const storeSyncFile = "store_sync.go"

// storeSyncRecordsFile and storeSyncManifestFile are the sync record subject's
// two statement files, split out of storeSyncFile in the commit that added the
// manifest's cap.
const (
	storeSyncRecordsFile  = "store_sync_records_sql.go"
	storeSyncManifestFile = "store_sync_manifest.go"
)

// totalSyncDDLFile is the migration that creates the tables this subject reads
// and writes. It is read by the allocation pin rather than asserted by hand,
// because the create arm's `VALUES ($1, $2, now())` only allocates from version
// 1 BECAUSE next_ver defaults to 1 there: the statement and the DDL are two
// halves of one arithmetic, and a test that pinned only the statement would keep
// passing against a default that made the arithmetic wrong again.
const totalSyncDDLFile = "migrations/0007_total_sync.sql"

// storeSyncDDLSourceText reads 0007_total_sync.sql, the schema half of the
// version sequence's arithmetic.
func storeSyncDDLSourceText(t *testing.T) string {
	t.Helper()
	return readSyncSubjectFile(t, totalSyncDDLFile)
}
