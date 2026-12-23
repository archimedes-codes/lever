//go:build integration

package main

// The total-sync browser surface's ADAPTER mapping, against a real database: the
// two fields web.SyncManifest carries for static/sync.js are POPULATED from
// sync_vault_keys rather than left empty, and a store failure is reported rather
// than answered as an empty manifest.
//
// WHY THIS IS A FILE BEHIND `integration` AND NOT MORE TESTS IN sync_test.go.
// syncReaderAdapter holds a concrete *store.PG (ADR 0007 Decision 12 — the sync
// statements are not on the four-method store.Store interface), so a zero value
// answers store.ErrDisabled from both of its reads and cannot exercise a happy
// path. buildMigratedLiveApp in devices_test.go is the fixture that provides a
// MIGRATED schema without building the app the adapter is not part of, and it
// skips without LEVER_DATABASE_URL — which is what keeps `go test ./...` green
// with no Postgres while this file still proves the mapping.
//
// WHAT AN EMPTY MAPPING LOOKED LIKE, so the assertions below are not read as
// tautologies. Before this card the adapter filled NEITHER string: its file header
// said the KDF columns belonged to a seam it did not own, and the consequence was a
// browser surface that could never work. A page with no iteration count and no
// salt cannot derive a vault key — PBKDF2 answers a key for every
// (password, salt, count) triple — so a human typing a CORRECT password got a
// failure indistinguishable from a wrong one, on every device, forever. An adapter
// that filled nothing would keep sync_test.go's two nil tests green, which is why
// the mapping needed a test of its own.
//
// Nothing here imports internal/sync, and it must not: the adapter derives
// nothing and this file must not start doing it either. The salt and the params
// below are TEST bytes and a test JSON string, not a derivation.

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestSyncReaderAdapterPopulatesTheKDFInputs is the adapter's mapping, and it is
// the assertion the browser's unlock control is built on.
//
// WHAT WAS BROKEN AND WHAT THIS PINS. web.SyncManifest carries KDFParams and
// KDFSalt for static/sync.js to read, and the adapter left both EMPTY — its file
// header said so in as many words, on the reasoning that the columns belonged to
// an enrollment seam it did not own. The consequence was a browser surface that
// could never work: a page with no iteration count and no salt cannot derive a
// vault key, PBKDF2 answers a key for every (password, salt, count) triple, so the
// human would type a correct password and the page would report a failure
// indistinguishable from a wrong one.
//
// It runs against a REAL *store.PG because the mapping is two store calls and
// neither can be faked from this package: syncReaderAdapter holds a concrete
// *store.PG (ADR 0007 Decision 12 — the sync statements are not on the
// four-method store.Store interface), and a zero value answers store.ErrDisabled
// from both reads, which is a failure arm rather than a mapping. So this test
// SKIPS without a database, like every other test in the tree that needs one.
func TestSyncReaderAdapterPopulatesTheKDFInputs(t *testing.T) {
	// buildMigratedLiveApp is the migrated-schema fixture: it skips without
	// LEVER_DATABASE_URL and recreates a private schema, so no test here can touch
	// `public` or need a database to compile.
	pg := buildMigratedLiveApp(t)
	ctx := t.Context()

	// The label and the id are DIFFERENT things here: UpsertUser takes
	// (issuerLabel, subject) and generates the id, so the string that goes into
	// WriteVaultKey's user_id is the RETURNED id and not the label. Passing the
	// label through as the owner is what made this file fail with SQLSTATE 23503
	// on its first run — users.id is gen_random_uuid()::text and the foreign key
	// had nothing to point at.
	const label = "lever-sync-adapter-test"
	user := mustUpsertUser(ctx, t, pg, label, "lever-sync-adapter")
	salt := []byte{0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
		0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19}
	const params = `{"iterations":600000}`
	if err := pg.WriteVaultKey(ctx, user, params, 1, salt, []byte("wrapped-key-material")); err != nil {
		t.Fatalf("WriteVaultKey returned an error: %v", err)
	}

	adapter := syncReaderAdapter{pg: pg}
	manifest, err := adapter.SyncManifestFor(ctx, user)
	if err != nil {
		t.Fatalf("SyncManifestFor returned an error: %v", err)
	}

	if !manifest.HasVaultKey {
		t.Error("HasVaultKey = false for a user with a wrapped-key row, so the page would " +
			"hide the unlock control for a human who enrolled")
	}
	if manifest.KDFParams != params {
		t.Errorf("KDFParams = %q, want %q: static/sync.js reads the PBKDF2 round count out of "+
			"this string and must never hardcode one", manifest.KDFParams, params)
	}
	if want := base64.StdEncoding.EncodeToString(salt); manifest.KDFSalt != want {
		t.Errorf("KDFSalt = %q, want the salt base64'd as %q: PBKDF2 cannot derive a vault key "+
			"without the same salt the wrap used", manifest.KDFSalt, want)
	}

	// A human with no wrapped key gets all three empty/false, which is what hides
	// the unlock control rather than offering a password field that cannot derive
	// anything.
	absent := mustUpsertUser(ctx, t, pg, "lever-sync-adapter-test", "lever-sync-adapter-absent")
	empty, err := adapter.SyncManifestFor(ctx, absent)
	if err != nil {
		t.Fatalf("SyncManifestFor for a user with no vault key returned an error: %v", err)
	}
	if empty.HasVaultKey || empty.KDFParams != "" || empty.KDFSalt != "" {
		t.Errorf("SyncManifestFor for a user with no vault key = (%v, %q, %q), want "+
			"HasVaultKey false and both strings empty: the unlock control must be hidden, "+
			"not broken", empty.HasVaultKey, empty.KDFParams, empty.KDFSalt)
	}
	// AND NOT ZERO FOR THE VERSION BY ACCIDENT: a human with no row has no KDF
	// generation, and 0 is not one any row carries (`PUT /v1/sync/vault` refuses an
	// explicit 0 and defaults an absent one to 1). It matters that this is the
	// ZERO VALUE rather than a guess, because static/sync.js treats anything that is
	// not 1 as a generation it cannot derive from — the two agree by construction
	// here rather than by a special case in either file.
	if empty.KDFVersion != 0 {
		t.Errorf("KDFVersion for a user with no vault key = %d, want 0: there is no row to "+
			"have a generation", empty.KDFVersion)
	}
}

// TestSyncReaderAdapterPopulatesTheKDFVersion pins the one column the browser
// cannot ask for and the API contract tells it to read FIRST.
//
// WHY IT IS AN ASSERTION AND NOT A COMMENT. docs/api-v1.md section 9 says `kdf_version`
// is which KDF generation produced the row, that 1 is PBKDF2-HMAC-SHA256, and to "read
// it BEFORE `kdf_params`, to know whether you can derive from this row at all" — so
// the generation has to survive the mapping into web.SyncManifest and reach the page.
// An adapter that left it at zero would make static/sync.js refuse EVERY unlock, v1
// included, on a message about a KDF version; an adapter that left it out of the
// struct entirely would let the page derive from a v2 row and report a failure
// indistinguishable from a wrong password. Both directions are wrong and this is the
// line that says which one is right.
//
// IT WRITES VERSION 2 ON PURPOSE, because a v1-only test cannot tell a column that is
// READ from a constant that happens to agree with today's default. WriteVaultKey
// takes the version as an argument and stores it, and `PUT /v1/sync/vault` accepts
// anything in [1, 32767], so a v2 row is a row this tree can hold today.
func TestSyncReaderAdapterPopulatesTheKDFVersion(t *testing.T) {
	pg := buildMigratedLiveApp(t)
	ctx := t.Context()

	user := mustUpsertUser(ctx, t, pg, "lever-sync-adapter-v2-test", "lever-sync-adapter-v2")
	salt := []byte{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
		0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}
	const params = `{"iterations":700000}`
	const wantVersion int16 = 2
	if err := pg.WriteVaultKey(ctx, user, params, wantVersion, salt, []byte("wrapped-key-material")); err != nil {
		t.Fatalf("WriteVaultKey returned an error: %v", err)
	}

	manifest, err := syncReaderAdapter{pg: pg}.SyncManifestFor(ctx, user)
	if err != nil {
		t.Fatalf("SyncManifestFor returned an error: %v", err)
	}
	if manifest.KDFVersion != wantVersion {
		t.Errorf("KDFVersion = %d, want %d: the page reads this before `kdf_params` to know "+
			"whether it can derive from the row at all, and a zero here makes every unlock "+
			"refuse as a KDF version this tree cannot derive", manifest.KDFVersion, wantVersion)
	}
	if !manifest.HasVaultKey || manifest.KDFParams != params {
		t.Errorf("the v2 row's other inputs = (HasVaultKey %v, KDFParams %q), want (true, %q): "+
			"the version only travels usefully alongside them", manifest.HasVaultKey,
			manifest.KDFParams, params)
	}
}

// TestSyncReaderAdapterReportsAStoreFailureRatherThanAnEmptyManifest pins the
// other half of the miss: a store FAILURE is an error, and never a manifest that
// looks like "this human has never enrolled".
//
// THE TWO ANSWERS ARE DIFFERENT AND THE PAGE ACTS DIFFERENTLY ON EACH. A miss
// hides the unlock control, which is correct for a human who never enrolled. A
// disconnected store that answered the same thing would hide it for everybody, with
// a 200 and no log line — so the adapter returns the error and the handler answers
// its fixed 500. A zero *store.PG is the cheapest way to reach that arm: both sync
// reads answer store.ErrDisabled without a pool.
func TestSyncReaderAdapterReportsAStoreFailureRatherThanAnEmptyManifest(t *testing.T) {
	adapter := syncReaderAdapter{pg: &store.PG{}}

	if _, err := adapter.SyncManifestFor(context.Background(), "user-1"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("SyncManifestFor against a disconnected store = %v, want ErrDisabled: a dead "+
			"database must not read as \"this human never enrolled\"", err)
	}
}

// TestSyncReaderAdapterReadsTheManifestThroughTheFlagCarryingRead is the assertion
// that the adapter asks the store a QUESTION THE WRAPPER CANNOT ASK, and it needs no
// database to ask it.
//
// WHY IT IS THE SHAPE OF THE ERROR AND NOT A FLAG. Both reads reach the pool, and a
// zero *store.PG has none, so both answer store.ErrDisabled with THE SAME wrap —
// which would make this test a restatement of the failure test above. What
// distinguishes them is the statement behind the guard: the flag-carrying read
// (store.ReadSyncManifest) wraps every one of its failures "store: read sync manifest:
// …", while the flag-DROPPING wrapper (store.PG.SyncRecordManifest) forwards its
// guard's error UNWRAPPED. So "this read was called" is observable without a database,
// and the assertion is that the adapter's error carries the manifest wrap rather than
// the bare guard error.
//
// WHAT IT PINS, stated plainly so it is not overclaimed: that the adapter calls the
// read whose errors name the manifest read. It does NOT prove the flag reaches the
// page — that half is the render assertion in internal/web's
// TestBrowseSaysSoWhenTheManifestIsTruncated and the field mapping above — because a
// zero store cannot hold more rows than its cap.
func TestSyncReaderAdapterReadsTheManifestThroughTheFlagCarryingRead(t *testing.T) {
	_, err := syncReaderAdapter{pg: &store.PG{}}.SyncManifestFor(context.Background(), "user-1")
	if err == nil {
		t.Fatal("SyncManifestFor against a store with no pool returned no error, so the " +
			"guard this test reads is not on the path at all")
	}
	if !strings.Contains(err.Error(), "read sync manifest") {
		t.Errorf("SyncManifestFor's error = %q, and it does not name the manifest read: the "+
			"adapter is reaching a read whose errors do not carry that wrap, which is how the "+
			"flag-dropping wrapper is reached without anybody noticing", err)
	}
	if !errors.Is(err, store.ErrDisabled) {
		t.Errorf("SyncManifestFor against a store with no pool = %v, want ErrDisabled under "+
			"the wrap: the manifest read is guarded like the vault-key read beside it", err)
	}
}

// TestSyncReaderAdapterWrappedVaultKeyMapping is the delivery seam's mapping,
// against a real database: the wrapped key's bytes come back base64'd, a miss
// is ("", false, nil), and the read is scoped to the owner the caller names.
//
// WHY THIS TEST IS BEHIND `integration` AND NOT IN sync_test.go.
// syncReaderAdapter holds a concrete *store.PG (ADR 0007 Decision 12), so a zero
// value answers store.ErrDisabled and cannot exercise a happy path. The mapping
// — store bytes to base64 text — is two store calls and neither can be faked
// from this package, so it needs buildMigratedLiveApp, which skips without
// LEVER_DATABASE_URL. The failure arm needs no database and lives in
// sync_test.go beside the other nil-store pins.
//
// WHAT AN EMPTY MAPPING WOULD LOOK LIKE, so the assertions below are not read
// as tautologies. Before this card the seam had no wrapped-key method at all:
// the browser surface could render the unlock control and derive nothing,
// because the one column the unlock needs never left the store. An adapter that
// base64'd the wrong bytes, or answered a miss as an error, would keep the
// page's render tests green while every unlock failed — which is why the
// mapping needed a test of its own, against the real store.
//
// Nothing here imports internal/sync, and it must not: the adapter derives
// nothing and this file must not start doing it either. The key bytes below are
// TEST bytes, not a derivation.
func TestSyncReaderAdapterWrappedVaultKeyMapping(t *testing.T) {
	pg := buildMigratedLiveApp(t)
	ctx := t.Context()

	user := mustUpsertUser(ctx, t, pg, "lever-sync-adapter-wrapped-test", "lever-sync-adapter-wrapped")
	// Distinct bytes per field so a swapped column or a wrong slice fails: the
	// wrapped key is not the salt and not the params.
	salt := []byte{0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
		0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19}
	const params = `{"iterations":600000}`
	wrapped := []byte("wrapped-key-material-for-the-delivery-route")
	if err := pg.WriteVaultKey(ctx, user, params, 1, salt, wrapped); err != nil {
		t.Fatalf("WriteVaultKey returned an error: %v", err)
	}

	adapter := syncReaderAdapter{pg: pg}
	key, found, err := adapter.WrappedVaultKeyFor(ctx, user)
	if err != nil {
		t.Fatalf("WrappedVaultKeyFor returned an error: %v", err)
	}
	if !found {
		t.Fatal("WrappedVaultKeyFor found = false for a user with a wrapped-key row, so the " +
			"delivery route would report has_vault_key false and hide the unlock")
	}
	want := base64.StdEncoding.EncodeToString(wrapped)
	if key != want {
		t.Errorf("WrappedVaultKeyFor key = %q, want the stored bytes base64'd as %q: the seam "+
			"carries a string and the browser decodes base64", key, want)
	}
	// THE ROUND TRIP, so a wrong encoding fails rather than passing on a
	// coincidentally matching string.
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("the delivered key is not base64 (%v): %q", err, key)
	}
	if string(decoded) != string(wrapped) {
		t.Errorf("decoded key = %q, want the stored bytes %q", decoded, wrapped)
	}

	// A human with no wrapped key gets the miss — "" and false and no error —
	// which is what the delivery route reports as has_vault_key false.
	absent := mustUpsertUser(ctx, t, pg, "lever-sync-adapter-wrapped-test", "lever-sync-adapter-wrapped-absent")
	emptyKey, emptyFound, err := adapter.WrappedVaultKeyFor(ctx, absent)
	if err != nil {
		t.Fatalf("WrappedVaultKeyFor for a user with no vault key returned an error: %v", err)
	}
	if emptyFound || emptyKey != "" {
		t.Errorf("WrappedVaultKeyFor for a user with no vault key = (%q, %v), want \"\" and false: "+
			"the miss is not an error and not a key", emptyKey, emptyFound)
	}

	// THE OWNERSHIP PREDICATE IS THE STORE'S SQL, and the adapter must not widen
	// it: another user's row is simply absent from this read, the same answer
	// as "no such record".
	other := mustUpsertUser(ctx, t, pg, "lever-sync-adapter-wrapped-test", "lever-sync-adapter-wrapped-other")
	otherKey, otherFound, err := adapter.WrappedVaultKeyFor(ctx, other)
	if err != nil {
		t.Fatalf("WrappedVaultKeyFor for a different user returned an error: %v", err)
	}
	if otherFound || otherKey != "" {
		t.Errorf("WrappedVaultKeyFor for a user with no row of their own = (%q, %v), want \"\" and "+
			"false: the read is scoped to the owner it is asked about", otherKey, otherFound)
	}
}

// mustUpsertUser provisions a users row and returns its GENERATED id, or fails
// the test. This package's fixtures need a real owner id and cannot reach
// internal/store's own syncTestUser (it is unexported and in another package),
// so the one thing they share with it is the lesson: UpsertUser takes
// (issuerLabel, subject, email, emailVerified) and RETURNS the id, and users.id
// is gen_random_uuid()::text — there is no way to ask for a particular one.
//
// The email parameters are nil/false and stay so: these fixtures need an owner,
// not an address, and a fixture that invented one would be writing to a column no
// assertion in this package reads. Three interchangeable strings in a row is why
// the call is spelled out rather than wrapped in a shorter helper.
func mustUpsertUser(ctx context.Context, t *testing.T, pg *store.PG, label, subject string) string {
	t.Helper()

	user, err := pg.UpsertUser(ctx, label, subject, nil, false)
	if err != nil {
		t.Fatalf("UpsertUser(%q, %q) returned an error: %v", label, subject, err)
	}
	if user.ID == "" {
		t.Fatal("UpsertUser() returned a user with no id, so the fixture has no owner")
	}
	return user.ID
}
