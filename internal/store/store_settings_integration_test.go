//go:build integration

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store/migrations"
	"github.com/jackc/pgx/v5"
)

// The settings store, against a real PostgreSQL: the CAS's zero-row result, the
// first push's create-if-absent half, the ownership predicate at the row level,
// and the reset. Its twin is store_settings_test.go, which covers the same three
// methods with no database.
//
// openLivePG (store_pairing_integration_test.go) is reused rather than
// reimplemented, and it is what makes this file survivable: it skips without
// LEVER_DATABASE_URL, gives each test its OWN pool and its OWN private schema
// (lever_pairing_test), and applies the migrations FIRST. That last part is the
// reason this file can run at all — user_settings is 0006's table, so an
// unmigrated database fails every test here for a reason that has nothing to do
// with the store. The two-test-binary hazard its header documents (the migrations
// package's helper drops the public schema wholesale, and internal/store
// compiles to two test binaries sharing one LEVER_DATABASE_URL) is exactly why
// the private schema exists, and reusing the helper rather than opening a second
// one is what keeps this file from reintroducing it.
//
// ONE EXCEPTION, and it is narrow: TestTwoDevicesOfOneUserSeeTheSameDocument
// needs a SECOND connection, and it gets it from secondConnectionToLiveSchema
// rather than from a second openLivePG call — the latter would DROP the schema the
// first call just built. One openLivePG per test still holds.
//
// WHAT ONE ARM OF THIS FILE CANNOT REACH, stated so nobody reads a green run
// as covering it: the missing-owner foreign-key violation on firstPushSQL.
// Reproducing it needs a user id that does not exist in users, which the
// store cannot be handed by any legitimate caller — cmd/lever answers 403 for
// a device with no user before the store is reached — and inserting a
// synthetic id straight into user_settings would test the foreign key rather
// than the store. That arm is documented as unreachable in WriteUserSettings'
// doc comment rather than covered here, the way main.go's typed-nil guard is
// described in cmd/lever rather than pretended to fire.
//
// The users fixtures are provisioned through UpsertUser, which is what
// store_users_integration_test.go does and what this file's own header argument
// wants: user_settings.user_id is a foreign key with ON DELETE CASCADE, so a
// settings row can only exist for a tenant that does. It differs from the
// sibling's sessionTestUser, which inserts an users row by hand with a
// clock-derived id — that fixture exists to test a CASCADE on user deletion, and
// a hand-built id is right for it. Here the id is gen_random_uuid()::text and
// the row comes from the writer the store actually has, so a fixture mistake
// cannot stand in for a store mistake. Each test gets its own schema from
// openLivePG, so no cleanup of the users row is needed — the schema goes.

// settingsDocument is a small JSON object pushed as the stored value. It is
// deliberately NOT ciphertext: this package stores bytes and internal/settings
// decides what they are, so the store's tests may push anything JSON that
// jsonb will accept.
const settingsDocument = `{"theme":"dark","locale":"en"}`

// jsonDoc is the document as the store takes it: json.RawMessage is a []byte, so
// the tests push the literal rather than a decoded value. It exists so the call
// sites read as what they are and the type conversion is written once.
func jsonDoc(raw string) json.RawMessage { return json.RawMessage(raw) }

// TestFirstPushCreatesTheRowAtVersionOne is the create-if-absent half, and the
// fact it pins is the one a reader is most likely to get wrong: a row created by
// the first push is at version 1, not 0.
//
// Version 0 means "never written" (0006 section 5), and a row that exists HAS
// been written — so a first push that created its row at 0 would leave a row
// whose version claims it was never touched, and a client pushing at 0 against it
// would then WIN the CAS on a row it had never read. That is invisible until two
// devices race, which is why it is asserted at the data level here rather than
// left to the statement text.
func TestFirstPushCreatesTheRowAtVersionOne(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "first-push")

	version, updatedAt, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument))
	if err != nil {
		t.Fatalf("the first push returned an error: %v — a user with no row is the state a first "+
			"push arrives in, so the store must create one rather than report a conflict", err)
	}
	if version != 1 {
		t.Errorf("the first push returned version %d, want 1: version 0 means \"never written\" and "+
			"a row that exists has been written", version)
	}
	if updatedAt.IsZero() {
		t.Error("the first push returned a zero timestamp; updated_at is NOT NULL and now() writes it")
	}

	// And the row is really there, counted out of the table rather than inferred
	// from the return values: one row per user, keyed by the owner.
	if got := settingsRowCount(t, p, user.ID); got != 1 {
		t.Errorf("user_settings has %d rows for the owner, want 1", got)
	}
}

// TestWriteAtTheCurrentVersionAdvancesIt is the CAS's winning arm: a second push
// at the version the first one returned lands, and the row moves to the next
// version.
//
// The returned version and the stored one are asserted SEPARATELY, which is the
// half a return-value-only test cannot give: the version comes back through
// writeSQL's RETURNING clause, and if the RETURNING list and the scan targets
// drifted apart the returned number would be something other than the stored one.
func TestWriteAtTheCurrentVersionAdvancesIt(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "advance")
	first, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument))
	if err != nil {
		t.Fatalf("the first push returned an error: %v", err)
	}

	second, secondAt, err := p.WriteUserSettings(ctx, user.ID, first,
		jsonDoc(`{"theme":"light","locale":"en"}`))
	if err != nil {
		t.Fatalf("the second push returned an error at the version the first one returned: %v — "+
			"that is the CAS losing a race nobody ran", err)
	}
	if second != first+1 {
		t.Errorf("the second push returned version %d, want %d", second, first+1)
	}

	stored := readSettingsRow(t, p, user.ID)
	if stored.version != second {
		t.Errorf("user_settings.version is %d but the push returned %d: the RETURNING clause and the "+
			"scan targets have drifted apart", stored.version, second)
	}
	if got := string(stored.document); got != `{"theme": "light", "locale": "en"}` {
		t.Errorf("the stored document is %s, want the second push's value: the CAS wrote the value "+
			"it was given", got)
	}
	if secondAt.IsZero() {
		t.Error("the second push returned a zero timestamp")
	}
}

// TestWriteAtAStaleVersionIsAConflictAndLeavesTheRowAlone is the acceptance
// criterion, and it has two halves that must both hold: the stale push is
// ErrSettingsConflict — matched with errors.Is, never by comparing messages — and
// the stored document and version are BYTE-IDENTICAL afterwards.
//
// The second half is the one worth a test of its own. A CAS that reported a
// conflict and wrote anyway would be worse than no CAS at all, because the client
// would re-read, see the version it had just been told to expect, and push again.
//
// "Never did" and "has moved" are ONE answer here, deliberately: this test
// covers "has moved" (the row exists at a newer version), and
// TestWriteAtAVersionThatNeverExisted covers "never did". A caller that could
// tell the two apart could probe which users have settings, which is
// revokeOwnedDeviceSQL's enumeration defence applied to a version.
func TestWriteAtAStaleVersionIsAConflictAndLeavesTheRowAlone(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "stale")
	if _, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument)); err != nil {
		t.Fatalf("the first push returned an error: %v", err)
	}
	// Move the row on, the way another device would.
	current, _, err := p.WriteUserSettings(ctx, user.ID, 1, jsonDoc(`{"theme":"light"}`))
	if err != nil {
		t.Fatalf("the second push returned an error: %v", err)
	}

	before := readSettingsRow(t, p, user.ID)

	// The stale push: version 1, which the row has moved past.
	version, updatedAt, err := p.WriteUserSettings(ctx, user.ID, 1, jsonDoc(`{"theme":"chaos"}`))
	if !errors.Is(err, ErrSettingsConflict) {
		t.Fatalf("a push at a stale version returned %v, want an error wrapping ErrSettingsConflict: "+
			"the CAS's zero-row result is the loss signal and it must arrive as a sentinel a caller "+
			"can branch on with errors.Is", err)
	}
	if version != 0 || !updatedAt.IsZero() {
		t.Errorf("the conflicting push returned version=%d updatedAt=%v alongside the conflict, want "+
			"the zero values: a non-zero version would read as a write that landed", version, updatedAt)
	}

	after := readSettingsRow(t, p, user.ID)
	if after.version != before.version {
		t.Errorf("a conflicting push moved the version from %d to %d: the CAS must refuse the row, "+
			"not write it", before.version, after.version)
	}
	if string(after.document) != string(before.document) {
		t.Errorf("a conflicting push changed the stored document from %s to %s: the acceptance "+
			"criterion is that the row is left byte-identical", before.document, after.document)
	}
	// And the version it reports is still the one the winner wrote, so the
	// client's recovery — re-read, then push at the version it sees — works.
	if current != after.version {
		t.Errorf("after the conflict the row is at %d, but the last successful push reported %d",
			after.version, current)
	}
}

// TestWriteAtAVersionThatNeverExistedIsTheSameConflict is the other cause of the
// CAS's zero rows: no row at all, pushed at a non-zero version.
//
// It exists as its own test because the two causes must give the SAME answer and
// a test that only covered "has moved" would pass with a store that answered
// differently here — which is the enumeration leak.
func TestWriteAtAVersionThatNeverExistedIsTheSameConflict(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "never-existed")

	_, _, err := p.WriteUserSettings(ctx, user.ID, 7, jsonDoc(settingsDocument))
	if !errors.Is(err, ErrSettingsConflict) {
		t.Fatalf("a push at version 7 for a user with no row returned %v, want ErrSettingsConflict: "+
			"\"no row\" and \"row moved\" are one answer, and distinguishing them would let a caller "+
			"probe which users have settings", err)
	}
	// The failed push created nothing: a store that inserted here would be
	// running firstPushSQL on a caller that asked for a compare-and-swap.
	if got := settingsRowCount(t, p, user.ID); got != 0 {
		t.Errorf("a conflicting push created %d row(s), want 0", got)
	}
}

// TestReadOfAUserWithNoRowIsNotFound pins the miss: found is false, no error, and
// no data.
//
// The three-way assertion is the point. (false, nil) with data would render an
// empty document at a version that was never written; (false, err) would make a
// dead database read as "this user has no settings"; and an error for a plain
// miss would push the consuming package into importing pgx to tell the two apart.
func TestReadOfAUserWithNoRowIsNotFound(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "no-row")

	view, found, err := p.ReadUserSettings(ctx, user.ID)
	if err != nil {
		t.Fatalf("ReadUserSettings() for a user with no row returned an error: %v — a miss is a "+
			"state, not a failure", err)
	}
	if found {
		t.Error("ReadUserSettings() found = true for a user with no row")
	}
	if len(view.Document) != 0 || view.Version != 0 || !view.UpdatedAt.IsZero() {
		t.Errorf("ReadUserSettings() returned data for a miss: document=%s version=%d updatedAt=%v",
			view.Document, view.Version, view.UpdatedAt)
	}
}

// TestTwoDevicesOfOneUserSeeTheSameDocument is the done-when at the data level,
// and it is the property the whole feature exists for: one row per user means a
// push from one device is what the next device reads.
//
// The second reader is a SECOND *PG over the SAME private schema — see
// secondConnectionToLiveSchema — so neither read can be served from a
// statement-local view of the row, and the two devices are genuinely two
// connections rather than two calls on one.
func TestTwoDevicesOfOneUserSeeTheSameDocument(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "two-devices")
	otherDevice := secondConnectionToLiveSchema(t)

	// Device one pushes. Its If-Match is 0 because it has never seen a document.
	// The version is read back afterwards rather than assumed to be 1: this test
	// is about the two devices agreeing, and TestFirstPushCreatesTheRowAtVersionOne
	// is where the value 1 is pinned.
	version, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument))
	if err != nil {
		t.Fatalf("the first device's push returned an error: %v", err)
	}

	// Device two reads, on its own connection.
	view, found, err := otherDevice.ReadUserSettings(ctx, user.ID)
	if err != nil {
		t.Fatalf("the second device's read returned an error: %v", err)
	}
	if !found {
		t.Fatal("the second device's read found nothing: the first device's push did not commit a row")
	}
	if view.Version != version {
		t.Errorf("the second device read version %d, but the first device's push reported %d",
			view.Version, version)
	}
	if got := string(view.Document); got != `{"theme": "dark", "locale": "en"}` {
		t.Errorf("the second device read %s, want the document the first device pushed", got)
	}

	// And device two can push at the version it just read, which is the round
	// trip a real second device makes: read, edit, push at the version seen.
	advanced, _, err := otherDevice.WriteUserSettings(ctx, user.ID, view.Version,
		jsonDoc(`{"theme":"dark","locale":"fr"}`))
	if err != nil {
		t.Fatalf("the second device's push at the version it read returned an error: %v", err)
	}
	if advanced != version+1 {
		t.Errorf("the second device's push returned version %d, want %d", advanced, version+1)
	}
}

// TestConcurrentFirstPushesYieldOneRowAndAWinner is the race the CAS exists for,
// and it is stated as what the store guarantees rather than as a claim about
// PostgreSQL: two devices of one user both pushing at version 0 cannot both
// create a row.
//
// WHAT IT PROVES: exactly one row exists afterwards, and exactly one of the two
// pushes reported success. The loser's error is deliberately NOT asserted to be
// ErrSettingsConflict, because WriteUserSettings collapses the two 23503 shapes a
// first push can take into one wrapped error — see the method's doc comment — so
// a test that pinned the sentinel would be pinning a distinction the store
// decided not to make. What the loser must not do is succeed: two winners would
// mean two rows, or a silently discarded push.
//
// It is a real concurrency test rather than a sequential one: both goroutines
// wait on a shared barrier, so they genuinely overlap rather than running back to
// back where the second would just take the CAS path.
func TestConcurrentFirstPushesYieldOneRowAndAWinner(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "concurrent-first-push")

	const devices = 2
	var (
		start = make(chan struct{})
		done  = make(chan error, devices)
		wins  = make(chan int64, devices)
	)
	for range devices {
		go func() {
			<-start
			version, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument))
			if err == nil {
				wins <- version
			}
			done <- err
		}()
	}

	close(start)
	won := 0
	for range devices {
		if err := <-done; err == nil {
			won++
		}
	}
	close(wins)
	for version := range wins {
		if version != 1 {
			t.Errorf("a winning first push returned version %d, want 1", version)
		}
	}
	if won != 1 {
		t.Errorf("%d of %d concurrent first pushes succeeded, want exactly 1: two winners means two "+
			"rows for one user, or a push that reported success and was discarded", won, devices)
	}
	if got := settingsRowCount(t, p, user.ID); got != 1 {
		t.Errorf("user_settings has %d rows for one user after two concurrent first pushes, want 1", got)
	}

	// The survivor is readable, which is the state both devices must agree on
	// afterwards: the loser re-reads, sees version 1, and pushes at it.
	view, found, err := p.ReadUserSettings(ctx, user.ID)
	if err != nil {
		t.Fatalf("reading the surviving row returned an error: %v", err)
	}
	if !found || view.Version != 1 {
		t.Errorf("the surviving row reads found=%v version=%d, want (true, 1)", found, view.Version)
	}
}

// TestASecondUsersReadNeverReturnsTheFirstUsersDocument is the done-when at the
// SQL level, and the assertion with the most weight in this file: the ownership
// predicate is in every statement, so a read by one user cannot reach another
// user's row.
//
// It is written as a NEGATIVE first — the stranger's read must miss — and only
// then as a positive, because the failure mode worth catching is a read that
// returns SOMETHING for the wrong user. A test that only checked the stranger's
// own document would pass against a store with no ownership predicate at all, as
// long as the stranger had been given a row.
func TestASecondUsersReadNeverReturnsTheFirstUsersDocument(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	alice := provisionSettingsUser(t, p, "tenant-a")
	bob := provisionSettingsUser(t, p, "tenant-b")

	if _, _, err := p.WriteUserSettings(ctx, alice.ID, 0, jsonDoc(settingsDocument)); err != nil {
		t.Fatalf("the first user's push returned an error: %v", err)
	}

	// The stranger, who has no row: the read must miss rather than reach
	// whoever's row the planner got to first.
	view, found, err := p.ReadUserSettings(ctx, bob.ID)
	if err != nil {
		t.Fatalf("the second user's read returned an error: %v", err)
	}
	if found {
		// Asserted and then RETURNED, rather than reported and carried on: if a
		// read without an ownership predicate really did hand back alice's row,
		// every assertion below would run against the wrong tenant's data and
		// their messages would describe a defect that is not the one present.
		t.Fatalf("a user with no row read a document (%s at version %d): the ownership predicate "+
			"is not in readSQL, and one user's settings are another user's data",
			view.Document, view.Version)
	}

	// The write is scoped the same way: bob pushing at 0 creates HIS row and
	// leaves alice's alone, and a read of alice still returns alice's document.
	if _, _, err := p.WriteUserSettings(ctx, bob.ID, 0, jsonDoc(`{"theme":"light"}`)); err != nil {
		t.Fatalf("the second user's first push returned an error: %v", err)
	}
	aliceView, found, err := p.ReadUserSettings(ctx, alice.ID)
	if err != nil {
		t.Fatalf("reading the first user's row after the second user's push returned an error: %v", err)
	}
	if !found {
		t.Fatal("the first user's row disappeared when a SECOND user pushed: the write is not keyed on its owner")
	}
	if got := string(aliceView.Document); got != `{"theme": "dark", "locale": "en"}` {
		t.Errorf("the first user's document is now %s, want the one it pushed before the second user "+
			"ever wrote", got)
	}
	if got := settingsRowCount(t, p, alice.ID); got != 1 {
		t.Errorf("the first user has %d rows, want exactly 1: a write keyed on somebody else's user id "+
			"would have created a second row", got)
	}
}

// TestDeleteRemovesTheRowAndIsIdempotent pins the reset.
//
// Zero rows is NOT an error, and that is the half worth asserting: a user with no
// document is already in the state a reset produces, and turning that into a
// failure would make the reset non-idempotent for the caller most likely to need
// it — a client retrying a failed reset.
func TestDeleteRemovesTheRowAndIsIdempotent(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "reset")
	if _, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument)); err != nil {
		t.Fatalf("the push returned an error: %v", err)
	}

	if err := p.DeleteUserSettings(ctx, user.ID); err != nil {
		t.Fatalf("DeleteUserSettings() returned an error: %v", err)
	}
	if got := settingsRowCount(t, p, user.ID); got != 0 {
		t.Errorf("user_settings still has %d row(s) for the owner after the reset", got)
	}
	if _, found, err := p.ReadUserSettings(ctx, user.ID); err != nil || found {
		t.Errorf("ReadUserSettings() after the reset returned found=%v err=%v, want (false, nil)",
			found, err)
	}

	// The second delete: same nil error, so nothing can be inferred from the row
	// count. The shape is DeleteSessionsForUser's and RevokeOwnedDevice's for the
	// same reason — "nothing to do" and "done" are one answer.
	if err := p.DeleteUserSettings(ctx, user.ID); err != nil {
		t.Errorf("a second DeleteUserSettings() returned %v, want nil: a user with no document is "+
			"already in the state a reset produces", err)
	}

	// And the next push at 0 creates a fresh row, which is what makes the reset a
	// reset rather than a tombstone.
	version, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(`{"theme":"light"}`))
	if err != nil {
		t.Fatalf("the push after the reset returned an error: %v", err)
	}
	if version != 1 {
		t.Errorf("the push after the reset returned version %d, want 1: the row is new, so its first "+
			"version is one", version)
	}
}

// TestJSONBNormalisationIsTheDatabaseNotTheStore pins what jsonb does to a
// document: object keys come back in the database's order and the whitespace is
// the database's, not the client's.
//
// WHAT THIS PROVES AND WHAT IT DOES NOT. It proves the store round-trips a value
// through jsonb faithfully and that the store does NOT re-serialise it in Go —
// the returned bytes are PostgreSQL's normalisation, which a json.RawMessage
// round trip through encoding/json would not produce. It does NOT prove that two
// devices pushing the same settings converge: convergence is earned BEFORE
// sealing, by canonicalising the document in internal/settings, because encryption
// is non-deterministic by construction and every Seal draws a fresh nonce
// (0006 section 4b). A reader checking "the same settings come back identically"
// must look there, not here.
//
// The expected value is PostgreSQL's own key order for the object pushed: keys
// are reordered and a space follows each colon. Asserting the exact string is the
// point — a comparison that parsed both sides as JSON would pass whatever
// jsonb did.
func TestJSONBNormalisationIsTheDatabaseNotTheStore(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	user := provisionSettingsUser(t, p, "normalise")
	if _, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(`{"b":1,"a":2}`)); err != nil {
		t.Fatalf("the push returned an error: %v", err)
	}

	view, found, err := p.ReadUserSettings(ctx, user.ID)
	if err != nil {
		t.Fatalf("the read returned an error: %v", err)
	}
	if !found {
		t.Fatal("the read found nothing after a push that reported success")
	}
	if got := string(view.Document); got != `{"a": 2, "b": 1}` {
		t.Errorf("the document read back is %s, want %s: jsonb reorders object keys and drops "+
			"whitespace, so the store returns the database's normalisation rather than the bytes it "+
			"was given", got, `{"a": 2, "b": 1}`)
	}
}

// secondConnectionToLiveSchema opens a second *PG over the private schema the
// test's FIRST openLivePG call already built, which is the only way a test can
// hold two connections to one database without destroying what it is reading.
//
// WHY IT IS NOT A SECOND openLivePG CALL. openLivePG's contract — stated in its
// own doc comment — is one PRIVATE SCHEMA per test, and freshTestSchema
// (store_pairing_integration_test.go) honours it by running
// `DROP SCHEMA IF EXISTS lever_pairing_test CASCADE; CREATE SCHEMA lever_pairing_test`
// on every call. Two calls in ONE test therefore do not give two pools over one
// database: the second call DROPS the schema the first pool is working in, so
// every row the first pool wrote goes with it — and the failure that reports is
// a foreign-key violation on the next write, because user_settings.user_id
// references users and the users row went down with the schema. Measured, not
// guessed: that is exactly what this test did before this helper existed.
//
// So the second connection is opened WITHOUT the schema helper. pairingTestURL
// points it at the same private schema openLivePG built, and migrations.Up is run
// over it anyway: Up is idempotent (runner_integration_test.go's
// TestUpIsIdempotent pins that, and the DDL is CREATE/ADD … IF NOT EXISTS), so
// it applies nothing to a migrated schema and cannot make this helper's
// correctness depend on migration state it did not create. Open pings before it
// returns, so a schema that is not there fails HERE, with the reason named,
// rather than as a 42P01 on some later statement.
//
// It deliberately does NOT register a freshTestSchema cleanup of its own: the
// schema's lifetime belongs to the openLivePG call that created it, and a second
// DROP would only race the first one's.
//
// Two pools means two server-side connections, which is the property a test about
// two devices agreeing needs — but they share one schema, and the rows below are
// the same rows, which is the point of the test rather than an accident in it.
func secondConnectionToLiveSchema(t *testing.T) *PG {
	t.Helper()

	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping database-backed pairing test")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	s, err := Open(ctx, config.Config{DatabaseURL: pairingTestURL(rawURL)}, nil)
	if err != nil {
		t.Fatalf("Open() against the test database's private schema returned an error: %v", err)
	}
	pg, ok := s.(*PG)
	if !ok {
		t.Fatalf("Open() returned %T, want *store.PG", s)
	}
	t.Cleanup(pg.Close)

	if _, err := migrations.Up(ctx, pg.Pool()); err != nil {
		t.Fatalf("migrations.Up() over the schema the first connection opened returned an error — "+
			"Up applies nothing to a migrated schema, so this means the schema is not the one "+
			"openLivePG built: %v", err)
	}
	return pg
}

// settingsRow is one user_settings row as this file's helpers read it.
type settingsRow struct {
	// document is the raw jsonb, rendered by PostgreSQL's own text output.
	document []byte
	// version is the stored version, read back from the row rather than from
	// whatever a push returned.
	version int64
}

// readSettingsRow reads one user's row out of the table directly. It is a test
// helper, not a store method: the point of the assertions that use it is to
// compare the STORE's answer against the TABLE's, and going through the store for
// both halves would compare a value with itself.
func readSettingsRow(t *testing.T, p *PG, userID string) settingsRow {
	t.Helper()

	var row settingsRow
	err := p.Pool().QueryRow(t.Context(),
		`SELECT settings, version FROM user_settings WHERE user_id = $1`, userID).
		Scan(&row.document, &row.version)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// No row is a legitimate state for half of this file, so it comes
			// back as a zero row rather than a failure; the assertions that care
			// count rows with settingsRowCount.
			return settingsRow{}
		}
		t.Fatalf("reading user_settings for %s: %v", userID, err)
	}
	return row
}

// settingsRowCount counts a user's rows, which is how "one row per user" is
// asserted rather than inferred from a return value.
func settingsRowCount(t *testing.T, p *PG, userID string) int {
	t.Helper()

	var count int
	err := p.Pool().QueryRow(t.Context(),
		`SELECT count(*) FROM user_settings WHERE user_id = $1`, userID).Scan(&count)
	if err != nil {
		t.Fatalf("counting user_settings rows for %s: %v", userID, err)
	}
	return count
}

// provisionSettingsUser creates the users row a settings write needs, and
// returns the whole User rather than just its id so a caller can name the owner
// in a failure message.
//
// The subject is derived from the label, the test's own name and the clock, so
// two tests in one run — or two runs of the same test — cannot collide on
// users_subject_idx. 0004 replaced the bare-unique subject with a composite
// index over (oidc_issuer_label, oidc_subject), so a collision needs the LABEL
// to match as well; the clock term is what makes that impossible even for the
// same label twice.
func provisionSettingsUser(t *testing.T, p *PG, label string) User {
	t.Helper()

	user, err := p.UpsertUser(t.Context(), label, fmt.Sprintf("%s-%s-%d", label, t.Name(),
		time.Now().UnixNano()), nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() for the settings fixture returned an error: %v", err)
	}
	if user.ID == "" {
		t.Fatal("UpsertUser() returned a user with no id, so the settings fixture has no owner")
	}
	return user
}

// TestListUserSettingsAfterWalksEveryRowInKeysetOrder is the re-wrap walk's
// core property, against a real table: paging through every row in user_id order
// with limit 2 yields the whole set exactly once — no duplicate, no gap.
//
// THE FIXTURE'S RANDOM IDs ARE WHY THE ASSERTION IS "SORTED ORDER", not "insertion
// order". provisionSettingsUser hands out gen_random_uuid()::text ids, so a
// random UUID's lexical order is not the order the rows were inserted — the test
// does not control id order, and pretending otherwise would mean seeding fixed
// ids by hand (store_notify_queue_integration_test.go:40-47's route), which is
// only worth it when a specific order matters. Here it does not: what matters is
// that the walk agrees with the table's own order, so the ids are sorted and the
// concatenation of the pages is asserted to equal that sorted set exactly.
//
// Each provisioned user gets a settings row, because the walk reads user_settings
// and a users row alone does not appear in it — the fixture's users rows exist so
// the foreign key is satisfiable, not to be the subject of the walk.
func TestListUserSettingsAfterWalksEveryRowInKeysetOrder(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	const n = 5
	ids := make([]string, 0, n)
	for i := range n {
		user := provisionSettingsUser(t, p, fmt.Sprintf("walk-%d", i))
		if _, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument)); err != nil {
			t.Fatalf("seeding the fixture's settings row returned an error: %v", err)
		}
		ids = append(ids, user.ID)
	}
	// The table's order, taken from the ids themselves rather than assumed from
	// insertion order: the walk must agree with this list exactly.
	sort.Strings(ids)

	// Page through with limit 2: 2, 2, 1 for five rows. The cursor is the last
	// row's UserID, and "" starts the walk.
	cursor := ""
	var walked []string
	for page := 1; ; page++ {
		rows, err := p.ListUserSettingsAfter(ctx, cursor, 2)
		if err != nil {
			t.Fatalf("page %d of the walk returned an error: %v", page, err)
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			walked = append(walked, row.UserID)
		}
		cursor = rows[len(rows)-1].UserID
		if page > n { // a walk that never ends is the failure this guard reports
			t.Fatalf("the walk produced more than %d pages for %d rows", page, n)
		}
	}

	if len(walked) != len(ids) {
		t.Fatalf("the walk returned %d rows, want %d: got %v, want %v", len(walked), len(ids),
			walked, ids)
	}
	for i := range ids {
		if walked[i] != ids[i] {
			t.Fatalf("the walk diverged at position %d: got %v, want %v (sorted ids)", i, walked,
				ids)
		}
	}
	// And no duplicate, stated directly rather than only inferred from the
	// element-wise equality: the keyset contract is that each row is visited once.
	seen := make(map[string]bool, len(walked))
	for _, id := range walked {
		if seen[id] {
			t.Errorf("the walk visited %s twice: a keyset walk must visit each row exactly once", id)
		}
		seen[id] = true
	}
}

// TestListUserSettingsAfterWithAnEmptyCursorReturnsFromTheStart pins the walk's
// entry point: the empty cursor returns the FIRST page, because user_id greater
// than the empty string is true for every non-empty id, so the range scan starts
// at the beginning of the index.
func TestListUserSettingsAfterWithAnEmptyCursorReturnsFromTheStart(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// Three rows, and the walk with an empty cursor must return the smallest one
	// first — the row a full walk would start from.
	ids := make([]string, 0, 3)
	for i := range 3 {
		user := provisionSettingsUser(t, p, fmt.Sprintf("empty-cursor-%d", i))
		if _, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument)); err != nil {
			t.Fatalf("seeding the fixture's settings row returned an error: %v", err)
		}
		ids = append(ids, user.ID)
	}
	sort.Strings(ids)

	rows, err := p.ListUserSettingsAfter(ctx, "", 3)
	if err != nil {
		t.Fatalf("ListUserSettingsAfter with an empty cursor returned an error: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("the empty-cursor page returned %d rows, want 3", len(rows))
	}
	for i := range ids {
		if rows[i].UserID != ids[i] {
			t.Errorf("the empty-cursor page returned %v, want the first page of the sorted ids %v",
				rows, ids)
		}
	}
}

// TestListUserSettingsAfterIsBoundedByItsLimit pins that the LIMIT is real and
// enforced at the statement: a limit of 1 on a table with more rows than that
// returns exactly 1. The bound is what substitutes for the ownership predicate —
// no statement can ask for the whole table — so its enforcement is asserted at
// the data level rather than left to the SQL text.
func TestListUserSettingsAfterIsBoundedByItsLimit(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// More rows than the limit: three, walked one at a time.
	for i := range 3 {
		user := provisionSettingsUser(t, p, fmt.Sprintf("bounded-%d", i))
		if _, _, err := p.WriteUserSettings(ctx, user.ID, 0, jsonDoc(settingsDocument)); err != nil {
			t.Fatalf("seeding the fixture's settings row returned an error: %v", err)
		}
	}

	rows, err := p.ListUserSettingsAfter(ctx, "", 1)
	if err != nil {
		t.Fatalf("ListUserSettingsAfter with limit 1 returned an error: %v", err)
	}
	if len(rows) != 1 {
		t.Errorf("ListUserSettingsAfter with limit 1 returned %d rows, want exactly 1: the bound is "+
			"what stops a caller asking for the whole table in one statement", len(rows))
	}
}
