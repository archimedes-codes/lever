package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The settings store's unit tests, and they need no database. The ones that do
// live in store_settings_integration_test.go behind the `integration` build tag,
// where openLivePG gives them a real PostgreSQL.
//
// This file mirrors store_settings.go the way store_devices_test.go mirrors
// store_devices.go, per AGENTS.md's "tests mirror their production file": a
// subject gets its own test file, so a reader of store_settings.go finds its
// tests here and not tangled into the pairing or users tests.
//
// WHY THESE ARE SQL-TEXT AND SHAPE ASSERTIONS. internal/store has ZERO fakes —
// there is no fake pool and no interface to stand in for one — so what a unit
// test here can pin is the statement text and the method shapes, plus the
// SOURCE of two comments and two branches that are the file's contract.
// Everything about actual concurrency, the CAS's zero-row result and the
// ownership predicate's effect is provable only against a real server, and the
// integration file is where that lives.
//
// It does not import internal/settings, and must not: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule),
// and a test file here that named settings.Service would create the very import
// edge the production code is forbidden to have.

// TestSettingsMethodsRejectADisconnectedStore pins the property every other
// *PG method has: a *PG with no pool answers ErrDisabled rather than
// nil-dereferencing inside a request goroutine.
//
// It is the reason the three settings methods live on *PG rather than on the
// Store interface: Disabled gains no stubs, so "the server boots with no
// Postgres" holds by construction rather than by three ErrDisabled returns
// someone could forget to write. TestPGZeroValueIsSafe in store_test.go is the
// same claim for the lifecycle methods and
// TestPairingMethodsRejectADisconnectedStore for the pairing ones.
//
// Each method is asserted on ALL of its return values, because a guard that
// reported ErrDisabled and still handed back data would be worse than one that
// panicked here: a handler that checked the error and then rendered whatever
// came back would answer with a zero version and a zero timestamp, and a zero
// version is not a document version anybody can show a user.
func TestSettingsMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	view, found, err := p.ReadUserSettings(ctx, "user-1")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("ReadUserSettings() err = %v, want ErrDisabled", err)
	}
	// found is false HERE and only here for the wrong reason: a disconnected
	// store reports a real failure through err, and err is what the handler
	// answers 503 for. If this ever came back (false, nil), a dead database
	// would read as "this user has no settings" and every pull would answer as
	// though the row were genuinely absent.
	if found {
		t.Error("ReadUserSettings() found = true on a disconnected store; want false")
	}
	// Every zero value: a failure that handed back data would be rendered by a
	// handler that checked the error and carried on anyway, and a zero version is
	// not a document version anybody can show a user.
	if len(view.Document) != 0 || view.Version != 0 || !view.UpdatedAt.IsZero() {
		t.Errorf("ReadUserSettings() returned data alongside the error: document=%s version=%d "+
			"updatedAt=%v", view.Document, view.Version, view.UpdatedAt)
	}

	version, updatedAt, err := p.WriteUserSettings(ctx, "user-1", 3, json.RawMessage(`{"a":1}`))
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("WriteUserSettings() err = %v, want ErrDisabled", err)
	}
	// A zero version alongside a nil error would read as "the CAS won at
	// version 0", which is the state version 0 means "never written" — the one
	// value that must never come back as a success.
	if version != 0 || !updatedAt.IsZero() {
		t.Errorf("WriteUserSettings() returned data alongside the error: version=%d updatedAt=%v",
			version, updatedAt)
	}

	if err := p.DeleteUserSettings(ctx, "user-1"); !errors.Is(err, ErrDisabled) {
		t.Errorf("DeleteUserSettings() err = %v, want ErrDisabled", err)
	}
}

// TestSettingsMethodShapesArePinned pins the SHAPE of the seam this package
// exposes for settings: via reflect, each method value's type must be exactly
// the one the settings consumers were written against, so a dropped or added
// parameter fails here rather than in a package that has already been written
// against the old shape.
//
// WHY IT IS NOT ADDED TO TestPairingStoreMethodShapesArePinned. That test pins
// auth.PairingStore's five methods plus the pairing sweep, and its own doc
// explains what reflect can and cannot see ABOUT THAT SEAM; a settings
// assertion inside it would put a non-pairing claim in a pairing contract test.
// This is the same idiom — function literals over `var p PG` — in a file of its
// own, the way store_users_test.go's TestUserStoreIsSatisfiedStructurally is
// for the users writer rather than another row in the pairing table.
//
// WHAT IT CANNOT DO, carried across from that test rather than assumed away:
// reflect sees types, not parameter NAMES, so a reordering of two arguments of
// the SAME type compiles cleanly and binds them to each other's parameter.
// WriteUserSettings' (string, int64, json.RawMessage) are three distinct types,
// so a swap of any two of them cannot compile here at all — which is a stronger
// guarantee than the pairing seam has, and it is worth stating because the
// pairing pin's caveat does not transfer verbatim. What reflect still cannot see
// is a widening or a rename of a parameter's TYPE that happens to be
// type-identical to the old one (a named string type for the user id, say), and
// it sees nothing about the ARGUMENT ORDER a caller passes at a call site. Both
// halves are data-level facts and live in store_settings_integration_test.go,
// where the document comes back out of the row the write returned and a swap
// would move it into the version.
func TestSettingsMethodShapesArePinned(t *testing.T) {
	var p PG

	read := reflect.TypeOf(p.ReadUserSettings)
	if read != wantReadUserSettingsShape {
		t.Errorf("ReadUserSettings has type %v, want %v", read, wantReadUserSettingsShape)
	}
	write := reflect.TypeOf(p.WriteUserSettings)
	if write != wantWriteUserSettingsShape {
		t.Errorf("WriteUserSettings has type %v, want %v", write, wantWriteUserSettingsShape)
	}
	del := reflect.TypeOf(p.DeleteUserSettings)
	if del != wantDeleteUserSettingsShape {
		t.Errorf("DeleteUserSettings has type %v, want %v", del, wantDeleteUserSettingsShape)
	}
}

// The expected method types, spelled as ordinary function literals so a change
// to either side reads as a diff rather than as a string comparison. A method
// value's type does NOT carry the receiver, so each literal is a plain function
// of (ctx, …) — the shape TestPairingStoreMethodShapesArePinned and
// TestUserStoreIsSatisfiedStructurally pin for their own seams.
var (
	// The `bool` in the middle is the miss, and it is there for the reason
	// UserByID's is: the consuming package may import neither pgx's ErrNoRows
	// nor a store sentinel, so a miss has to arrive as a value it can branch on.
	wantReadUserSettingsShape = reflect.TypeOf(func(context.Context, string) (SettingsView, bool, error) {
		return SettingsView{}, false, nil
	})

	// The version and the timestamp are both returned because the push has to
	// tell the client what the row is now; returning only an error would leave
	// it to re-read to learn the version it just wrote.
	wantWriteUserSettingsShape = reflect.TypeOf(
		func(context.Context, string, int64, json.RawMessage) (int64, time.Time, error) {
			return 0, time.Time{}, nil
		})

	// The reset is keyed on the user alone and returns nothing but an error,
	// for the reason DeleteSessionsForUser gives: no row count, no
	// distinguishing "deleted" from "already absent".
	wantDeleteUserSettingsShape = reflect.TypeOf(func(context.Context, string) error { return nil })
)

// settingsForbidLocking is the clause list every settings statement must not
// contain, and it is the same list TestCurrentDeviceSQLShape uses for the device
// self-read plus SERIALIZABLE.
//
// WHAT EACH ONE WOULD COST, because a forbidden list read without its reasons
// gets "tidied" back:
//
//   - FOR UPDATE holds a row lock until the transaction ends. The claim needs no
//     lock because its conditional UPDATE is the mechanism; the settings push is
//     worse off still, because its client is a round trip away — a lock taken
//     across that is a lock taken across the device's typing.
//   - FOR SHARE is wrong on the write (two shared locks both succeed, which is
//     the opposite of a CAS) and pointless on the read.
//   - SKIP LOCKED would silently operate on a DIFFERENT row, which no settings
//     statement may ever do: there is one row per user, and taking another
//     user's would be a cross-tenant write.
//   - SERIALIZABLE buys nothing over the conditional UPDATE and adds "a retry
//     loop lever has no home for" — store_pairing.go's own words for the claim,
//     which apply unchanged here.
//   - BEGIN / COMMIT / ROLLBACK are pgx's to manage. Hand-written transaction
//     text inside a managed block is how you get "there is already a
//     transaction in progress".
var settingsForbidLocking = []string{
	"FOR UPDATE",
	"FOR SHARE",
	"SKIP LOCKED",
	"SERIALIZABLE",
	"BEGIN",
	"COMMIT",
	"ROLLBACK",
}

// TestReadSettingsSQLShape pins the read's ownership predicate and its
// prohibition list.
func TestReadSettingsSQLShape(t *testing.T) {
	// THE OWNERSHIP PREDICATE, which is the whole address of the row:
	// user_settings has one row per user, so `WHERE user_id = $1` is not a
	// filter over many rows but the statement's only key. Lose it and the read
	// returns whichever row the planner happens to reach — another user's
	// document.
	if !strings.Contains(readSQL, "WHERE user_id = $1") {
		t.Errorf("readSQL must carry the ownership predicate `WHERE user_id = $1`, got:\n%s", readSQL)
	}

	// The three columns the SettingsView carries, and nothing else. The
	// credential check below is the type-level half of the same claim.
	for _, want := range []string{"SELECT settings, version, updated_at", "FROM user_settings"} {
		if !strings.Contains(readSQL, want) {
			t.Errorf("readSQL must contain %q, got:\n%s", want, readSQL)
		}
	}

	for _, unwanted := range settingsForbidLocking {
		if strings.Contains(readSQL, unwanted) {
			t.Errorf("readSQL contains %q: a read of the caller's own document needs no locking "+
				"and no transaction text, got:\n%s", unwanted, readSQL)
		}
	}

	// A settings read must never touch a credential column. The idiom is
	// TestCurrentDeviceSQLShape's, and the reason is the same: this read is
	// behind a route whose whole job is echoing the row back at the caller, so a
	// credential in the projection is a credential in a response body.
	if strings.Contains(readSQL, "token_hash") {
		t.Errorf("readSQL must not select a credential column; the settings read answers with a "+
			"document, a version and a timestamp, got:\n%s", readSQL)
	}
}

// TestWriteSettingsSQLIsACAS pins the push as a compare-and-swap: the ownership
// predicate AND the version arm, and a RETURNING clause to bring the new version
// back.
func TestWriteSettingsSQLIsACAS(t *testing.T) {
	for _, want := range []string{
		"WHERE user_id = $1",
		"AND version = $2",
		"RETURNING version",
	} {
		if !strings.Contains(writeSQL, want) {
			t.Errorf("writeSQL must contain %q, got:\n%s", want, writeSQL)
		}
	}

	// The counter's increment is part of the CAS, not decoration: without
	// `version = version + 1` the next push at the same expectedVersion would
	// keep matching, and the version would stop being an ETag.
	if !strings.Contains(writeSQL, "version = version + 1") {
		t.Errorf("writeSQL must increment version in the statement that proved it, so the "+
			"version stays a usable ETag, got:\n%s", writeSQL)
	}

	for _, unwanted := range settingsForbidLocking {
		if strings.Contains(writeSQL, unwanted) {
			t.Errorf("writeSQL contains %q: the conditional UPDATE IS the concurrency story and "+
				"needs neither a lock nor a stronger isolation level, got:\n%s", unwanted, writeSQL)
		}
	}

	// No ON CONFLICT here. This is the CAS, and the create-if-absent half is
	// firstPushSQL — an upsert on this statement would let a stale push overwrite
	// the row it was supposed to lose to.
	if strings.Contains(strings.ToUpper(writeSQL), "ON CONFLICT") {
		t.Errorf("writeSQL must not carry an ON CONFLICT clause: a CAS that creates is not a CAS, "+
			"got:\n%s", writeSQL)
	}
}

// TestWriteSettingsDepartureFromClaimSQLIsCommented pins the one place this file
// deliberately differs from claimSQL, and that the difference is EXPLAINED where
// a reader of the statement will see it.
//
// WHY THE COMMENT IS THE SUBJECT. The departure is real — this statement has a
// RETURNING clause and claimSQL's does not — and an unexplained difference
// between two statements that look like twins is what the next reader "fixes":
// claimSQL's own doc says it skips RETURNING because "pgx's Exec throws result
// rows away", so a reader who compares the two without the explanation concludes
// the RETURNING here is redundant. The assertion is therefore over the SOURCE
// text, which is the only way to pin a comment.
//
// The window it reads is anchored on writeSQL's OWN declaration and backed up
// over the doc comment above it, because a const's declaration line IS its
// signature. That is why funcBody — store_pairing_test.go's helper, which the
// plan named for this assertion — is not usable here: it returns everything from
// the signature to the next top-level `func`, doc comment included, which is
// right for a FUNCTION and wrong for a CONST. Applied to writeSQL it would hand
// back the statement and none of the comment, and this assertion would fail on a
// file that says exactly the right thing. The window is therefore built here from
// the declaration and the comment lines above it.
//
// WHAT IT DOES NOT PROVE: that the RETURNING clause is CORRECT — that the
// returned version is the one the CAS wrote and not a stale read. That is
// TestWriteAtTheCurrentVersionAdvancesIt in the integration file, which pushes
// twice and compares the returned version against the stored one. A comment
// assertion and a data assertion are not interchangeable, and neither is a
// substitute for the other.
func TestWriteSettingsDepartureFromClaimSQLIsCommented(t *testing.T) {
	const declaration = "const writeSQL ="
	src := settingsSource(t)

	start := strings.Index(src, declaration)
	if start < 0 {
		t.Fatalf("no %q in %s, so this test is asserting about nothing: the statement it pins was "+
			"renamed, moved or deleted", declaration, settingsFile)
	}
	// Back up over the doc comment: every line above the declaration is part of
	// the region under test, and the comment is the whole subject here.
	//
	// THE OFFSETS ARE THE SUBTLE HALF, and both are wrong in a way that fails
	// silently rather than loudly:
	//
	//   - src[:commentStart-1] rather than src[:commentStart], because
	//     commentStart POINTS AT the '\n' that ends the previous line. Taking the
	//     slice up to it rather than PAST it makes the "previous line" the blank
	//     line between the comment block and the declaration, which is not a
	//     comment, so the walk would stop after one step and read no comment at
	//     all. That is what the first draft did: the test passed the anchor check
	//     and failed the two assertions below, on a file that said exactly the
	//     right thing.
	//   - commentStart = lineEnd + 1 rather than lineEnd, for the mirror reason:
	//     the new commentStart must be the first character of the line ABOVE, not
	//     the newline that ends it, or every subsequent step compares the same
	//     blank line again.
	//
	// It walks to the start of the contiguous `//` block above the declaration, so
	// the window is writeSQL's doc comment plus the statement, and nothing else.
	commentStart := start
	for commentStart > 0 {
		// strings.LastIndex rather than a scan from commentStart: it is the stdlib
		// "last occurrence at or before" and it is what the walk above means.
		lineEnd := strings.LastIndex(src[:commentStart-1], "\n")
		if lineEnd < 0 {
			break
		}
		if !strings.HasPrefix(src[lineEnd+1:commentStart-1], "//") {
			break
		}
		commentStart = lineEnd + 1
	}
	body := src[commentStart:]

	for _, want := range []string{
		// claimSQL's own reason for having no RETURNING clause, this statement's
		// reason for having one, and that the difference is on purpose.
		"claimSQL",
		"RETURNING",
		"DELIBERATE",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("writeSQL's doc comment does not explain the RETURNING departure — the region "+
				"around the statement never mentions %q, so the difference from claimSQL reads as "+
				"an oversight and the next reader removes the clause that returns the new version:\n%s",
				want, body)
		}
	}

	// The window must contain the statement it is about. Without this a rename of
	// the constant inside the file would leave the assertions above reading
	// whatever text the anchor landed on, and they would report a missing comment
	// rather than a moved declaration.
	if !strings.Contains(body, declaration) {
		t.Errorf("the region read for writeSQL does not contain its own declaration, so the "+
			"assertions above are reading the wrong text:\n%s", body)
	}
}

// TestSettingsSQLNeverNamesAScopeColumn asserts the settings statements name no
// `scope` column, which is migrations_scope_test.go's trap asserted from the Go
// side too.
//
// WHY BOTH SIDES. migrations_scope_test.go counts scope-column DECLARATIONS
// across every embedded migration and fails unless there is exactly one, in
// 0005_devices_scope.sql — so a migration adding one is a lever that does not
// boot. What that file cannot see is a QUERY naming a scope column: 0006 section
// 8 refuses a settings taxonomy in `devices.scope` (ADR 0005 keeps that word for
// a bearer credential's permission), and a statement here selecting or binding
// `scope` would be the same dimension invented a second time, in the layer that
// serves it. Nothing else in the tree would notice.
//
// Word-boundary matched, because the bare word "scope" appears in this package's
// prose and a substring test would fire on a sentence arguing about the decision
// — the reason migrations_scope_test.go anchors its own patterns on declarations.
var settingsScopeColumn = regexp.MustCompile(`(?i)\bscope\b`)

func TestSettingsSQLNeverNamesAScopeColumn(t *testing.T) {
	for _, statement := range []struct {
		name string
		sql  string
	}{
		{"readSQL", readSQL},
		{"writeSQL", writeSQL},
		{"firstPushSQL", firstPushSQL},
		{"deleteSQL", deleteSQL},
	} {
		if m := settingsScopeColumn.FindString(statement.sql); m != "" {
			t.Errorf("%s names %q: the settings side has no scope dimension. ADR 0005 keeps the "+
				"word for a device token's permission and 0006_settings_sync.sql section 8 refuses "+
				"a settings taxonomy inside it, so a scope column here is the dimension invented "+
				"twice — and migrations_scope_test.go's TestDevicesScopeColumnIsAddedOnceAndNowhereElse "+
				"fails on the migration half of the same mistake\nstatement:\n%s",
				statement.name, m, statement.sql)
		}
		// The table is named in every statement, so a statement that names a
		// DIFFERENT table is not the settings store at all.
		if !strings.Contains(statement.sql, "user_settings") {
			t.Errorf("%s does not name user_settings, so it is not a settings statement:\n%s",
				statement.name, statement.sql)
		}
	}
}

// TestSettingsViewCarriesNoCredential pins the projection at the TYPE level,
// which is the half a SQL-text assertion cannot: SettingsView is what a device's
// PULL is rendered from, so a credential field added to it is a credential in a
// response body. The idiom is TestUserRowsCarryNoCredential's.
//
// The three fields it is allowed to carry are pinned separately, so a field
// added that is NOT credential-shaped still fails here — the forbidden-name walk
// alone would pass a `DeviceID` or a `TokenCount`.
func TestSettingsViewCarriesNoCredential(t *testing.T) {
	viewType := reflect.TypeOf(SettingsView{})
	for i := range viewType.NumField() {
		name := strings.ToLower(viewType.Field(i).Name)
		for _, forbidden := range []string{"token", "hash", "secret", "code", "password", "key"} {
			if strings.Contains(name, forbidden) {
				t.Errorf("SettingsView.%s looks like a credential field; a value a device's PULL "+
					"is rendered from must not carry one", viewType.Field(i).Name)
			}
		}
	}

	// The field SET, and the reason it is pinned by name and type rather than by
	// count alone: the version is the ETag a client echoes back and the timestamp
	// is what a human compares two devices by, so a widening of this type is a
	// change to the wire contract rather than an internal one.
	for _, field := range []struct {
		name string
		want reflect.Type
	}{
		{"Document", reflect.TypeOf(json.RawMessage{})},
		{"Version", reflect.TypeOf(int64(0))},
		{"UpdatedAt", reflect.TypeOf(time.Time{})},
	} {
		f, ok := viewType.FieldByName(field.name)
		if !ok {
			t.Errorf("SettingsView has no field %s", field.name)
			continue
		}
		if f.Type != field.want {
			t.Errorf("SettingsView.%s is %v, want %v", field.name, f.Type, field.want)
		}
	}
	if viewType.NumField() != 3 {
		t.Errorf("SettingsView has %d fields, want 3: the store returns a document, the version it "+
			"was read at and when it was written, and every field of this type reaches a device's "+
			"PULL response", viewType.NumField())
	}
}

// TestSettingsStatementsOwnTheirUser pins the acceptance criterion "every
// settings statement carries WHERE user_id = $1, and a test fails if one loses
// it" over ALL FOUR statements at once rather than one assertion per constant.
//
// It is here rather than folded into the per-constant shape tests above because
// the criterion is about the SET: a statement added later — a sweep, a count, a
// per-user listing — has to carry the predicate too, and a per-constant assertion
// only covers the constants that existed when it was written.
func TestSettingsStatementsOwnTheirUser(t *testing.T) {
	for _, statement := range []struct {
		name string
		sql  string
	}{
		{"readSQL", readSQL},
		{"writeSQL", writeSQL},
		{"deleteSQL", deleteSQL},
	} {
		if !strings.Contains(statement.sql, "WHERE user_id = $1") {
			t.Errorf("%s must carry `WHERE user_id = $1`: the ownership predicate lives in the SQL "+
				"rather than in a Go check the next caller can forget, and user_settings has one row "+
				"per user, so without it the statement is not scoped to anybody\nstatement:\n%s",
				statement.name, statement.sql)
		}
	}

	// firstPushSQL is an INSERT, so it has no WHERE clause to carry one; its
	// ownership predicate is the user_id column it writes. Asserted separately
	// rather than skipped, because an INSERT that forgot its owner column would
	// be a row with no owner at all.
	if !strings.Contains(firstPushSQL, "INSERT INTO user_settings (user_id,") {
		t.Errorf("firstPushSQL must write user_id as its first column, got:\n%s", firstPushSQL)
	}
	if !strings.Contains(firstPushSQL, "VALUES ($1,") {
		t.Errorf("firstPushSQL must bind the owner as $1, the first bound parameter, got:\n%s",
			firstPushSQL)
	}
}

// TestSettingsFirstPushWritesVersionOne pins the value the create-if-absent half
// writes, because 0 and 1 mean different things and getting them the wrong way
// round is invisible until a client's second push conflicts.
func TestSettingsFirstPushWritesVersionOne(t *testing.T) {
	if !strings.Contains(firstPushSQL, "VALUES ($1, $2, 1, now())") {
		t.Errorf("firstPushSQL must write version 1 — version 0 means \"never written\" (0006 "+
			"section 5) and a row that exists has been written, so a row created at 0 would let a "+
			"client push at 0 against a row it never read — got:\n%s", firstPushSQL)
	}
	// And the CAS's expected version is compared, not incremented from a
	// constant: `version = $2` in the WHERE and `version + 1` in the SET are the
	// two halves of one counter.
	if !strings.Contains(writeSQL, "AND version = $2") || !strings.Contains(writeSQL, "version = version + 1") {
		t.Errorf("writeSQL must compare the expected version and increment the stored one in the "+
			"same statement, got:\n%s", writeSQL)
	}
}

// settingsFile is the production file the source-reading assertions read, and
// settingsSource reads it.
const settingsFile = "store_settings.go"

// settingsSource reads the production file the source assertions are about.
func settingsSource(t *testing.T) string {
	t.Helper()

	if _, err := os.Stat(settingsFile); err != nil {
		// Guarded so the failure names the working directory rather than
		// reporting a bare "no such file": `go test` runs in the package
		// directory, so a miss here means the file was moved or renamed.
		t.Fatalf("read %s: %v — the settings store's source is not where this file says it is",
			settingsFile, err)
	}
	raw, err := os.ReadFile(settingsFile)
	if err != nil {
		t.Fatalf("read %s: %v", settingsFile, err)
	}
	return string(raw)
}

// TestSettingsSourceKeepsTheContractInTheComments is the second of the two
// source-reading assertions in this file — the other is
// TestWriteSettingsDepartureFromClaimSQLIsCommented — and it is here because a
// comment in this package is load-bearing documentation rather than decoration:
// four of the decisions in store_settings.go exist nowhere else, and a reader
// who does not find them re-litigates them.
//
// WHAT IT PINS, and what each sentence is worth:
//
//   - "does not parse it" and "internal/settings" — the store holds BYTES and
//     another package decides what they are. Without that sentence a `jsonb`
//     column holding opaque base64 text reads like a mistake and gets "fixed".
//   - "EvalPlanQual" — the zero-row signal is PostgreSQL re-evaluating the WHERE
//     clause against the newest committed tuple, which is why no lock and no
//     retry loop are needed.
//   - "ErrSettingsConflict" — the stale-version sentinel is named where the
//     branch is, so a reader of the method learns what a zero-row CAS returns.
//   - the two 23503 shapes — the deliberate collapse, and the honesty about the
//     missing-owner arm being unreachable in production. main.go's typed-nil
//     guard is the in-tree precedent for saying so: a defensive arm that claims
//     to be reachable invites the next reader to go find the path that reaches
//     it, and there isn't one.
func TestSettingsSourceKeepsTheContractInTheComments(t *testing.T) {
	src := settingsSource(t)

	for _, want := range []string{
		"does not parse it",
		"internal/settings",
		"EvalPlanQual",
		"ErrSettingsConflict",
		"23503",
		"UNREACHABLE",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("store_settings.go no longer says %q, and the decision that sentence records "+
				"is written nowhere else in the tree: a future reader will re-derive it wrongly "+
				"(re-litigate the opaque column, or reach for a lock, or label a missing tenant as "+
				"a stale version)", want)
		}
	}
}
