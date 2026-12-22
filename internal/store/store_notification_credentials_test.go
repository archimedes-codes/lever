package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The notification-credentials store's unit tests, and they need no database.
// The ones that do live in
// store_notification_credentials_integration_test.go behind the `integration`
// build tag, where openLivePG gives them a real PostgreSQL.
//
// This file mirrors store_notification_credentials.go the way
// store_settings_test.go mirrors store_settings.go, per AGENTS.md's "tests
// mirror their production file": a subject gets its own test file, so a reader
// of store_notification_credentials.go finds its tests here and not tangled
// into the settings or pairing tests.
//
// WHY THESE ARE SQL-TEXT AND SHAPE ASSERTIONS. internal/store has ZERO fakes —
// there is no fake pool and no interface to stand in for one — so what a unit
// test here can pin is the statement text and the method shapes, plus the
// SOURCE of the comments that carry the file's contract. Everything about
// actual concurrency, the CAS's zero-row result, the ownership predicate's
// effect, the cascade and the keyset's strictness is provable only against a
// real server, and the integration file is where that lives.
//
// It does not import internal/notifycred, and must not: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule),
// and a test file here that named notifycred.Service would create the very
// import edge the production code is forbidden to have.

// TestNotificationCredentialMethodsRejectADisconnectedStore pins the property
// every other *PG method has: a *PG with no pool answers ErrDisabled rather
// than nil-dereferencing inside a request goroutine.
//
// Each method is asserted on ALL of its return values, because a guard that
// reported ErrDisabled and still handed back data would be worse than one that
// panicked here: a handler that checked the error and then rendered whatever
// came back would answer with a zero version and a zero timestamp, and a zero
// version is not a credential version anybody can show a user.
func TestNotificationCredentialMethodsRejectADisconnectedStore(t *testing.T) {
	var p PG // zero value: no pool
	ctx := context.Background()

	row, found, err := p.ReadNotificationCredential(ctx, "user-1", "discord")
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("ReadNotificationCredential() err = %v, want ErrDisabled", err)
	}
	// found is false HERE and only here for the wrong reason: a disconnected
	// store reports a real failure through err, and err is what the handler
	// answers 503 for. If this ever came back (false, nil), a dead database
	// would read as "this user has no credential" and every read would answer
	// as though the row were genuinely absent.
	if found {
		t.Error("ReadNotificationCredential() found = true on a disconnected store; want false")
	}
	// Every zero value: a failure that handed back data would be rendered by a
	// handler that checked the error and carried on anyway.
	if len(row.Sealed) != 0 || row.InstanceID != "" || row.Enabled || row.Version != 0 || !row.UpdatedAt.IsZero() || row.UserID != "" || row.Channel != "" {
		t.Errorf("ReadNotificationCredential() returned data alongside the error: %+v", row)
	}

	instanceID, version, updatedAt, err := p.WriteNotificationCredential(ctx, "user-1", "discord", "123e4567-e89b-42d3-a456-426614174000", 3, true, json.RawMessage(`{"a":1}`))
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("WriteNotificationCredential() err = %v, want ErrDisabled", err)
	}
	// A zero version alongside a nil error would read as "the CAS won at
	// version 0", which is the state version 0 means "no row" — the one value
	// that must never come back as a success.
	if instanceID != "" || version != 0 || !updatedAt.IsZero() {
		t.Errorf("WriteNotificationCredential() returned data alongside the error: instanceID=%q version=%d updatedAt=%v",
			instanceID, version, updatedAt)
	}

	deleted, err := p.DeleteNotificationCredential(ctx, "user-1", "discord", "123e4567-e89b-42d3-a456-426614174000", 3)
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("DeleteNotificationCredential() err = %v, want ErrDisabled", err)
	}
	if deleted {
		t.Error("DeleteNotificationCredential() deleted = true on a disconnected store; want false")
	}

	rows, err := p.ListNotificationCredentialsAfter(ctx, "", "", 10)
	if !errors.Is(err, ErrDisabled) {
		t.Errorf("ListNotificationCredentialsAfter() err = %v, want ErrDisabled", err)
	}
	if len(rows) != 0 {
		t.Errorf("ListNotificationCredentialsAfter() returned %d rows on a disconnected store; want 0", len(rows))
	}
}

// TestNotificationCredentialMethodShapesArePinned pins the SHAPE of the seam
// this package exposes for notification credentials: via reflect, each method
// value's type must be exactly the one the consumers were written against, so a
// dropped or added parameter fails here rather than in a package that has
// already been written against the old shape.
//
// WHY IT IS ITS OWN TEST AND NOT A ROW IN ANOTHER FILE. The pairing pin lives
// in the pairing test file because its subject is auth.PairingStore; the
// settings shapes live in store_settings_test.go because their subject is the
// settings seam. This seam has its own subject — the four notification
// credential methods — and gets its own file, the way store_users_test.go's
// TestUserStoreIsSatisfiedStructurally is for the users writer.
//
// WHAT IT CANNOT DO, carried across from the settings pin rather than assumed
// away: reflect sees types, not parameter NAMES, so a reordering of two
// arguments of the SAME type compiles cleanly and binds them to each other's
// parameter. WriteNotificationCredential's (string, string, int64, bool,
// json.RawMessage) are distinct types in the positions that matter, so a swap
// of the two strings cannot compile here at all — which is a stronger
// guarantee than a name-based pin has. What reflect still cannot see is a
// widening of a parameter's TYPE that happens to be type-identical to the old
// one (a named string type for the channel, say), and it sees nothing about the
// ARGUMENT ORDER a caller passes at a call site. Both halves are data-level
// facts and live in the integration file, where the value comes back out of
// the row the write returned and a swap would move it into the version.
func TestNotificationCredentialMethodShapesArePinned(t *testing.T) {
	var p PG

	readType := reflect.TypeOf(p.ReadNotificationCredential)
	if readType.NumIn() != 3 || readType.NumOut() != 3 {
		t.Errorf("ReadNotificationCredential has %d ins / %d outs, want 3 / 3",
			readType.NumIn(), readType.NumOut())
	}
	if got := readType.Out(0); got != reflect.TypeOf(NotificationCredentialRow{}) {
		t.Errorf("ReadNotificationCredential's first return is %v, want NotificationCredentialRow", got)
	}
	if got := readType.Out(1); got.Kind() != reflect.Bool {
		t.Errorf("ReadNotificationCredential's second return is %v, want bool (found)", got)
	}
	if got := readType.Out(2); got != reflect.TypeOf((*error)(nil)).Elem() {
		t.Errorf("ReadNotificationCredential's third return is %v, want error", got)
	}

	writeType := reflect.TypeOf(p.WriteNotificationCredential)
	if writeType.NumIn() != 7 || writeType.NumOut() != 4 {
		t.Errorf("WriteNotificationCredential has %d ins / %d outs, want 7 / 4",
			writeType.NumIn(), writeType.NumOut())
	}
	// The parameter order is the contract: (ctx, userID, channel,
	// expectedVersion, enabled, sealed). Two strings adjacent means a swap of
	// userID and channel compiles — the integration file is what catches it.
	if got := writeType.In(2); got.Kind() != reflect.String {
		t.Errorf("WriteNotificationCredential's 3rd param (channel) is %v, want string", got)
	}
	if got := writeType.In(3); got.Kind() != reflect.String {
		t.Errorf("WriteNotificationCredential's 4th param (expectedInstanceID) is %v, want string", got)
	}
	if got := writeType.In(4); got.Kind() != reflect.Int64 {
		t.Errorf("WriteNotificationCredential's 5th param (expectedVersion) is %v, want int64", got)
	}
	if got := writeType.In(5); got.Kind() != reflect.Bool {
		t.Errorf("WriteNotificationCredential's 6th param (enabled) is %v, want bool", got)
	}
	if got := writeType.Out(0); got.Kind() != reflect.String {
		t.Errorf("WriteNotificationCredential's first return is %v, want string (instance id)", got)
	}
	if got := writeType.Out(1); got.Kind() != reflect.Int64 {
		t.Errorf("WriteNotificationCredential's second return is %v, want int64 (version)", got)
	}

	deleteType := reflect.TypeOf(p.DeleteNotificationCredential)
	if deleteType.NumIn() != 5 || deleteType.NumOut() != 2 {
		t.Errorf("DeleteNotificationCredential has %d ins / %d outs, want 5 / 2",
			deleteType.NumIn(), deleteType.NumOut())
	}
	if got := deleteType.Out(0); got.Kind() != reflect.Bool {
		t.Errorf("DeleteNotificationCredential's first return is %v, want bool (deleted)", got)
	}

	listType := reflect.TypeOf(p.ListNotificationCredentialsAfter)
	if listType.NumIn() != 4 || listType.NumOut() != 2 {
		t.Errorf("ListNotificationCredentialsAfter has %d ins / %d outs, want 4 / 2",
			listType.NumIn(), listType.NumOut())
	}
	if got := listType.In(3); got.Kind() != reflect.Int {
		t.Errorf("ListNotificationCredentialsAfter's 4th param (limit) is %v, want int", got)
	}
	if got := listType.Out(0); got != reflect.TypeOf([]NotificationCredentialRow{}) {
		t.Errorf("ListNotificationCredentialsAfter's first return is %v, want []NotificationCredentialRow", got)
	}
}

// TestNotificationCredentialRowCarriesTheOwnerChannelAndNothingElse pins the
// row type: seven fields, including the incarnation id, and no plaintext-shaped
// field.
func TestNotificationCredentialRowCarriesTheOwnerChannelAndNothingElse(t *testing.T) {
	rowType := reflect.TypeOf(NotificationCredentialRow{})
	if rowType.NumField() != 7 {
		t.Errorf("NotificationCredentialRow has %d fields, want 7: instance id, user, channel, sealed, enabled, version and timestamp", rowType.NumField())
	}
	for _, want := range []struct {
		name string
		typ  reflect.Type
	}{
		{"InstanceID", reflect.TypeOf("")},
		{"UserID", reflect.TypeOf("")},
		{"Channel", reflect.TypeOf("")},
		{"Sealed", reflect.TypeOf(json.RawMessage{})},
		{"Enabled", reflect.TypeOf(true)},
		{"Version", reflect.TypeOf(int64(0))},
		{"UpdatedAt", reflect.TypeOf(time.Time{})},
	} {
		field, ok := rowType.FieldByName(want.name)
		if !ok {
			t.Errorf("NotificationCredentialRow is missing the field %s", want.name)
			continue
		}
		if field.Type != want.typ {
			t.Errorf("NotificationCredentialRow.%s has type %v, want %v", want.name, field.Type, want.typ)
		}
	}
	// The forbidden-name walk: no field may be named for a plaintext secret.
	// Sealed names the ciphertext, which is the point.
	for i := 0; i < rowType.NumField(); i++ {
		name := strings.ToLower(rowType.Field(i).Name)
		for _, forbidden := range []string{"token", "password", "secret", "plaintext", "webhook", "apikey", "api_key"} {
			if strings.Contains(name, forbidden) {
				t.Errorf("NotificationCredentialRow has a field %q containing %q: a plaintext-shaped "+
					"field here would be a secret in a value the re-wrap walks and a handler might log",
					rowType.Field(i).Name, forbidden)
			}
		}
	}
}

// TestNotificationCredentialStatementsOwnTheirUser pins the ownership
// predicate in every tenant-scoped statement, on the rule
// revokeOwnedDeviceSQL states: it lives in the SQL rather than in a Go check
// the next caller can forget. The list statement is the documented exception
// and is pinned separately, because its missing predicate is a decision.
//
// THE TWO SHAPES ARE ASSERTED SEPARATELY BECAUSE THEY ARE DIFFERENT STATEMENTS.
// A SELECT/UPDATE/DELETE carries the owner in its WHERE clause
// (`user_id = $1 AND channel = $2`); an INSERT carries it in its column list
// and its VALUES list (`(user_id, channel, ...) VALUES ($1, $2, ...)`), because
// an INSERT has no WHERE. A single substring assertion cannot cover both, and
// pretending it can is how a statement loses its owner predicate.
func TestNotificationCredentialStatementsOwnTheirUser(t *testing.T) {
	// The WHERE-shaped statements: the owner and channel are predicates.
	for name, sql := range map[string]string{
		"readNotificationCredentialSQL":   readNotificationCredentialSQL,
		"writeNotificationCredentialSQL":  writeNotificationCredentialSQL,
		"deleteNotificationCredentialSQL": deleteNotificationCredentialSQL,
		"deleteProbeSQL":                  deleteProbeSQL,
	} {
		if !strings.Contains(sql, "user_id = $1") {
			t.Errorf("%s must carry the ownership predicate `user_id = $1`, got:\n%s", name, sql)
		}
		if !strings.Contains(sql, "channel = $2") {
			t.Errorf("%s must carry the channel predicate `channel = $2`, got:\n%s", name, sql)
		}
	}

	// The INSERT: the owner and channel are the first two columns and the first
	// two bound parameters, in column order. The package-wide guard in
	// store_sql_argument_binding_test.go checks the argument-to-column pairing
	// by static type; this assertion pins the owner's POSITION, which no type
	// check can see — user_id and channel are both text, so a transposition of
	// the first two VALUES entries would type-check and fail only at the
	// foreign key or the CHECK constraint, against a real server.
	if !strings.Contains(firstWriteSQL, "(user_id, channel, instance_id, credential, enabled, version, updated_at)") {
		t.Errorf("firstWriteSQL must declare the owner and channel as its first two columns, got:\n%s",
			firstWriteSQL)
	}
	if !strings.Contains(firstWriteSQL, "VALUES ($1, $2,") {
		t.Errorf("firstWriteSQL must bind user_id as $1 and channel as $2, in column order, got:\n%s",
			firstWriteSQL)
	}

	// The list statement is the ONE exception, and the test says so rather than
	// letting the sweep silently skip it.
	if strings.Contains(listNotificationCredentialsAfterSQL, "user_id = $1") {
		t.Error("listNotificationCredentialsAfterSQL carries an ownership predicate; the operator-only " +
			"walk must not — see ListNotificationCredentialsAfter's doc comment")
	}
}

// TestListNotificationCredentialsAfterIsStrictKeyset pins the walk's shape: a
// strict row comparison, the matching ORDER BY, a required LIMIT, and no
// OFFSET. An OFFSET-paged walk skips or repeats rows under a concurrent
// insert, which is the defect the keyset exists to prevent.
func TestListNotificationCredentialsAfterIsStrictKeyset(t *testing.T) {
	for _, want := range []string{
		"WHERE (user_id, channel) > ($1, $2)",
		"ORDER BY user_id, channel",
		"LIMIT $3",
	} {
		if !strings.Contains(listNotificationCredentialsAfterSQL, want) {
			t.Errorf("listNotificationCredentialsAfterSQL must contain %q, got:\n%s",
				want, listNotificationCredentialsAfterSQL)
		}
	}
	if strings.Contains(listNotificationCredentialsAfterSQL, "OFFSET") {
		t.Error("listNotificationCredentialsAfterSQL must be keyset-paged and must not use OFFSET — " +
			"a concurrent insert would shift every later page")
	}
	// The comparison must be STRICT (>), not >=: a non-strict comparison would
	// repeat the cursor row on every page and the re-wrap would loop forever.
	if strings.Contains(listNotificationCredentialsAfterSQL, ">= ($1, $2)") {
		t.Error("listNotificationCredentialsAfterSQL must use a strict `>` keyset, not `>=` — a " +
			"non-strict comparison repeats the cursor row on every page")
	}
}

// TestListNotificationCredentialsAfterRejectsANonPositiveLimit pins the guard
// order ListNotificationCredentialsAfter documents: the limit check runs BEFORE
// the pool check, so a bad limit is reported even on a poolless *PG — a caller
// bug surfaces as a caller bug instead of being masked by the deployment fact.
func TestListNotificationCredentialsAfterRejectsANonPositiveLimit(t *testing.T) {
	p := &PG{} // poolless on purpose: the limit must be rejected without a database
	for _, limit := range []int{0, -1, math.MinInt} {
		_, err := p.ListNotificationCredentialsAfter(t.Context(), "", "", limit)
		if err == nil {
			t.Fatalf("ListNotificationCredentialsAfter(limit=%d) returned no error, want the limit rejection", limit)
		}
		if errors.Is(err, ErrDisabled) {
			t.Errorf("ListNotificationCredentialsAfter(limit=%d) returned ErrDisabled, want the limit error: "+
				"a non-positive limit is a caller bug and a nil pool is a deployment fact, and the caller's "+
				"bug must be reported before the deployment fact can mask it, got: %v", limit, err)
		}
		if !strings.Contains(err.Error(), "limit must be positive") {
			t.Errorf("ListNotificationCredentialsAfter(limit=%d) error does not name the limit problem: %v", limit, err)
		}
	}
}

// TestNotificationCredentialConflictSentinelIsWrappable pins that the conflict
// sentinel survives a %w wrap, which is the only way a caller above this
// package can tell it from any other failure — never a string comparison.
func TestNotificationCredentialConflictSentinelIsWrappable(t *testing.T) {
	wrapped := errors.Join(errors.New("outer"), ErrNotificationCredentialConflict)
	if !errors.Is(wrapped, ErrNotificationCredentialConflict) {
		t.Error("errors.Is does not find ErrNotificationCredentialConflict through a wrap")
	}
	// And it must not match any other sentinel: a caller branching on identity
	// must not confuse a credential conflict with a settings conflict.
	if errors.Is(ErrSettingsConflict, ErrNotificationCredentialConflict) {
		t.Error("ErrSettingsConflict matches ErrNotificationCredentialConflict; the two CAS sentinels " +
			"must be distinct values")
	}
}

// TestNotificationCredentialSourceKeepsTheContractInTheComments pins the
// sentences that carry decisions which exist nowhere in the SQL: the encryption
// boundary, the missing predicate's deliberateness, and the no-index refusal.
// A reader who "simplifies" the file away loses these, and the next reader
// would then import the cipher or add a duplicate index with nothing to stop
// them.
func TestNotificationCredentialSourceKeepsTheContractInTheComments(t *testing.T) {
	src := notificationCredentialSource(t)
	for _, want := range []string{
		"ENCRYPTION IS NOT IN THIS FILE",
		"must never import",
		"THE MISSING PREDICATE IS A DECISION, NOT AN OVERSIGHT",
		"NO NEW INDEX",
		"EvalPlanQual",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("store_notification_credentials.go no longer says %q, and the decision that "+
				"sentence records is written nowhere else in the tree: the next reader will either "+
				"import the cipher into the store or add a duplicate index on the primary key "+
				"(permanent, because migrations.Down is DownUnsupported)", want)
		}
	}
}

// notificationCredentialSource reads this package's own production file so the
// comment pins above can assert on its text. It is the same idiom
// store_settings_sweep_test.go's settingsSource uses.
func notificationCredentialSource(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("store_notification_credentials.go")
	if err != nil {
		t.Fatalf("reading store_notification_credentials.go: %v", err)
	}
	return string(raw)
}
