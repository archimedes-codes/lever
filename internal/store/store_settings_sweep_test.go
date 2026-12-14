package store

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The pins for the re-wrap walk: listUserSettingsAfterSQL, ListUserSettingsAfter
// and UserSettingsRow.
//
// It is split from store_settings_test.go, not appended to it, for the same
// reason internal/server/settings_log_test.go is split from
// handlers_settings_test.go: the file was past AGENTS.md's 600-line tripwire, so
// "a file you are about to grow past ~600 lines is split in the same commit that
// grows it" applies to tests exactly as it applies to production files. This is
// a different SUBJECT as well — the operator-scoped walk against the
// tenant-scoped methods the other file pins — and everything here runs with no
// database, like its twin rather than like store_settings_integration_test.go.
//
// The shape of these pins follows store_settings_test.go's idiom: read the SQL
// constants as text, and where a decision exists only in a comment, assert the
// sentence survives (the source-reading shape
// TestSettingsSourceKeepsTheContractInTheComments uses).

// TestListUserSettingsAfterHasNoOwnershipPredicateOnPurpose pins the statement's
// shape AND its intent: the missing `WHERE user_id = $1` is a decision, not an
// oversight, and a future reader who "fixes" it by adding the predicate breaks
// the re-wrap, while a future reader who copies the statement for another
// operator query breaks the tenant boundary.
func TestListUserSettingsAfterHasNoOwnershipPredicateOnPurpose(t *testing.T) {
	for _, want := range []string{
		"WHERE user_id > $1",
		"ORDER BY user_id",
		"LIMIT $2",
	} {
		if !strings.Contains(listUserSettingsAfterSQL, want) {
			t.Errorf("listUserSettingsAfterSQL must contain %q, got:\n%s", want, listUserSettingsAfterSQL)
		}
	}
	// Keyset, not OFFSET: an OFFSET-paged walk skips or repeats rows under a
	// concurrent insert. The absence is the pin.
	if strings.Contains(listUserSettingsAfterSQL, "OFFSET") {
		t.Errorf("listUserSettingsAfterSQL must be keyset-paged on user_id and must not use "+
			"OFFSET — a concurrent insert would shift every later page:\n%s", listUserSettingsAfterSQL)
	}

	// And the decision is WRITTEN DOWN in the production file, the way
	// TestSettingsSourceKeepsTheContractInTheComments asserts its own six
	// sentences: the missing predicate exists nowhere in the SQL, so the only
	// thing that stops the next reader treating it as a hole is the comment that
	// says it is deliberate.
	src := settingsSource(t)
	for _, want := range []string{
		"THE MISSING PREDICATE IS A DECISION, NOT AN OVERSIGHT",
		"NO NEW INDEX",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("store_settings.go no longer says %q, and the decision that sentence records "+
				"is written nowhere else in the tree: the next reader will either add the ownership "+
				"predicate to the walk (breaking the re-wrap) or add a duplicate index on user_id "+
				"(costing write amplification, permanently, because migrations.Down is "+
				"DownUnsupported)", want)
		}
	}
}

// TestListUserSettingsAfterRejectsANonPositiveLimit pins the guard order
// ListUserSettingsAfter documents: the limit check runs BEFORE the pool check, so
// a bad limit is reported even on a poolless *PG — a caller bug surfaces as a
// caller bug instead of being masked by the deployment fact.
//
// This is the pin the guard order buys, and the reason it runs against a poolless
// &PG{}: with the conventional order (pool first) the same call would return
// ErrDisabled and the limit check would be untestable with no database at all.
// The errors.Is(err, ErrDisabled) assertion below is the proof the check happens
// before the pool check, not merely somewhere in the method.
func TestListUserSettingsAfterRejectsANonPositiveLimit(t *testing.T) {
	p := &PG{} // poolless on purpose: the limit must be rejected without a database
	for _, limit := range []int{0, -1, math.MinInt} {
		_, err := p.ListUserSettingsAfter(t.Context(), "", limit)
		if err == nil {
			t.Fatalf("ListUserSettingsAfter(limit=%d) returned no error, want the limit rejection",
				limit)
		}
		if errors.Is(err, ErrDisabled) {
			t.Errorf("ListUserSettingsAfter(limit=%d) returned ErrDisabled, want the limit error: "+
				"a non-positive limit is a caller bug and a nil pool is a deployment fact, and the "+
				"caller's bug must be reported before the deployment fact can mask it, got: %v",
				limit, err)
		}
		if !strings.Contains(err.Error(), "limit must be positive") {
			t.Errorf("ListUserSettingsAfter(limit=%d) error does not name the limit problem: %v",
				limit, err)
		}
	}
}

// TestUserSettingsRowCarriesTheOwnerAndNothingElse pins the row type the
// re-wrap reads: four fields, the owner among them, and no credential-shaped
// name — the forbidden-name walk is TestSettingsViewCarriesNoCredential's, and
// it can be REUSED verbatim because UserID contains none of the forbidden names,
// which is exactly why adding that field to UserSettingsRow instead of to
// SettingsView needed no new vocabulary.
func TestUserSettingsRowCarriesTheOwnerAndNothingElse(t *testing.T) {
	rowType := reflect.TypeOf(UserSettingsRow{})
	if rowType.NumField() != 4 {
		t.Errorf("UserSettingsRow has %d fields, want 4: the owner alongside the document, version "+
			"and timestamp SettingsView carries — a field added here is a field the re-wrap walks, "+
			"so a widening is a change to the sweep's contract", rowType.NumField())
	}
	for _, want := range []struct {
		name string
		typ  reflect.Type
	}{
		{"UserID", reflect.TypeOf("")},
		{"Document", reflect.TypeOf(json.RawMessage{})},
		{"Version", reflect.TypeOf(int64(0))},
		{"UpdatedAt", reflect.TypeOf(time.Time{})},
	} {
		f, ok := rowType.FieldByName(want.name)
		if !ok {
			t.Errorf("UserSettingsRow has no field %s", want.name)
			continue
		}
		if f.Type != want.typ {
			t.Errorf("UserSettingsRow.%s is %v, want %v", want.name, f.Type, want.typ)
		}
	}
	for i := range rowType.NumField() {
		name := strings.ToLower(rowType.Field(i).Name)
		for _, forbidden := range []string{"token", "hash", "secret", "code", "password", "key"} {
			if strings.Contains(name, forbidden) {
				t.Errorf("UserSettingsRow.%s looks like a credential field; the walk returns "+
					"stored settings rows and must not carry a credential-shaped name", rowType.Field(i).Name)
			}
		}
	}
}

// TestSettingsSweepIsAbsentFromTheStoreInterface pins why the walk lives on *PG
// and not on Store: Disabled gains no stubs, so "the server boots with no
// Postgres" holds by construction rather than by ErrDisabled returns someone
// could forget to write.
//
// The in-tree precedent is TestSessionMethodsAreAbsentFromTheStoreInterface
// (store_sessions_lifecycle_integration_test.go:563-592), which states the
// reason in the words reused here and does the same reflect + MethodByName
// absence check. TWO DELIBERATE DIFFERENCES from it: (a) this pin lives in an
// UNTAGGED file, because the property needs no database and the precedent's
// `integration` tag keeps its pin out of `make test-unit`; (b) the positive half
// the precedent has — *PG still satisfying Store after gaining a fourth method —
// is pinned here at COMPILE time as well, by the var _ assignment below.
func TestSettingsSweepIsAbsentFromTheStoreInterface(t *testing.T) {
	// The compile-time half: *PG must still satisfy Store with the fourth method
	// in place. If a future card adds ListUserSettingsAfter to Store and a stub
	// to Disabled, this line still compiles — the absence loop below fails first.
	var _ Store = (*PG)(nil)

	storeIface := reflect.TypeOf((*Store)(nil)).Elem()
	if _, ok := storeIface.MethodByName("ListUserSettingsAfter"); ok {
		t.Error("Store has a ListUserSettingsAfter method; the settings methods belong on *PG so " +
			"Disabled gains no stub and store.Store stays unchanged")
	}
}
