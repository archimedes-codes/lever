//go:build integration

// The end-to-end proof for `lever rewrap`: three users seeded under the OLD
// master key, the walk run against the real database, and all three rows
// opening under the NEW key with their plaintext intact while the old key
// refuses them. This is the shape ADR 0006 predicted
// (0006-settings-sync.md:342-343) measured against live Postgres rather than
// against the unit-test fake.
//
// THIS FILE DEVIATES FROM internal/store's IDIOM ON PURPOSE. internal/store's
// integration helpers t.Skip when LEVER_DATABASE_URL is unset
// (store_pairing_integration_test.go:59-62); this package does not — its
// integration tests t.Fatalf on a bad LEVER_DATABASE_URL, and matching that
// keeps cmd/lever internally consistent. A Skip here would let a misconfigured
// CI job report green on a test that never ran, which is the opposite of what
// an operator tool's end-to-end proof is for. (The fixture this test rides on,
// buildMigratedLiveApp in devices_test.go, predates that convention and still
// Skips; this test's own check runs BEFORE the fixture, so the Fatalf wins.)
//
// The fixtures come from devices_test.go: devicesTestSchema and
// devicesTestURL own the private schema, buildMigratedLiveApp returns a
// migrated *store.PG in it, and testConfigWithURL builds the admin config.
// This is a separate file rather than an append to devices_test.go because
// that file is at 588 lines — near AGENTS.md's 600-line tripwire — and the
// re-wrap is a different subject anyway.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/settings"
)

// rewrapFixtureKey decodes a fixture key, reporting failure through the
// error it returns rather than a t.Fatalf inside a helper — the helper is
// called from a t.Fatalf site, so the message lands there with its context.
func rewrapFixtureKey(t *testing.T, value string) ([]byte, error) {
	t.Helper()
	key := decodeMasterKey(value)
	if key == nil {
		return nil, fmt.Errorf("fixture key of %d characters is not a master key", len(value))
	}
	return key, nil
}

// rewrapRowsDoc is the per-user plaintext document. It carries the user id so
// a cross-user mix-up (the AAD binds user_id, so it cannot actually happen)
// would show up as a plaintext mismatch rather than a decrypt error.
func rewrapRowsDoc(userID string) string {
	return `{"owner":"` + userID + `","theme":"dark"}`
}

// TestRewrapWalkMovesEveryRowUnderTheNewKeyAgainstALiveDatabase seeds three
// users' documents under the OLD key through the real store, runs the walk
// end to end, and asserts the four properties the done-when names: every row
// opens under the new key, every plaintext is intact, and every row refuses
// the old key.
func TestRewrapWalkMovesEveryRowUnderTheNewKeyAgainstALiveDatabase(t *testing.T) {
	// The package's convention, not internal/store's: a bad
	// LEVER_DATABASE_URL is a Fatalf, not a Skip — see the file header.
	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Fatalf("LEVER_DATABASE_URL is unset: this package's integration tests " +
			"fail rather than skip on a missing database URL, per devices_test.go's " +
			"convention (internal/store's t.Skip idiom is deliberately not followed here)")
	}

	ctx := t.Context()
	pg := buildMigratedLiveApp(t)

	// decodeMasterKey returns nil on a shape it does not accept, and the
	// error it would carry names no value — the rule every error in this
	// tool follows.
	oldKey, err := rewrapFixtureKey(t, rewrapRowsOldKey)
	if err != nil {
		t.Fatalf("the old fixture key must decode: %v", err)
	}
	newKey, err := rewrapFixtureKey(t, rewrapRowsNewKey)
	if err != nil {
		t.Fatalf("the new fixture key must decode: %v", err)
	}

	// Three users, three documents, seeded under the OLD key through the real
	// store. The first push at version 0 creates each row at version 1, the
	// shape a real deployment's rows are in on the day the key leaks.
	const userCount = 3
	userIDs := make([]string, 0, userCount)
	docs := make([]string, 0, userCount)
	for i := range userCount {
		userID := "rewrap-rows-user-" + string(rune('a'+i))
		// THE GUARD IS THE SCHEMA DROP, and it is not in this line's subject.
		// buildMigratedLiveApp runs DROP SCHEMA IF EXISTS … CASCADE; CREATE
		// SCHEMA … on every call (devices_test.go) and drops the schema again in
		// t.Cleanup, so between repetitions of -count the users table does not
		// exist and migrations.Up re-creates it. Nothing survives a run, so no
		// row can outlive its run to collide with the next one.
		//
		// What is left in this Sprintf guards only ROWS: userID is the local
		// derived from the loop index just above, and the subject embeds that
		// local, so the three subjects are distinct by construction of userID —
		// not because an index is somehow inside the string. The clock term is
		// the only one that would guard BETWEEN runs, and given the drop above
		// it is redundant; it stays as defence in depth, not as load-bearing.
		// t.Name() is constant across this loop and across -count repetitions,
		// and guards nothing here.
		//
		// The constraint they would be defending is real: users_subject_idx is
		// CREATE UNIQUE INDEX … ON users (oidc_issuer_label, oidc_subject)
		// (0004_users_provisioning_and_sessions.sql:114, replacing the inline
		// UNIQUE at 0002_users_and_owner.sql that 0004:99 drops), and this
		// caller passes the label "rewrap-rows-test" to UpsertUser just below —
		// not anything from internal/store.
		subject := fmt.Sprintf("subject-%s-%s-%d", userID, t.Name(), time.Now().UnixNano())
		user, err := pg.UpsertUser(ctx, "rewrap-rows-test", subject, nil, false)
		if err != nil {
			t.Fatalf("UpsertUser() for fixture user %d: %v", i, err)
		}
		doc := rewrapRowsDoc(userID)
		sealed, err := settings.New(oldKey).Seal(ctx, user.ID, []byte(doc))
		if err != nil {
			t.Fatalf("sealing the fixture document for user %d: %v", i, err)
		}
		// The first push at version 0 CREATES the row (firstPushSQL), which
		// is the state every real row is in on the day the key leaks: one
		// row, version 1, sealed under the old key.
		if _, _, err := pg.WriteUserSettings(ctx, user.ID, 0, sealed); err != nil {
			t.Fatalf("seeding the fixture row for user %d: %v", i, err)
		}
		userIDs = append(userIDs, user.ID)
		docs = append(docs, doc)
	}

	// THE WALK, end to end against the real database: the same rewrapWalk the
	// production path binds, with *store.PG satisfying both halves of the
	// seam. limit 2 forces more than one page over three rows, so the cursor
	// advance is exercised too.
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey,
		newKey: newKey,
		limit:  2,
		stdout: &stdout,
		stderr: &stderr,
	}
	if err := rewrapWalkError(rewrapWalk(ctx, pg, pg, opts, quietLogger())); err != nil {
		t.Fatalf("the re-wrap walk must complete cleanly, got: %v", err)
	}

	// Every row moved: the walk is the only writer here, so moved must equal
	// the seeded count and nothing may have been skipped, conflicted or failed.
	if !strings.Contains(stdout.String(), "moved=3") ||
		!strings.Contains(stdout.String(), "failed=0") ||
		!strings.Contains(stdout.String(), "skipped=0") ||
		!strings.Contains(stdout.String(), "conflicted=0") {
		t.Errorf("the summary must report moved=3 and every other counter zero, got %q", stdout.String())
	}

	// The four properties, per user, read back through the real store.
	for i, userID := range userIDs {
		view, found, err := pg.ReadUserSettings(ctx, userID)
		if err != nil {
			t.Fatalf("reading back user %d's row: %v", i, err)
		}
		if !found {
			t.Fatalf("user %d's row vanished during the re-wrap", i)
		}
		// The version bumped by exactly one — the device-push-shaped write
		// (Decision 3): the first push wrote version 1, the re-wrap's CAS at
		// version 1 landed version 2.
		if view.Version != 2 {
			t.Errorf("user %d: expected version 2 after one re-wrap bump, got %d — the re-wrap must bump each row by exactly 1, like a device push", i, view.Version)
		}

		// (a) the new key opens, (b) the plaintext is intact.
		plaintext, err := settings.New(newKey).Open(ctx, userID, view.Document)
		if err != nil {
			t.Fatalf("user %d: the new key must open the re-wrapped row: %v", i, err)
		}
		if !bytes.Equal(plaintext, []byte(docs[i])) {
			t.Errorf("user %d: the recovered plaintext must be byte-identical, got %q", i, plaintext)
		}

		// (c) the old key refuses.
		if _, err := settings.New(oldKey).Open(ctx, userID, view.Document); !errors.Is(err, settings.ErrUndecryptable) {
			t.Errorf("user %d: the old key must refuse the re-wrapped row with ErrUndecryptable, got err=%v — if this fails, the old key is still usable and the rotation has not happened", i, err)
		}
	}
}
