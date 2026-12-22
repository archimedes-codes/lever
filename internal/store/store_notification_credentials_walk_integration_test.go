//go:build integration

package store

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Tests for the notification-credentials store's CASCADE and KEYSET-WALK arms,
// against a real PostgreSQL. These tests moved out of
// store_notification_credentials_integration_test.go in the same commit that
// grew that file past the 600-line tripwire, per AGENTS.md's rule that the split
// happens in the commit that grows the file. The CAS, ownership and delete arms
// stay in the original file; the shared helpers (credJSON, credJSONEqual,
// credTestUser) and openLivePG live there too and are reached from this file
// because it is the same package and the same build tag.

func TestCredentialCascadeOnUserDeletion(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-9", "cred-subject-9")

	for _, channel := range []string{"discord", "slack", "pushover"} {
		if _, _, err := p.WriteNotificationCredential(ctx, userID, channel, 0, true, credJSON(credentialA)); err != nil {
			t.Fatalf("first write for %s returned an error: %v", channel, err)
		}
	}

	if _, err := p.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		t.Fatalf("deleting the user returned an error: %v", err)
	}

	var count int
	if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM notification_credentials WHERE user_id = $1`, userID).
		Scan(&count); err != nil {
		t.Fatalf("counting the user's credential rows returned an error: %v", err)
	}
	if count != 0 {
		t.Errorf("%d credential rows survived the user's deletion, want 0 — ON DELETE CASCADE failed", count)
	}
}

// TestCredentialKeysetWalkIsStrictAndOrdered pins the operator-only walk: strict
// (user_id, channel) > cursor, ORDER BY user_id, channel, and a required LIMIT.
// The walk is what the re-wrap (Task 6) pages through, so its strictness is the
// difference between a resume that cannot loop and one that repeats the cursor
// row forever.
func TestCredentialKeysetWalkIsStrictAndOrdered(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// Three users, each with one channel, inserted in an order that is NOT the
	// walk's order, so the assertion is about the ORDER BY and not about the
	// insert order.
	userC := credTestUser(t, p, "cred-issuer-10", "cred-subject-10c")
	userA := credTestUser(t, p, "cred-issuer-10", "cred-subject-10a")
	userB := credTestUser(t, p, "cred-issuer-10", "cred-subject-10b")

	// Give user A two channels so the composite cursor's second half is
	// exercised: (userA, discord) < (userA, slack).
	for _, tc := range []struct{ user, channel, doc string }{
		{userC, "pushover", credentialC},
		{userA, "slack", credentialB},
		{userA, "discord", credentialA},
		{userB, "discord", credentialB},
	} {
		if _, _, err := p.WriteNotificationCredential(ctx, tc.user, tc.channel, 0, true, credJSON(tc.doc)); err != nil {
			t.Fatalf("write for (%s, %s) returned an error: %v", tc.user, tc.channel, err)
		}
	}

	// The full walk from the start of the keyspace, page size 2 so the walk
	// crosses a page boundary.
	var got []NotificationCredentialRow
	cursorUser, cursorChannel := "", ""
	for {
		page, err := p.ListNotificationCredentialsAfter(ctx, cursorUser, cursorChannel, 2)
		if err != nil {
			t.Fatalf("ListNotificationCredentialsAfter returned an error: %v", err)
		}
		if len(page) == 0 {
			break
		}
		got = append(got, page...)
		last := page[len(page)-1]
		cursorUser, cursorChannel = last.UserID, last.Channel
		if len(page) < 2 {
			break
		}
	}

	if len(got) != 4 {
		t.Fatalf("walk returned %d rows, want 4: %+v", len(got), got)
	}
	// The order is (user_id, channel), lexicographic. The user ids are UUIDs, so
	// the assertion is about the SORT, not about a hard-coded id order: each
	// consecutive pair must be strictly increasing in (user_id, channel).
	for i := 1; i < len(got); i++ {
		prev, cur := got[i-1], got[i]
		if prev.UserID > cur.UserID || (prev.UserID == cur.UserID && prev.Channel >= cur.Channel) {
			t.Errorf("walk is not in strict (user_id, channel) order at %d: (%q, %q) then (%q, %q)",
				i, prev.UserID, prev.Channel, cur.UserID, cur.Channel)
		}
	}
	// Both of user A's channels appear, and the discord row comes before the
	// slack row for the same user — the composite cursor's second half.
	var userAChannels []string
	for _, row := range got {
		if row.UserID == userA {
			userAChannels = append(userAChannels, row.Channel)
		}
	}
	if len(userAChannels) != 2 || userAChannels[0] != "discord" || userAChannels[1] != "slack" {
		t.Errorf("user A's channels in walk order = %v, want [discord slack]", userAChannels)
	}

	// A strict cursor: starting AFTER (userA, discord) must not repeat it, and
	// must return user A's slack row next.
	page, err := p.ListNotificationCredentialsAfter(ctx, userA, "discord", 10)
	if err != nil {
		t.Fatalf("walk after (userA, discord) returned an error: %v", err)
	}
	for _, row := range page {
		if row.UserID == userA && row.Channel == "discord" {
			t.Error("the strict keyset repeated the cursor row (userA, discord) on the next page")
		}
	}
	if len(page) == 0 || page[0].UserID != userA || page[0].Channel != "slack" {
		t.Errorf("first row after (userA, discord) = %+v, want (userA, slack)", page)
	}
}

// TestCredentialWalkSeesEveryUsersRows pins the operator-only half of the walk:
// it has no ownership predicate and returns OTHER users' rows, which is the
// decision ListNotificationCredentialsAfter documents. A walk that could not
// address the other rows could not re-wrap anything.
func TestCredentialWalkSeesEveryUsersRows(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userA := credTestUser(t, p, "cred-issuer-11", "cred-subject-11a")
	userB := credTestUser(t, p, "cred-issuer-11", "cred-subject-11b")

	for _, tc := range []struct{ user, channel, doc string }{
		{userA, "discord", credentialA},
		{userB, "slack", credentialB},
	} {
		if _, _, err := p.WriteNotificationCredential(ctx, tc.user, tc.channel, 0, true, credJSON(tc.doc)); err != nil {
			t.Fatalf("write for (%s, %s) returned an error: %v", tc.user, tc.channel, err)
		}
	}

	page, err := p.ListNotificationCredentialsAfter(ctx, "", "", 10)
	if err != nil {
		t.Fatalf("walk returned an error: %v", err)
	}
	if len(page) != 2 {
		t.Fatalf("walk returned %d rows, want 2 — the operator walk must see every user's rows", len(page))
	}
	seen := map[string]bool{}
	for _, row := range page {
		seen[row.UserID+"/"+row.Channel] = true
	}
	if !seen[userA+"/discord"] || !seen[userB+"/slack"] {
		t.Errorf("walk saw %v, want both users' rows — the operator-only walk has no ownership predicate", seen)
	}
}

// TestCredentialMissingOwnerIsAnOrdinaryError pins that a first write whose
// owner does not exist is NOT ErrNotificationCredentialConflict: the
// missing-owner arm is a server-side fact (SQLSTATE 23503), and labelling it as
// a stale version would lie about a state the store can see. The insert's other
// failure — the conflicting primary key — IS the conflict, and
// TestCredentialConflictingInsertIsAConflict pins that arm.
func TestCredentialMissingOwnerIsAnOrdinaryError(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()

	// A user id that does not exist in users. The foreign key refuses the
	// insert with 23503, which must surface as an ordinary wrapped error — not
	// as the conflict sentinel.
	_, _, err := p.WriteNotificationCredential(ctx, "00000000-0000-0000-0000-000000000000", "discord", 0, true, credJSON(credentialA))
	if err == nil {
		t.Fatal("write for a nonexistent owner returned no error, want the foreign key failure")
	}
	if errors.Is(err, ErrNotificationCredentialConflict) {
		t.Errorf("missing-owner write err = %v, want an ordinary wrapped error, NOT ErrNotificationCredentialConflict: "+
			"the missing-owner arm is a server-side fact, and labelling it as a stale version would lie", err)
	}
}

// TestCredentialStatementsUseContiguousPlaceholders is the package-wide guard's
// local form: the AST walk in store_sql_placeholders_test.go already checks
// every const in this package, and this test exists so a failure names THIS
// file's statements rather than only the sweep. It is intentionally a thin
// wrapper over the same rule, not a second implementation of it.
func TestCredentialStatementsUseContiguousPlaceholders(t *testing.T) {
	for name, sql := range map[string]string{
		"readNotificationCredentialSQL":       readNotificationCredentialSQL,
		"writeNotificationCredentialSQL":      writeNotificationCredentialSQL,
		"firstWriteSQL":                       firstWriteSQL,
		"deleteNotificationCredentialSQL":     deleteNotificationCredentialSQL,
		"deleteProbeSQL":                      deleteProbeSQL,
		"listNotificationCredentialsAfterSQL": listNotificationCredentialsAfterSQL,
	} {
		nums := placeholderNumbers(sql)
		if len(nums) == 0 {
			continue
		}
		for i, n := range nums {
			if n != i+1 {
				t.Errorf("%s uses placeholders %v, want $1..$N contiguous — pgx binds by ORDER and a "+
					"gap fails at runtime with SQLSTATE 42P18:\n%s", name, nums, sql)
				break
			}
		}
	}
}

// TestCredentialRowComparisonIsLexicographic pins the keyset's semantics at the
// SQL level, without needing a second page: the row comparison
// (user_id, channel) > ($1, $2) is lexicographic, so a cursor of (u, "slack")
// excludes (u, "discord") and includes (u, "pushover") and every later user.
// This is the property the strict-keyset test above relies on, pinned directly
// so a future edit to the comparison cannot silently change it.
func TestCredentialRowComparisonIsLexicographic(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-issuer-12", "cred-subject-12")

	for _, channel := range []string{"discord", "pushover", "slack"} {
		if _, _, err := p.WriteNotificationCredential(ctx, userID, channel, 0, true, credJSON(credentialA)); err != nil {
			t.Fatalf("write for %s returned an error: %v", channel, err)
		}
	}

	// A cursor at (userID, "discord") must skip discord and return pushover and
	// slack — the two channels that sort after it.
	page, err := p.ListNotificationCredentialsAfter(ctx, userID, "discord", 10)
	if err != nil {
		t.Fatalf("walk returned an error: %v", err)
	}
	if len(page) != 2 {
		t.Fatalf("walk after (user, discord) returned %d rows, want 2 (pushover, slack): %+v", len(page), page)
	}
	if page[0].Channel != "pushover" || page[1].Channel != "slack" {
		t.Errorf("walk after (user, discord) = %s then %s, want pushover then slack — the row "+
			"comparison is not lexicographic", page[0].Channel, page[1].Channel)
	}
}

// Ensure the pgx import is used even if the tests above are reduced: the
// integration file's raison d'être is a real server, and pgx.ErrNoRows is the
// proxy error the store matches with errors.Is.
var _ = pgx.ErrNoRows
