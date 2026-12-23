//go:build integration

// The end-to-end proof for the notification-credential half of `lever
// rewrap`: credentials seeded under the OLD master key through the real
// store, both walks run against the real database, and every credential
// opening under the NEW key with its plaintext intact while the old key
// refuses it. This is the notification-domain analogue of
// rewrap_rows_test.go's settings proof, and it rides the same fixtures
// (buildMigratedLiveApp, the private schema) rather than inventing a second
// database harness.
//
// THE PACKAGE CONVENTION IS PRESERVED: a missing LEVER_DATABASE_URL is a
// Fatalf, not a Skip — see rewrap_rows_test.go's header for why this package
// does not follow internal/store's t.Skip idiom.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notifycred"
)

// rewrapCredentialRowsDoc is the per-(user, channel) plaintext credential.
// It carries the user id and channel so a cross-row mix-up — which the AAD
// binding makes impossible, but which would surface as a plaintext mismatch
// rather than a decrypt error — is distinguishable in the failure output.
func rewrapCredentialRowsDoc(userID, channel string) string {
	return `{"owner":"` + userID + `","channel":"` + channel + `","url":"https://discord.com/api/webhooks/123456789/fixture-token"}`
}

// TestRewrapWalksMoveEveryCredentialUnderTheNewKeyAgainstALiveDatabase seeds
// three (user, channel) credentials under the OLD key through the real store,
// runs BOTH walks end to end, and asserts the properties the done-when names:
// every credential opens under the new key, every plaintext is intact, every
// row refuses the old key, the enabled flag is preserved, and the version
// bumped by exactly one.
func TestRewrapWalksMoveEveryCredentialUnderTheNewKeyAgainstALiveDatabase(t *testing.T) {
	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Fatalf("LEVER_DATABASE_URL is unset: this package's integration tests " +
			"fail rather than skip on a missing database URL, per devices_test.go's " +
			"convention (see rewrap_rows_test.go's header)")
	}

	ctx := t.Context()
	pg := buildMigratedLiveApp(t)

	oldKey, err := rewrapFixtureKey(t, rewrapRowsOldKey)
	if err != nil {
		t.Fatalf("the old fixture key must decode: %v", err)
	}
	newKey, err := rewrapFixtureKey(t, rewrapRowsNewKey)
	if err != nil {
		t.Fatalf("the new fixture key must decode: %v", err)
	}

	// Three users, each with a Discord credential, seeded under the OLD key
	// through the real store at version 0 (the create-if-absent arm), which is
	// the state every real row is in on the day the key leaks.
	const userCount = 3
	userIDs := make([]string, 0, userCount)
	docs := make([]string, 0, userCount)
	for i := range userCount {
		userID := "rewrap-cred-user-" + string(rune('a'+i))
		subject := fmt.Sprintf("subject-%s-%s-%d", userID, t.Name(), time.Now().UnixNano())
		user, err := pg.UpsertUser(ctx, "rewrap-cred-test", subject, nil, false)
		if err != nil {
			t.Fatalf("UpsertUser() for fixture user %d: %v", i, err)
		}
		doc := rewrapCredentialRowsDoc(user.ID, "discord")
		sealed, err := notifycred.New(oldKey).Seal(ctx, user.ID, notifycred.ChannelDiscord, []byte(doc))
		if err != nil {
			t.Fatalf("sealing the fixture credential for user %d: %v", i, err)
		}
		if _, _, _, err := pg.WriteNotificationCredential(ctx, user.ID, "discord", "", 0, true, sealed); err != nil {
			t.Fatalf("seeding the fixture credential for user %d: %v", i, err)
		}
		userIDs = append(userIDs, user.ID)
		docs = append(docs, doc)
	}

	// THE WALKS, end to end against the real database: the same
	// runRewrapWalks the production path binds, with *store.PG satisfying
	// all four seam halves. limit 2 forces more than one page over three
	// rows, so the composite cursor advance is exercised too. The settings
	// table is empty in this fixture, so the settings walk is a clean no-op
	// and the notification walk does the work.
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 2,
		notificationCredentials: true,
		stdout:                  &stdout, stderr: &stderr,
	}
	if err := runRewrapWalks(ctx, pg, pg, pg, pg, opts, quietLogger()); err != nil {
		t.Fatalf("the re-wrap walks must complete cleanly, got: %v", err)
	}

	out := stdout.String()
	if !strings.Contains(out, "rewrap complete") {
		t.Errorf("the settings summary must print when both walks run, got %q", out)
	}
	_, notificationSummary, found := strings.Cut(out, "rewrap notification credentials complete:")
	if !found {
		t.Fatalf("the notification summary line is missing, got %q", out)
	}
	notificationSummary, _, _ = strings.Cut(notificationSummary, "\n")
	for _, counter := range []string{"moved=3", "failed=0", "skipped=0", "conflicted=0"} {
		if !strings.Contains(notificationSummary, counter) {
			t.Errorf("the notification summary must report %s, got %q", counter, out)
		}
	}

	// The properties, per credential, read back through the real store.
	for i, userID := range userIDs {
		row, found, err := pg.ReadNotificationCredential(ctx, userID, "discord")
		if err != nil {
			t.Fatalf("reading back user %d's credential: %v", i, err)
		}
		if !found {
			t.Fatalf("user %d's credential vanished during the re-wrap", i)
		}
		if row.Version != 2 {
			t.Errorf("user %d: expected version 2 after one re-wrap bump, got %d — the re-wrap must bump each row by exactly 1", i, row.Version)
		}
		if !row.Enabled {
			t.Errorf("user %d: the re-wrap must preserve the enabled flag — it is not a preference change", i)
		}

		plaintext, err := notifycred.New(newKey).Open(ctx, userID, notifycred.ChannelDiscord, row.Sealed)
		if err != nil {
			t.Fatalf("user %d: the new key must open the re-wrapped credential: %v", i, err)
		}
		if !bytes.Equal(plaintext, []byte(docs[i])) {
			t.Errorf("user %d: the recovered plaintext must be byte-identical, got %q", i, plaintext)
		}
		if _, err := notifycred.New(oldKey).Open(ctx, userID, notifycred.ChannelDiscord, row.Sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
			t.Errorf("user %d: the old key must refuse the re-wrapped credential with ErrUndecryptable, got %v", i, err)
		}
	}
}
