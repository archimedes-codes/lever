//go:build integration

package main

// The REAL notifyCredentialResolver.ChannelsForUser path, against a real
// PostgreSQL. The unit tests in notify_resolver_test.go drive buildFromRow
// directly; this file drives the composition root's actual adapter end to end:
// rows written through the real store writer, read back through
// ReadNotificationCredential, opened with the real notifycred cipher, and
// converted into notifiers in the fixed discord/slack/pushover order.
//
// WHAT IT PINS, one test per acceptance criterion:
//
//   - TestChannelsForUserReturnsEnabledRowsInFixedOrder: enabled rows come back
//     in discord, slack, pushover order — the fan-out's determinism contract.
//   - TestChannelsForUserSkipsDisabledAndMissingRows: a disabled row and a
//     channel with no row are both skipped, silently.
//   - TestChannelsForUserSkipsOnlyTheBrokenCredential: a broken credential
//     (sealed for the wrong user, so Open fails) skips ONLY its own channel;
//     the other channels still resolve.
//   - TestChannelsForUserReturnsStoreErrors: a store/read error is RETURNED,
//     not swallowed — the queue treats it as infrastructure and leaves the row
//     for lease recovery.
//
// IT NEEDS A REAL DATABASE and skips without LEVER_DATABASE_URL, in exactly the
// shape notifications_drain_e2e_test.go uses: a private schema per run,
// migrations applied into it, rows built through the real store writers. The
// helpers (openE2ENotificationPG, e2eTestUser) are shared with that file because
// both live in package main.

import (
	"fmt"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

// writeCredential writes one sealed credential through the REAL store writer,
// so the row the resolver reads is a row production would have.
func writeCredential(t *testing.T, pg *store.PG, userID string, channel notifycred.Channel, sealed []byte, enabled bool) {
	t.Helper()

	ctx := t.Context()
	if _, _, _, err := pg.WriteNotificationCredential(ctx, userID, string(channel), "", 0, enabled, sealed); err != nil {
		t.Fatalf("WriteNotificationCredential(%s) returned an error: %v", channel, err)
	}
}

// TestChannelsForUserReturnsEnabledRowsInFixedOrder pins the ordering contract:
// all three channels enabled and well-formed come back as
// [*notify.Discord, *notify.Slack, *notify.Pushover], in that order. The fan-out
// iterates the resolver's slice, so a different order would make delivery
// nondeterministic.
func TestChannelsForUserReturnsEnabledRowsInFixedOrder(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "resolver-order")

	// Write in REVERSE order on purpose: the resolver must impose the order,
	// not inherit the insertion order.
	writeCredential(t, pg, userID, notifycred.ChannelPushover,
		sealCredential(t, userID, notifycred.ChannelPushover, `{"token":"tok","user":"usr"}`), true)
	writeCredential(t, pg, userID, notifycred.ChannelSlack,
		sealCredential(t, userID, notifycred.ChannelSlack, `{"url":"https://hooks.slack.com/services/T/B/X"}`), true)
	writeCredential(t, pg, userID, notifycred.ChannelDiscord,
		sealCredential(t, userID, notifycred.ChannelDiscord, `{"url":"https://discord.com/api/webhooks/1/token"}`), true)

	resolver := &notifyCredentialResolver{pg: pg, cipher: notifycred.New(testMasterKey), logger: e2eQuietLogger()}
	notifiers, err := resolver.ChannelsForUser(ctx, userID)
	if err != nil {
		t.Fatalf("ChannelsForUser() returned an error: %v", err)
	}
	if len(notifiers) != 3 {
		t.Fatalf("ChannelsForUser() returned %d notifier(s), want 3", len(notifiers))
	}
	want := []string{"*notify.Discord", "*notify.Slack", "*notify.Pushover"}
	wantPrefix := []string{"user:discord:", "user:slack:", "user:pushover:"}
	for i, n := range notifiers {
		got := fmt.Sprintf("%T", n.Notifier)
		if got != want[i] {
			t.Errorf("notifier[%d] is %s, want %s: the order must be discord, slack, pushover", i, got, want[i])
		}
		if len(n.Key) <= len(wantPrefix[i]) || n.Key[:len(wantPrefix[i])] != wantPrefix[i] {
			t.Errorf("notifier[%d].Key = %q, want prefix %q with instance_id", i, n.Key, wantPrefix[i])
		}
	}
}

// TestChannelsForUserSkipsDisabledAndMissingRows pins that a DISABLED row and a
// channel with NO row are both skipped, silently — no error, no notifier.
func TestChannelsForUserSkipsDisabledAndMissingRows(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "resolver-skip")

	// Discord: a real row, but disabled. Slack: no row at all. Pushover: enabled.
	writeCredential(t, pg, userID, notifycred.ChannelDiscord,
		sealCredential(t, userID, notifycred.ChannelDiscord, `{"url":"https://discord.com/api/webhooks/1/token"}`), false)
	writeCredential(t, pg, userID, notifycred.ChannelPushover,
		sealCredential(t, userID, notifycred.ChannelPushover, `{"token":"tok","user":"usr"}`), true)

	resolver := &notifyCredentialResolver{pg: pg, cipher: notifycred.New(testMasterKey), logger: e2eQuietLogger()}
	notifiers, err := resolver.ChannelsForUser(ctx, userID)
	if err != nil {
		t.Fatalf("ChannelsForUser() returned an error: %v", err)
	}
	if len(notifiers) != 1 {
		t.Fatalf("ChannelsForUser() returned %d notifier(s), want 1: the disabled discord row and the missing slack row must both be skipped", len(notifiers))
	}
	if _, ok := notifiers[0].Notifier.(*notify.Pushover); !ok {
		t.Errorf("the one notifier is %T, want *notify.Pushover: only the enabled, well-formed row resolves", notifiers[0].Notifier)
	}
}

// TestChannelsForUserSkipsOnlyTheBrokenCredential pins that a broken credential
// skips ONLY its own channel. The discord row is sealed for a DIFFERENT user, so
// Open fails on the AAD; slack and pushover are well-formed and must still
// resolve.
func TestChannelsForUserSkipsOnlyTheBrokenCredential(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "resolver-broken")

	// The discord ciphertext is sealed for user-other, so opening it for userID
	// fails the AAD. This is the shape a cross-user or tampered row produces.
	writeCredential(t, pg, userID, notifycred.ChannelDiscord,
		sealCredential(t, "user-other", notifycred.ChannelDiscord, `{"url":"https://discord.com/api/webhooks/1/token"}`), true)
	writeCredential(t, pg, userID, notifycred.ChannelSlack,
		sealCredential(t, userID, notifycred.ChannelSlack, `{"url":"https://hooks.slack.com/services/T/B/X"}`), true)
	writeCredential(t, pg, userID, notifycred.ChannelPushover,
		sealCredential(t, userID, notifycred.ChannelPushover, `{"token":"tok","user":"usr"}`), true)

	resolver := &notifyCredentialResolver{pg: pg, cipher: notifycred.New(testMasterKey), logger: e2eQuietLogger()}
	notifiers, err := resolver.ChannelsForUser(ctx, userID)
	if err != nil {
		t.Fatalf("ChannelsForUser() returned an error: %v: a broken credential must be SKIPPED, not returned", err)
	}
	if len(notifiers) != 2 {
		t.Fatalf("ChannelsForUser() returned %d notifier(s), want 2: the broken discord row skips only itself", len(notifiers))
	}
	for _, n := range notifiers {
		if _, ok := n.Notifier.(*notify.Discord); ok {
			t.Error("a notifier was built from the broken discord credential: it must be skipped")
		}
	}
	if _, ok := notifiers[0].Notifier.(*notify.Slack); !ok {
		t.Errorf("notifier[0] is %T, want *notify.Slack", notifiers[0].Notifier)
	}
	if _, ok := notifiers[1].Notifier.(*notify.Pushover); !ok {
		t.Errorf("notifier[1] is %T, want *notify.Pushover", notifiers[1].Notifier)
	}
}

// TestChannelsForUserReturnsStoreErrors pins that a STORE/READ error is
// RETURNED, not swallowed. The resolver holds a *store.PG; closing its pool
// makes every ReadNotificationCredential answer with a driver error, which the
// resolver must propagate so the queue can leave the row for lease recovery.
func TestChannelsForUserReturnsStoreErrors(t *testing.T) {
	pg := openE2ENotificationPG(t)
	ctx := t.Context()

	userID := e2eTestUser(t, pg, "resolver-store-error")
	writeCredential(t, pg, userID, notifycred.ChannelDiscord,
		sealCredential(t, userID, notifycred.ChannelDiscord, `{"url":"https://discord.com/api/webhooks/1/token"}`), true)

	resolver := &notifyCredentialResolver{pg: pg, cipher: notifycred.New(testMasterKey), logger: e2eQuietLogger()}

	// Close the pool: every subsequent read fails with a driver error.
	pg.Close()

	notifiers, err := resolver.ChannelsForUser(ctx, userID)
	if err == nil {
		t.Fatalf("ChannelsForUser() returned no error against a closed pool: a store/read error must be RETURNED, not swallowed")
	}
	if notifiers != nil {
		t.Errorf("ChannelsForUser() returned %d notifier(s) alongside the error, want nil: a store error aborts the resolution", len(notifiers))
	}
}
