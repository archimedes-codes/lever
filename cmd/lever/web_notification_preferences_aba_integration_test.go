//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/web"
)

// TestPreferenceAdapterABAStaleSnapshotCannotTouchReplacement proves the
// website adapter against a real *store.PG and the real notification cipher.
// A is rendered and read, validly cleared, and replaced by B at the same
// version. Every action carrying A's snapshot must fail without changing B.
func TestPreferenceAdapterABAStaleSnapshotCannotTouchReplacement(t *testing.T) {
	pg := buildMigratedLiveApp(t)
	ctx := t.Context()
	user, err := pg.UpsertUser(ctx, "preference-aba-issuer", "preference-aba-subject", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() returned an error: %v", err)
	}
	userID := user.ID
	const channel = "discord"
	adapter := notificationPreferencesAdapter{pg: pg, cipher: notifycred.New(testMasterKey)}

	// Create A through the adapter itself so its render/read snapshot is the
	// same metadata the website form would carry.
	const (
		aURL = "https://discord.com/api/webhooks/1/aba-fixture-a"
		bURL = "https://discord.com/api/webhooks/2/aba-fixture-b"
	)
	if _, _, _, err := adapter.SavePreference(ctx, userID, channel, "", 0, aURL, "", ""); err != nil {
		t.Fatalf("creating incarnation A returned an error: %v", err)
	}
	statuses, err := adapter.PreferencesFor(ctx, userID)
	if err != nil {
		t.Fatalf("PreferencesFor(A) returned an error: %v", err)
	}
	aStatus := preferenceStatusForChannel(t, statuses, channel)
	if !aStatus.Configured || !aStatus.Enabled || !aStatus.Usable {
		t.Fatalf("A's rendered status has configured=%v enabled=%v usable=%v, want all true",
			aStatus.Configured, aStatus.Enabled, aStatus.Usable)
	}
	if aStatus.InstanceID == "" || aStatus.Version == 0 {
		t.Fatalf("A's rendered snapshot has instance-empty=%v version=%d, want a complete snapshot",
			aStatus.InstanceID == "", aStatus.Version)
	}
	aRow, found, err := pg.ReadNotificationCredential(ctx, userID, channel)
	if err != nil || !found {
		t.Fatalf("reading A: found=%v err=%v; want true, nil", found, err)
	}
	if aRow.InstanceID != aStatus.InstanceID || aRow.Version != aStatus.Version {
		t.Fatal("the adapter's rendered snapshot and the store row disagree")
	}

	// Create B through the adapter at the same (user, channel) address. B
	// starts at version 1, exactly like A, but receives a fresh instance id.
	deleted, err := adapter.ClearPreference(ctx, userID, channel, aRow.InstanceID, aRow.Version)
	if err != nil || !deleted {
		t.Fatalf("clearing A = deleted %v, err %v; want true, nil", deleted, err)
	}
	if _, _, _, err := adapter.SavePreference(ctx, userID, channel, "", 0, bURL, "", ""); err != nil {
		t.Fatalf("creating incarnation B returned an error: %v", err)
	}
	beforeB, found, err := pg.ReadNotificationCredential(ctx, userID, channel)
	if err != nil || !found {
		t.Fatalf("reading B: found=%v err=%v; want true, nil", found, err)
	}
	if beforeB.InstanceID == aRow.InstanceID || beforeB.Version != aRow.Version {
		t.Fatal("B did not replace A at the same version with a fresh instance id; the ABA setup is invalid")
	}
	if !beforeB.Enabled {
		t.Fatal("B is disabled after a valid create; the test setup is invalid")
	}

	assertBUnchanged := func() {
		t.Helper()
		row, found, err := pg.ReadNotificationCredential(ctx, userID, channel)
		if err != nil {
			t.Fatalf("reading B after a stale action returned an error: %v", err)
		}
		if !found {
			t.Fatal("B disappeared after a stale action")
		}
		if row.InstanceID != beforeB.InstanceID {
			t.Error("B's instance id changed after a stale action")
		}
		if row.Version != beforeB.Version {
			t.Error("B's version changed after a stale action")
		}
		if row.Enabled != beforeB.Enabled {
			t.Error("B's enabled flag changed after a stale action")
		}
		if !bytes.Equal(row.Sealed, beforeB.Sealed) {
			t.Error("B's sealed bytes changed after a stale action")
		}
	}

	_, _, _, err = adapter.SavePreference(ctx, userID, channel, aRow.InstanceID, aRow.Version, aURL, "", "")
	if !errors.Is(err, web.ErrPreferenceConflict) {
		t.Errorf("stale SavePreference error = %v, want web.ErrPreferenceConflict", err)
	}
	assertBUnchanged()

	err = adapter.DisablePreference(ctx, userID, channel, aRow.InstanceID, aRow.Version)
	if !errors.Is(err, web.ErrPreferenceConflict) {
		t.Errorf("stale DisablePreference error = %v, want web.ErrPreferenceConflict", err)
	}
	assertBUnchanged()

	deleted, err = adapter.ClearPreference(ctx, userID, channel, aRow.InstanceID, aRow.Version)
	if !errors.Is(err, web.ErrPreferenceConflict) {
		t.Errorf("stale ClearPreference error = %v, want web.ErrPreferenceConflict", err)
	}
	if deleted {
		t.Error("stale ClearPreference reported that it deleted B")
	}
	assertBUnchanged()

	// Prove B itself remains a valid, current credential after all three
	// refused actions, rather than merely proving that some bytes survived.
	plaintext, err := notifycred.New(testMasterKey).Open(ctx, userID, notifycred.Channel(channel), beforeB.Sealed)
	if err != nil {
		t.Fatalf("the new key cannot open B after the stale actions: %v", err)
	}
	var doc credentialJSON
	if err := json.Unmarshal(plaintext, &doc); err != nil {
		t.Fatalf("B's plaintext is not the expected credential document: %v", err)
	}
	if doc.URL != bURL {
		t.Error("B no longer holds the credential created for incarnation B")
	}
}

func preferenceStatusForChannel(t *testing.T, statuses []web.ChannelStatus, channel string) web.ChannelStatus {
	t.Helper()
	for _, status := range statuses {
		if status.Channel == channel {
			return status
		}
	}
	t.Fatalf("no status for channel %q in %d rendered statuses", channel, len(statuses))
	return web.ChannelStatus{}
}
