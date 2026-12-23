//go:build integration

package store

import (
	"bytes"
	"errors"
	"testing"
)

// TestCredentialABAStaleSnapshotCannotTouchReplacement proves the incarnation
// fence at the store boundary. A and B deliberately have the same version:
// deleting A and recreating the channel must allocate B a new instance id, and
// a write or delete naming A's old snapshot must not touch B.
func TestCredentialABAStaleSnapshotCannotTouchReplacement(t *testing.T) {
	p := openLivePG(t)
	ctx := t.Context()
	userID := credTestUser(t, p, "cred-aba-issuer", "cred-aba-subject")
	const channel = "discord"

	aInstanceID, aVersion, _, err := p.WriteNotificationCredential(
		ctx, userID, channel, "", 0, true, credJSON(credentialA),
	)
	if err != nil {
		t.Fatalf("creating incarnation A returned an error: %v", err)
	}
	aRow, found, err := p.ReadNotificationCredential(ctx, userID, channel)
	if err != nil {
		t.Fatalf("reading incarnation A returned an error: %v", err)
	}
	if !found {
		t.Fatal("incarnation A was not found after its create")
	}
	if aRow.InstanceID != aInstanceID || aRow.Version != aVersion {
		t.Fatal("the read snapshot does not match the create result")
	}

	// Clear A with its own current snapshot, then create B at the same
	// (user, channel) address. B starts disabled so a stale write that landed
	// would also be visible in the enabled flag, not only in the ciphertext.
	deleted, err := p.DeleteNotificationCredential(ctx, userID, channel, aRow.InstanceID, aRow.Version)
	if err != nil || !deleted {
		t.Fatalf("clearing incarnation A = deleted %v, err %v; want true, nil", deleted, err)
	}
	if _, found, err = p.ReadNotificationCredential(ctx, userID, channel); err != nil || found {
		t.Fatalf("reading after A was cleared: found=%v err=%v; want false, nil", found, err)
	}

	bInstanceID, bVersion, _, err := p.WriteNotificationCredential(
		ctx, userID, channel, "", 0, false, credJSON(credentialB),
	)
	if err != nil {
		t.Fatalf("creating incarnation B returned an error: %v", err)
	}
	beforeB, found, err := p.ReadNotificationCredential(ctx, userID, channel)
	if err != nil {
		t.Fatalf("reading incarnation B returned an error: %v", err)
	}
	if !found {
		t.Fatal("incarnation B was not found after its create")
	}
	if beforeB.InstanceID != bInstanceID || beforeB.Version != bVersion {
		t.Fatal("the read snapshot does not match B's create result")
	}
	if beforeB.InstanceID == aRow.InstanceID {
		t.Fatal("the replacement received A's instance id; the ABA setup is invalid")
	}
	if beforeB.Version != aRow.Version {
		t.Fatal("the replacement does not share A's version; the ABA setup is invalid")
	}

	assertBUnchanged := func() {
		t.Helper()
		row, found, err := p.ReadNotificationCredential(ctx, userID, channel)
		if err != nil {
			t.Fatalf("reading B after a stale write returned an error: %v", err)
		}
		if !found {
			t.Fatal("B disappeared after a stale write")
		}
		if row.InstanceID != beforeB.InstanceID {
			t.Error("B's instance id changed after a stale write")
		}
		if row.Version != beforeB.Version {
			t.Error("B's version changed after a stale write")
		}
		if row.Enabled != beforeB.Enabled {
			t.Error("B's enabled flag changed after a stale write")
		}
		if !bytes.Equal(row.Sealed, beforeB.Sealed) {
			t.Error("B's sealed bytes changed after a stale write")
		}
	}

	// A's snapshot names the old incarnation even though its version equals
	// B's. Both the update and the delete must fail closed.
	_, _, _, err = p.WriteNotificationCredential(
		ctx, userID, channel, aRow.InstanceID, aRow.Version, true, credJSON(credentialC),
	)
	if !errors.Is(err, ErrNotificationCredentialConflict) {
		t.Errorf("stale update error = %v, want ErrNotificationCredentialConflict", err)
	}
	assertBUnchanged()

	deleted, err = p.DeleteNotificationCredential(ctx, userID, channel, aRow.InstanceID, aRow.Version)
	if !errors.Is(err, ErrNotificationCredentialConflict) {
		t.Errorf("stale delete error = %v, want ErrNotificationCredentialConflict", err)
	}
	if deleted {
		t.Error("stale delete reported that it deleted B")
	}
	assertBUnchanged()
}
