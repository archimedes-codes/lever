//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

// rewrapABACredentialWriter delegates to the real store and records every
// invocation. It is deliberately a wrapper, not a fake: the ABA regression
// must exercise the same *store.PG conflict the production walk receives.
type rewrapABACredentialWriter struct {
	pg     *store.PG
	writes []rewrapABAWrite
}

type rewrapABAWrite struct {
	instanceID string
	version    int64
}

func (w *rewrapABACredentialWriter) WriteNotificationCredential(
	ctx context.Context, userID, channel, expectedInstanceID string,
	expectedVersion int64, enabled bool, sealed json.RawMessage,
) (string, int64, time.Time, error) {
	w.writes = append(w.writes, rewrapABAWrite{instanceID: expectedInstanceID, version: expectedVersion})
	return w.pg.WriteNotificationCredential(ctx, userID, channel, expectedInstanceID, expectedVersion, enabled, sealed)
}

// TestRewrapABAStaleSnapshotConflictsWithoutRetry proves the notification
// re-wrap against a real database and real cipher fixtures. A is listed and
// read under the old key, validly cleared, and replaced by B at version 1.
// The stale row handler must make exactly one store call, receive a conflict,
// and leave B's incarnation and contents untouched.
func TestRewrapABAStaleSnapshotConflictsWithoutRetry(t *testing.T) {
	if os.Getenv("LEVER_DATABASE_URL") == "" {
		t.Fatal("LEVER_DATABASE_URL is unset: this package's integration tests fail rather than skip")
	}
	pg := buildMigratedLiveApp(t)
	ctx := t.Context()
	user, err := pg.UpsertUser(ctx, "rewrap-aba-issuer", fmt.Sprintf("rewrap-aba-subject-%s", t.Name()), nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() returned an error: %v", err)
	}
	userID := user.ID
	const channel = notifycred.ChannelDiscord

	oldKey, err := rewrapFixtureKey(t, rewrapRowsOldKey)
	if err != nil {
		t.Fatalf("decoding the old fixture key: %v", err)
	}
	newKey, err := rewrapFixtureKey(t, rewrapRowsNewKey)
	if err != nil {
		t.Fatalf("decoding the new fixture key: %v", err)
	}
	oldCipher := notifycred.New(oldKey)
	newCipher := notifycred.New(newKey)

	// Seed A under the old key through the real store. The row handler will
	// receive this exact row later, including its original incarnation id.
	aPlaintext := []byte(`{"url":"https://discord.com/api/webhooks/1/rewrap-aba-fixture-a"}`)
	aSealed, err := oldCipher.Seal(ctx, userID, channel, aPlaintext)
	if err != nil {
		t.Fatalf("sealing incarnation A: %v", err)
	}
	if _, _, _, err := pg.WriteNotificationCredential(ctx, userID, string(channel), "", 0, true, aSealed); err != nil {
		t.Fatalf("creating incarnation A: %v", err)
	}
	aRow, found, err := pg.ReadNotificationCredential(ctx, userID, string(channel))
	if err != nil || !found {
		t.Fatalf("reading A: found=%v err=%v; want true, nil", found, err)
	}
	listed, err := pg.ListNotificationCredentialsAfter(ctx, "", "", 10)
	if err != nil {
		t.Fatalf("listing A through the re-wrap cursor: %v", err)
	}
	var listedA *store.NotificationCredentialRow
	for i := range listed {
		if listed[i].UserID == userID && listed[i].Channel == string(channel) {
			listedA = &listed[i]
			break
		}
	}
	if listedA == nil {
		t.Fatal("the re-wrap list did not contain A; the stale-row setup is invalid")
	}
	if listedA.InstanceID != aRow.InstanceID || listedA.Version != aRow.Version {
		t.Fatal("the list and read snapshots for A disagree")
	}
	if _, err := oldCipher.Open(ctx, userID, channel, aRow.Sealed); err != nil {
		t.Fatalf("the old key cannot open A: %v", err)
	}

	// Validly clear A, then create B under the new key. B has the same
	// (user, channel) and version as A, but a fresh incarnation id.
	deleted, err := pg.DeleteNotificationCredential(ctx, userID, string(channel), aRow.InstanceID, aRow.Version)
	if err != nil || !deleted {
		t.Fatalf("clearing A = deleted %v, err %v; want true, nil", deleted, err)
	}
	bPlaintext := []byte(`{"url":"https://discord.com/api/webhooks/2/rewrap-aba-fixture-b"}`)
	bSealed, err := newCipher.Seal(ctx, userID, channel, bPlaintext)
	if err != nil {
		t.Fatalf("sealing incarnation B: %v", err)
	}
	if _, _, _, err := pg.WriteNotificationCredential(ctx, userID, string(channel), "", 0, true, bSealed); err != nil {
		t.Fatalf("creating incarnation B: %v", err)
	}
	beforeB, found, err := pg.ReadNotificationCredential(ctx, userID, string(channel))
	if err != nil || !found {
		t.Fatalf("reading B: found=%v err=%v; want true, nil", found, err)
	}
	if beforeB.InstanceID == aRow.InstanceID || beforeB.Version != aRow.Version {
		t.Fatal("B did not replace A at the same version with a fresh instance id; the ABA setup is invalid")
	}

	writer := &rewrapABACredentialWriter{pg: pg}
	counters := &rewrapCounters{}
	handler := &notificationRewrapRowHandler{
		oldSvc: oldCipher, newSvc: newCipher, writer: writer,
		counters: counters, logger: quietLogger(),
	}
	handler.rewrapOneRow(ctx, *listedA)

	if counters.rows != 1 || counters.conflicted != 1 || counters.moved != 0 || counters.failed != 0 || counters.skipped != 0 {
		t.Errorf("counters = rows:%d conflicted:%d moved:%d failed:%d skipped:%d, want rows=1 conflicted=1 and every other counter zero",
			counters.rows, counters.conflicted, counters.moved, counters.failed, counters.skipped)
	}
	if len(writer.writes) != 1 {
		t.Fatalf("store writes = %d, want exactly 1 (the conflict must not be retried)", len(writer.writes))
	}
	if writer.writes[0].instanceID != listedA.InstanceID || writer.writes[0].version != listedA.Version {
		t.Errorf("the stale handler wrote expected version %d, want A's version %d with A's instance id",
			writer.writes[0].version, listedA.Version)
	}

	afterB, found, err := pg.ReadNotificationCredential(ctx, userID, string(channel))
	if err != nil || !found {
		t.Fatalf("reading B after the stale re-wrap: found=%v err=%v; want true, nil", found, err)
	}
	if afterB.InstanceID != beforeB.InstanceID || afterB.Version != beforeB.Version || afterB.Enabled != beforeB.Enabled {
		t.Error("B's instance id, version, or enabled flag changed after the stale re-wrap")
	}
	if !bytes.Equal(afterB.Sealed, beforeB.Sealed) {
		t.Error("B's sealed bytes changed after the stale re-wrap")
	}
	plaintext, err := newCipher.Open(ctx, userID, channel, afterB.Sealed)
	if err != nil {
		t.Fatalf("the new key cannot open B after the stale re-wrap: %v", err)
	}
	if !bytes.Equal(plaintext, bPlaintext) {
		t.Error("B no longer contains incarnation B's plaintext")
	}
	if _, err := oldCipher.Open(ctx, userID, channel, afterB.Sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
		t.Errorf("the old key opened B after the stale re-wrap: %v, want ErrUndecryptable", err)
	}
}
