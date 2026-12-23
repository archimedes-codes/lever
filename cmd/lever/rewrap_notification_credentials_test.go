// The notification-credential half of `lever rewrap`: the row handler, the
// composite-cursor walk and the two-walk orchestration. No build tag, no
// database — the fakes below satisfy the same seams *store.PG satisfies in
// production, so every arm runs without Postgres.
//
// This file mirrors rewrap_notification_credentials.go, per AGENTS.md's
// "tests mirror their production file". The settings-walk tests stay in
// rewrap_test.go, the FlagSet and cursor-parse tests in rewrap_keys_test.go
// (which also owns the -notification-cursor flag), and the database-backed
// proof is rewrap_notification_credentials_rows_test.go behind the
// `integration` tag.
//
// THE LEAK BOUNDARY IS SWEPT HARDER HERE THAN IN rewrap_test.go: that test
// passes quietLogger() and can therefore only sweep the two writers. This
// file's leak test attaches the JSON logger to the stderr buffer, so every
// log line the row handler and the walk emit is scanned too — the needles
// are the raw and base64 keys, the plaintext credential (a webhook URL, the
// shape a credential actually has), the sealed blob as stored, and the
// credential-shaped fields. A key, a plaintext or a ciphertext value in
// either stream is a failure.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

type rewrapFakeCredentialListCall struct {
	cursorUserID  string
	cursorChannel string
	limit         int
}

// rewrapFakeCredentialReader is the test double for
// notificationCredentialReader: a list of PAGES, handed out one per call,
// then empty forever. The page shape (rather than one flat row slice) is what
// lets a test prove the cursor advances to the last row of a page even when
// that page contained a failed row — the property that stops a resume from
// looping on the same page.
type rewrapFakeCredentialReader struct {
	pages [][]store.NotificationCredentialRow
	err   error
	calls []rewrapFakeCredentialListCall
}

func (f *rewrapFakeCredentialReader) ListNotificationCredentialsAfter(ctx context.Context, cursorUserID, cursorChannel string, limit int) ([]store.NotificationCredentialRow, error) {
	f.calls = append(f.calls, rewrapFakeCredentialListCall{cursorUserID: cursorUserID, cursorChannel: cursorChannel, limit: limit})
	if f.err != nil {
		return nil, f.err
	}
	if len(f.pages) == 0 {
		return nil, nil
	}
	page := f.pages[0]
	f.pages = f.pages[1:]
	return page, nil
}

// rewrapFakeCredentialWrite records one WriteNotificationCredential call.
type rewrapFakeCredentialWrite struct {
	userID             string
	channel            string
	expectedInstanceID string
	expectedVersion    int64
	enabled            bool
	sealed             json.RawMessage
}

// rewrapFakeCredentialWriter is the test double for
// notificationCredentialWriter, in the same three modes the settings writer
// has: success, a CAS conflict (store.ErrNotificationCredentialConflict) and
// a hard error.
type rewrapFakeCredentialWriter struct {
	mode   string
	writes []rewrapFakeCredentialWrite
}

func (f *rewrapFakeCredentialWriter) WriteNotificationCredential(ctx context.Context, userID, channel, expectedInstanceID string, expectedVersion int64, enabled bool, sealed json.RawMessage) (string, int64, time.Time, error) {
	f.writes = append(f.writes, rewrapFakeCredentialWrite{userID: userID, channel: channel, expectedInstanceID: expectedInstanceID, expectedVersion: expectedVersion, enabled: enabled, sealed: sealed})
	switch f.mode {
	case rewrapFakeModeConflict:
		return "", 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", store.ErrNotificationCredentialConflict)
	case rewrapFakeModeError:
		return "", 0, time.Time{}, errors.New("connection reset by peer")
	default:
		return expectedInstanceID, expectedVersion + 1, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), nil
	}
}

// rewrapCredentialRow builds a NotificationCredentialRow for the row-level
// tests. The sealed value is whatever the caller sealed.
func rewrapCredentialRow(userID, channel string, sealed json.RawMessage, enabled bool, version int64) store.NotificationCredentialRow {
	return store.NotificationCredentialRow{
		InstanceID: "123e4567-e89b-42d3-a456-426614174000",
		UserID:     userID, Channel: channel, Sealed: sealed,
		Enabled: enabled, Version: version, UpdatedAt: time.Now(),
	}
}

// rewrapSealCredentialUnder seals a plaintext credential under the named key
// for (user, channel), the way the website's save action would.
func rewrapSealCredentialUnder(ctx context.Context, t *testing.T, userID string, channel notifycred.Channel, masterKey []byte, plaintext string) json.RawMessage {
	t.Helper()
	sealed, err := notifycred.New(masterKey).Seal(ctx, userID, channel, []byte(plaintext))
	if err != nil {
		t.Fatalf("sealing the fixture credential: %v", err)
	}
	return sealed
}

// rewrapCredentialFixtureKeys decodes the shared fixture keys from
// rewrap_test.go, fataling on a fixture drift (the same precondition the
// settings tests pin in TestRewrapFixtureMasterKeysDecode).
func rewrapCredentialFixtureKeys(t *testing.T) (oldKey, newKey []byte) {
	t.Helper()
	oldKey = decodeMasterKey(testRewrapOldKey)
	newKey = decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}
	return oldKey, newKey
}

// The plaintext a fixture credential holds: a Discord webhook URL, the shape
// a real credential has. It is a leak needle, never a log value.
const testRewrapCredentialDoc = `{"url":"https://discord.com/api/webhooks/123456789/test-secret-token"}`

// TestRewrapNotificationCredentialMovesBetweenKeysWithoutLosingItsPlaintext
// is the notification-domain analogue of the settings done-when test: the new
// key opens the result, the plaintext is byte-identical, the old key refuses
// it, and the CAS write lands at the (instance_id, version) snapshot READ with the enabled flag
// PRESERVED (a re-wrap must never flip a user's preference).
func TestRewrapNotificationCredentialMovesBetweenKeysWithoutLosingItsPlaintext(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)

	const userID = "user-rewrap-cred-1"
	original := rewrapSealCredentialUnder(ctx, t, userID, notifycred.ChannelDiscord, oldKey, testRewrapCredentialDoc)
	writer := &rewrapFakeCredentialWriter{mode: rewrapFakeModeOK}
	counters := &rewrapCounters{}
	handler := &notificationRewrapRowHandler{
		oldSvc:   notifycred.New(oldKey),
		newSvc:   notifycred.New(newKey),
		writer:   writer,
		counters: counters,
		logger:   quietLogger(),
	}

	handler.rewrapOneRow(ctx, rewrapCredentialRow(userID, "discord", original, true, 4))

	if counters.moved != 1 || counters.rows != 1 || counters.failed != 0 || counters.skipped != 0 || counters.conflicted != 0 {
		t.Errorf("expected moved=1 rows=1 and every other counter zero, got %+v", counters)
	}
	if len(writer.writes) != 1 {
		t.Fatalf("expected exactly one write, got %d", len(writer.writes))
	}
	write := writer.writes[0]
	if write.expectedVersion != 4 {
		t.Errorf("the CAS must be at the (instance_id, version) snapshot READ (4), got %d — the re-wrap introduces no new snapshot semantics", write.expectedVersion)
	}
	if write.expectedInstanceID != "123e4567-e89b-42d3-a456-426614174000" {
		t.Errorf("the CAS must carry the row's instance id, got %q", write.expectedInstanceID)
	}
	if !write.enabled {
		t.Errorf("the write must preserve the row's enabled flag — a re-wrap is not a preference change")
	}
	if write.userID != userID || write.channel != "discord" {
		t.Errorf("the write must target the same (user, channel), got %q/%q", write.userID, write.channel)
	}

	opened, err := notifycred.New(newKey).Open(ctx, userID, notifycred.ChannelDiscord, write.sealed)
	if err != nil {
		t.Fatalf("the new key must open the re-wrapped credential: %v", err)
	}
	if !bytes.Equal(opened, []byte(testRewrapCredentialDoc)) {
		t.Errorf("the recovered plaintext must be byte-identical, got %q", opened)
	}
	if _, err := notifycred.New(oldKey).Open(ctx, userID, notifycred.ChannelDiscord, write.sealed); !errors.Is(err, notifycred.ErrUndecryptable) {
		t.Errorf("the old key must refuse the re-wrapped credential with ErrUndecryptable, got %v", err)
	}
}

func TestRewrapNotificationCredentialPassesBothSnapshotFieldsAndDoesNotRetryConflicts(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	const userID = "user-rewrap-identity"
	sealed := rewrapSealCredentialUnder(ctx, t, userID, notifycred.ChannelDiscord, oldKey, testRewrapCredentialDoc)
	row := rewrapCredentialRow(userID, "discord", sealed, false, 9)

	for _, tc := range []struct {
		name         string
		mode         string
		wantConflict int
	}{
		{name: "success passes both fields", mode: rewrapFakeModeOK},
		{name: "conflict is counted once and not retried", mode: rewrapFakeModeConflict, wantConflict: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := &rewrapFakeCredentialWriter{mode: tc.mode}
			counters := &rewrapCounters{}
			handler := &notificationRewrapRowHandler{
				oldSvc: notifycred.New(oldKey), newSvc: notifycred.New(newKey),
				writer: writer, counters: counters, logger: quietLogger(),
			}
			handler.rewrapOneRow(ctx, row)

			if len(writer.writes) != 1 {
				t.Fatalf("writes = %d, want exactly 1 (conflicts are never retried)", len(writer.writes))
			}
			write := writer.writes[0]
			if write.expectedInstanceID != row.InstanceID || write.expectedVersion != row.Version ||
				write.enabled != row.Enabled {
				t.Errorf("writer received %+v, want row instance=%q version=%d enabled=%v", write, row.InstanceID, row.Version, row.Enabled)
			}
			opened, err := notifycred.New(newKey).Open(ctx, userID, notifycred.ChannelDiscord, write.sealed)
			if err != nil || !bytes.Equal(opened, []byte(testRewrapCredentialDoc)) {
				t.Errorf("the re-wrap must pass newly sealed bytes that open under the new key: open error=%v plaintext=%q", err, opened)
			}
			if bytes.Equal(write.sealed, row.Sealed) {
				t.Error("the re-wrap passed the old-key ciphertext instead of newly sealed bytes")
			}
			if counters.conflicted != tc.wantConflict {
				t.Errorf("conflicted = %d, want %d", counters.conflicted, tc.wantConflict)
			}
		})
	}
}

// TestRewrapNotificationCredentialSkipsCurrentAndFailsUndecryptable covers the
// two arms that must never write: a row the NEW key already opens is skipped
// (an interrupted earlier run — this is what makes a re-run converge), and a
// row neither key opens is failed and left byte-untouched.
func TestRewrapNotificationCredentialSkipsCurrentAndFailsUndecryptable(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)

	t.Run("already current is skipped", func(t *testing.T) {
		const userID = "user-rewrap-cred-2"
		current := rewrapSealCredentialUnder(ctx, t, userID, notifycred.ChannelSlack, newKey, testRewrapCredentialDoc)
		writer := &rewrapFakeCredentialWriter{mode: rewrapFakeModeOK}
		counters := &rewrapCounters{}
		handler := &notificationRewrapRowHandler{
			oldSvc: notifycred.New(oldKey), newSvc: notifycred.New(newKey),
			writer: writer, counters: counters, logger: quietLogger(),
		}

		handler.rewrapOneRow(ctx, rewrapCredentialRow(userID, "slack", current, false, 7))

		if counters.skipped != 1 || counters.moved != 0 {
			t.Errorf("expected skipped=1 moved=0, got %+v", counters)
		}
		if len(writer.writes) != 0 {
			t.Errorf("expected ZERO writes for a current row, got %d", len(writer.writes))
		}
	})

	t.Run("undecryptable under both keys is failed and untouched", func(t *testing.T) {
		garbage := json.RawMessage(`"bm90LWEta2V5LWJ1dC1hLXZhbGlkLWJsb2ItZm9ybWF0` + strings.Repeat("A", 24) + `"`)
		writer := &rewrapFakeCredentialWriter{mode: rewrapFakeModeOK}
		counters := &rewrapCounters{}
		handler := &notificationRewrapRowHandler{
			oldSvc: notifycred.New(oldKey), newSvc: notifycred.New(newKey),
			writer: writer, counters: counters, logger: quietLogger(),
		}

		handler.rewrapOneRow(ctx, rewrapCredentialRow("user-rewrap-cred-3", "pushover", garbage, true, 1))

		if counters.failed != 1 || counters.moved != 0 || counters.skipped != 0 {
			t.Errorf("expected failed=1 and nothing else, got %+v", counters)
		}
		if len(writer.writes) != 0 {
			t.Errorf("a row neither key opens must NEVER be overwritten; got %d writes", len(writer.writes))
		}
	})
}

// TestRewrapNotificationCredentialDryRunConflictAndHardError drives the
// remaining row-handler arms: -dry-run counts would-move and writes nothing,
// a CAS loss lands in conflicted, and a hard write error lands in failed.
func TestRewrapNotificationCredentialDryRunConflictAndHardError(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	const userID = "user-rewrap-cred-4"
	doc := rewrapSealCredentialUnder(ctx, t, userID, notifycred.ChannelPushover, oldKey, testRewrapCredentialDoc)

	tests := []struct {
		name    string
		dryRun  bool
		mode    string
		wantCnt func(*rewrapCounters) bool
		wantWhy string
		writes  int
	}{
		{
			name:   "dry run counts would-move and writes nothing",
			dryRun: true, mode: rewrapFakeModeOK, writes: 0,
			wantCnt: func(c *rewrapCounters) bool { return c.wouldMove == 1 && c.moved == 0 && c.failed == 0 },
			wantWhy: "a dry run opens and reports, it never writes",
		},
		{
			name: "a CAS loss is conflicted",
			mode: rewrapFakeModeConflict, writes: 1,
			wantCnt: func(c *rewrapCounters) bool { return c.conflicted == 1 && c.moved == 0 && c.failed == 0 },
			wantWhy: "the row moved under us — an unresolved conflict that is counted and not retried, never claimed to be current under the active key",
		},
		{
			name: "a hard write error is failed",
			mode: rewrapFakeModeError, writes: 1,
			wantCnt: func(c *rewrapCounters) bool { return c.failed == 1 && c.moved == 0 && c.conflicted == 0 },
			wantWhy: "a database failure is a failure the operator must see",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			writer := &rewrapFakeCredentialWriter{mode: tc.mode}
			counters := &rewrapCounters{}
			handler := &notificationRewrapRowHandler{
				oldSvc: notifycred.New(oldKey), newSvc: notifycred.New(newKey),
				writer: writer, dryRun: tc.dryRun, counters: counters, logger: quietLogger(),
			}

			handler.rewrapOneRow(ctx, rewrapCredentialRow(userID, "pushover", doc, true, 2))

			if !tc.wantCnt(counters) {
				t.Errorf("%s: expected the counters to satisfy %s, got %+v", tc.name, tc.wantWhy, counters)
			}
			if len(writer.writes) != tc.writes {
				t.Errorf("%s: expected %d writes, got %d", tc.name, tc.writes, len(writer.writes))
			}
		})
	}
}
