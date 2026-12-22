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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

// rewrapFakeCredentialListCall records one ListNotificationCredentialsAfter
// call, so a test can assert the composite cursor the walk advanced to.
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
	userID          string
	channel         string
	expectedVersion int64
	enabled         bool
	sealed          json.RawMessage
}

// rewrapFakeCredentialWriter is the test double for
// notificationCredentialWriter, in the same three modes the settings writer
// has: success, a CAS conflict (store.ErrNotificationCredentialConflict) and
// a hard error.
type rewrapFakeCredentialWriter struct {
	mode   string
	writes []rewrapFakeCredentialWrite
}

func (f *rewrapFakeCredentialWriter) WriteNotificationCredential(ctx context.Context, userID, channel string, expectedVersion int64, enabled bool, sealed json.RawMessage) (int64, time.Time, error) {
	f.writes = append(f.writes, rewrapFakeCredentialWrite{userID: userID, channel: channel, expectedVersion: expectedVersion, enabled: enabled, sealed: sealed})
	switch f.mode {
	case rewrapFakeModeConflict:
		return 0, time.Time{}, fmt.Errorf("store: write notification credential: %w", store.ErrNotificationCredentialConflict)
	case rewrapFakeModeError:
		return 0, time.Time{}, errors.New("connection reset by peer")
	default:
		return expectedVersion + 1, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), nil
	}
}

// rewrapCredentialRow builds a NotificationCredentialRow for the row-level
// tests. The sealed value is whatever the caller sealed.
func rewrapCredentialRow(userID, channel string, sealed json.RawMessage, enabled bool, version int64) store.NotificationCredentialRow {
	return store.NotificationCredentialRow{
		UserID: userID, Channel: channel, Sealed: sealed,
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
// it, and the CAS write lands at the version READ with the enabled flag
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
		t.Errorf("the CAS must be at the version READ (4), got %d — the re-wrap introduces no new version semantics", write.expectedVersion)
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

// TestRewrapNotificationCredentialsWalkAdvancesTheCompositeCursor proves the
// resume property: the cursor advances to the last row of every successfully
// read page — INCLUDING a page containing a failed row — so a resume can
// never loop on the same page. It also pins the per-page limit being passed
// through and the summary line's shape.
func TestRewrapNotificationCredentialsWalkAdvancesTheCompositeCursor(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)

	garbage := json.RawMessage(`"bm90LWEta2V5LWJ1dC1hLXZhbGlkLWJsb2ItZm9ybWF0` + strings.Repeat("A", 24) + `"`)
	good := rewrapSealCredentialUnder(ctx, t, "user-a", notifycred.ChannelDiscord, oldKey, testRewrapCredentialDoc)
	reader := &rewrapFakeCredentialReader{pages: [][]store.NotificationCredentialRow{
		// Page one: a good row and a FAILED row. The cursor must still
		// advance past both, or a resume would re-read this page forever.
		{rewrapCredentialRow("user-a", "discord", good, true, 1),
			rewrapCredentialRow("user-b", "slack", garbage, true, 1)},
		// Page two: one row already current under the new key.
		{rewrapCredentialRow("user-c", "pushover",
			rewrapSealCredentialUnder(ctx, t, "user-c", notifycred.ChannelPushover, newKey, testRewrapCredentialDoc), true, 1)},
	}}
	writer := &rewrapFakeCredentialWriter{mode: rewrapFakeModeOK}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 2,
		stdout: &stdout, stderr: &stderr,
	}

	result := rewrapNotificationCredentialsWalk(ctx, reader, writer, opts, quietLogger())

	if result.hardErr != nil {
		t.Fatalf("the walk must not have a hard error, got %v", result.hardErr)
	}
	if result.counters.moved != 1 || result.counters.failed != 1 || result.counters.skipped != 1 || result.counters.rows != 3 {
		t.Errorf("expected rows=3 moved=1 failed=1 skipped=1, got %+v", result.counters)
	}
	// Three list calls: the start, then after each page. The second call's
	// cursor is the LAST row of page one (user-b/slack), the third is the
	// last row of page two (user-c/pushover).
	if len(reader.calls) != 3 {
		t.Fatalf("expected 3 list calls (start + one per page), got %d", len(reader.calls))
	}
	if reader.calls[0].cursorUserID != "" || reader.calls[0].cursorChannel != "" {
		t.Errorf("the walk must start at the empty composite cursor, got %q/%q", reader.calls[0].cursorUserID, reader.calls[0].cursorChannel)
	}
	if reader.calls[1].cursorUserID != "user-b" || reader.calls[1].cursorChannel != "slack" {
		t.Errorf("the cursor after a page containing a failed row must be that page's last row (user-b/slack), got %q/%q — a resume would loop",
			reader.calls[1].cursorUserID, reader.calls[1].cursorChannel)
	}
	if reader.calls[2].cursorUserID != "user-c" || reader.calls[2].cursorChannel != "pushover" {
		t.Errorf("the cursor after page two must be user-c/pushover, got %q/%q", reader.calls[2].cursorUserID, reader.calls[2].cursorChannel)
	}
	for i, call := range reader.calls {
		if call.limit != 2 {
			t.Errorf("call %d must pass the required limit through, got %d", i, call.limit)
		}
	}
	if result.cursor != "user-c/pushover" {
		t.Errorf("the result cursor must be the composite last row, got %q", result.cursor)
	}

	out := stdout.String()
	if !strings.Contains(out, "rewrap notification credentials complete") ||
		!strings.Contains(out, "cursor=user-c/pushover") ||
		!strings.Contains(out, "rows=3") || !strings.Contains(out, "moved=1") ||
		!strings.Contains(out, "failed=1") || !strings.Contains(out, "skipped=1") {
		t.Errorf("the summary must name the composite cursor and every counter, got %q", out)
	}
}

// TestRewrapNotificationCredentialsWalkListFailureHardErrIsSecretFree pins
// the review fix in rewrap_notification_credentials.go's list-failure arm:
// the hardErr the walk RETURNS must be a fixed message with no driver text.
// The stderr diagnostic logs the error's TYPE only, but main prints the
// RETURNED error with %v — a wrapped driver error would leak a row value
// (a sealed credential, a webhook URL) to process stderr.
func TestRewrapNotificationCredentialsWalkListFailureHardErrIsSecretFree(t *testing.T) {
	oldKey, newKey := rewrapCredentialFixtureKeys(t)

	const rowValue = "https://discord.com/api/webhooks/123456789/test-secret-token"
	listErr := errors.New("driver: row value " + rowValue + " rejected")
	reader := &rewrapFakeCredentialReader{err: listErr}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	result := rewrapNotificationCredentialsWalk(t.Context(), reader, &rewrapFakeCredentialWriter{}, opts, quietLogger())

	if result.hardErr == nil {
		t.Fatalf("a list failure must be a hard error, got none — the fix must not change hardErr behaviour")
	}
	if strings.Contains(result.hardErr.Error(), rowValue) ||
		strings.Contains(result.hardErr.Error(), listErr.Error()) {
		t.Errorf("hardErr must not carry driver text or a row value, got %q — main prints the returned error with %%v, so the leak reaches process stderr", result.hardErr.Error())
	}
	// The hard-error vs row-level distinction is preserved: failed/rows stay
	// zero and the partial summary still prints.
	if result.counters.failed != 0 || result.counters.rows != 0 {
		t.Errorf("a list failure is not a row failure: failed and rows must stay zero, got %+v", result.counters)
	}
	if !strings.Contains(stdout.String(), "rewrap notification credentials complete") {
		t.Errorf("the partial summary must still print on a hard error, got %q", stdout.String())
	}
}

// TestRewrapNotificationListFailureErrorTextIsSecretFreeAtThePrintingSeam
// drives the two-walk orchestration with a clean settings walk and a failing
// notification list, and asserts on the error the way main prints it:
// `fmt.Fprintf(os.Stderr, "rewrap: %v\n", err)` (main.go's dispatch block),
// reproduced here WITHOUT spawning os.Exit. The notification walk's own
// stderr diagnostic is already type-only; this test pins the RETURNED error,
// which is what actually reaches process stderr.
func TestRewrapNotificationListFailureErrorTextIsSecretFreeAtThePrintingSeam(t *testing.T) {
	oldKey, newKey := rewrapCredentialFixtureKeys(t)

	const rowValue = "https://discord.com/api/webhooks/123456789/test-secret-token"
	settingsReader := &rewrapFakeReader{}
	credReader := &rewrapFakeCredentialReader{err: errors.New("driver: row value " + rowValue + " rejected")}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		notificationCredentials: true,
		stdout:                  &stdout, stderr: &stderr,
	}

	err := runRewrapWalks(t.Context(), settingsReader, &rewrapFakeWriter{},
		credReader, &rewrapFakeCredentialWriter{}, opts, quietLogger())
	if err == nil {
		t.Fatalf("a notification list failure must fail the run, got nil")
	}

	printed := fmt.Sprintf("rewrap: %v\n", err)
	if strings.Contains(printed, rowValue) {
		t.Errorf("the error main prints must not contain the row value, got %q — this is the leak the fix removes", printed)
	}
	// Both summaries must still print: the settings walk finished cleanly and
	// the notification walk printed its partial summary on the abort.
	if !strings.Contains(stdout.String(), "rewrap complete") {
		t.Errorf("the settings summary must print, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "rewrap notification credentials complete") {
		t.Errorf("the notification partial summary must print on a hard error, got %q", stdout.String())
	}
}

// TestRewrapNotificationCredentialsWalkListFailureIsHard pins the hard-error
// arm: a list failure aborts the walk, prints the PARTIAL summary (so a
// redirected stdout is never empty), and returns the error as hardErr — it is
// not folded into the failed counter.
func TestRewrapNotificationCredentialsWalkListFailureIsHard(t *testing.T) {
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	reader := &rewrapFakeCredentialReader{err: errors.New("connection reset by peer")}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	result := rewrapNotificationCredentialsWalk(t.Context(), reader, &rewrapFakeCredentialWriter{}, opts, quietLogger())

	if result.hardErr == nil {
		t.Fatalf("a list failure must be a hard error, got none")
	}
	if result.counters.failed != 0 || result.counters.rows != 0 {
		t.Errorf("a list failure is not a row failure: failed and rows must stay zero, got %+v", result.counters)
	}
	if !strings.Contains(stdout.String(), "rewrap notification credentials complete") {
		t.Errorf("the partial summary must still print on a hard error, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "list notification credentials failed") {
		t.Errorf("the diagnostic must go to stderr, got %q", stderr.String())
	}
}

// TestRewrapNotificationCredentialsNeverPrintAKeyPlaintextOrCiphertext is the
// leak boundary, swept over BOTH writers with the JSON logger attached to
// stderr so every log line is scanned: no raw key, no base64 key, no
// plaintext credential, no sealed blob as stored, and no credential-shaped
// field may appear.
func TestRewrapNotificationCredentialsNeverPrintAKeyPlaintextOrCiphertext(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)

	garbage := json.RawMessage(`"bm90LWEta2V5LWJ1dC1hLXZhbGlkLWJsb2ItZm9ybWF0` + strings.Repeat("A", 24) + `"`)
	sealedOld := rewrapSealCredentialUnder(ctx, t, "user-leak", notifycred.ChannelDiscord, oldKey, testRewrapCredentialDoc)
	reader := &rewrapFakeCredentialReader{pages: [][]store.NotificationCredentialRow{
		{rewrapCredentialRow("user-leak", "discord", sealedOld, true, 1),
			rewrapCredentialRow("user-leak-2", "slack", garbage, true, 1)},
	}}
	writer := &rewrapFakeCredentialWriter{mode: rewrapFakeModeOK}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}
	// The logger writes INTO the stderr buffer, so the sweep covers the log
	// lines too — not only the writers.
	logger := slog.New(slog.NewJSONHandler(&stderr, nil))

	result := rewrapNotificationCredentialsWalk(ctx, reader, writer, opts, logger)
	if result.hardErr != nil || result.counters.failed == 0 {
		t.Fatalf("the leak test needs a failure path: a garbage row must be counted failed, got %+v hardErr=%v", result.counters, result.hardErr)
	}

	var sealedString string
	if err := json.Unmarshal(sealedOld, &sealedString); err != nil {
		t.Fatalf("the sealed fixture must be a JSON string: %v", err)
	}
	needles := []string{
		testRewrapOldKey,
		testRewrapNewKey,
		base64.StdEncoding.EncodeToString(oldKey),
		base64.StdEncoding.EncodeToString(newKey),
		testRewrapCredentialDoc,
		"https://discord.com/api/webhooks/123456789/test-secret-token",
		"test-secret-token",
		sealedString,
	}
	for _, stream := range []struct {
		name string
		text string
	}{{"stdout", stdout.String()}, {"stderr", stderr.String()}} {
		for _, needle := range needles {
			if strings.Contains(stream.text, needle) {
				t.Errorf("needle %q must never appear in %s, got %q — a key, a plaintext or a ciphertext value in either stream crosses the at-rest boundary",
					needle, stream.name, stream.text)
			}
		}
	}
}

// rewrapFailingSettingsReader is a settingsRowReader whose list always
// fails, for the orchestration tests: a hard settings error must stop the run
// before the notification walk starts.
type rewrapFailingSettingsReader struct{}

func (rewrapFailingSettingsReader) ListUserSettingsAfter(ctx context.Context, cursor string, limit int) ([]store.UserSettingsRow, error) {
	return nil, errors.New("connection reset by peer")
}

// TestRunRewrapWalksSettingsHardErrorStopsTheRun pins the ordering rule: when
// the settings walk has a hard error its summary has already printed, the
// error is returned, and the notification walk is NEVER started.
func TestRunRewrapWalksSettingsHardErrorStopsTheRun(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	credReader := &rewrapFakeCredentialReader{pages: [][]store.NotificationCredentialRow{
		{rewrapCredentialRow("user-a", "discord",
			rewrapSealCredentialUnder(ctx, t, "user-a", notifycred.ChannelDiscord, oldKey, testRewrapCredentialDoc), true, 1)},
	}}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		notificationCredentials: true,
		stdout:                  &stdout, stderr: &stderr,
	}

	err := runRewrapWalks(t.Context(), rewrapFailingSettingsReader{}, &rewrapFakeWriter{},
		credReader, &rewrapFakeCredentialWriter{}, opts, quietLogger())

	if err == nil {
		t.Fatalf("a hard settings error must fail the run")
	}
	if len(credReader.calls) != 0 {
		t.Errorf("the notification walk must NOT start after a settings hard error, got %d list calls", len(credReader.calls))
	}
	if !strings.Contains(stdout.String(), "rewrap complete") {
		t.Errorf("the settings summary must still print on a hard error, got %q", stdout.String())
	}
	if strings.Contains(stdout.String(), "rewrap notification credentials complete") {
		t.Errorf("no notification summary may print when that walk never ran, got %q", stdout.String())
	}
}

// TestRunRewrapWalksRunsBothWalksAndReportsPartialFailures pins the
// orchestration matrix: a settings walk with ROW-LEVEL failures (no hardErr)
// still runs the notification walk, both summaries print, and the run returns
// a partial-run error; a notification hard list error prints its partial
// summary and returns the error; row-level failures in either walk return a
// non-nil error; two clean walks return nil.
func TestRunRewrapWalksRunsBothWalksAndReportsPartialFailures(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	garbageSettings := json.RawMessage(`"bm90LWEta2V5LWJ1dC1hLXZhbGlkLWJsb2ItZm9ybWF0` + strings.Repeat("A", 24) + `"`)
	garbageCredential := json.RawMessage(`"bm90LWEta2V5LWJ1dC1hLXZhbGlkLWJsb2ItZm9ybWF0` + strings.Repeat("A", 24) + `"`)
	goodCredential := func(userID string, channel notifycred.Channel) store.NotificationCredentialRow {
		return rewrapCredentialRow(userID, string(channel),
			rewrapSealCredentialUnder(ctx, t, userID, channel, oldKey, testRewrapCredentialDoc), true, 1)
	}

	tests := []struct {
		name            string
		settingsReader  settingsRowReader
		credReader      *rewrapFakeCredentialReader
		wantErr         bool
		wantWhy         string
		wantSettingsSum bool
		wantCredSum     bool
		wantCredCalls   int
	}{
		{
			name: "settings row failure still runs the notification walk and both summaries print",
			settingsReader: &rewrapFakeReader{rows: []store.UserSettingsRow{
				rewrapRowRow("user-s", garbageSettings, 1),
			}},
			credReader: &rewrapFakeCredentialReader{pages: [][]store.NotificationCredentialRow{
				{goodCredential("user-a", notifycred.ChannelDiscord)},
			}},
			wantErr: true, wantSettingsSum: true, wantCredSum: true, wantCredCalls: 2,
			wantWhy: "row-level failures are not hardErr: the notification walk must still run and both summaries must print",
		},
		{
			name:           "a notification hard list error prints its partial summary and returns the error",
			settingsReader: &rewrapFakeReader{},
			credReader:     &rewrapFakeCredentialReader{err: errors.New("connection reset by peer")},
			wantErr:        true, wantSettingsSum: true, wantCredSum: true, wantCredCalls: 1,
			wantWhy: "a hard list error aborts the notification walk after its partial summary",
		},
		{
			name:           "a notification row failure returns a partial-run error",
			settingsReader: &rewrapFakeReader{},
			credReader: &rewrapFakeCredentialReader{pages: [][]store.NotificationCredentialRow{
				{rewrapCredentialRow("user-a", "slack", garbageCredential, true, 1)},
			}},
			wantErr: true, wantSettingsSum: true, wantCredSum: true, wantCredCalls: 2,
			wantWhy: "row-level failures make the run partial and non-zero",
		},
		{
			name:           "two clean walks return nil and print both summaries",
			settingsReader: &rewrapFakeReader{},
			credReader: &rewrapFakeCredentialReader{pages: [][]store.NotificationCredentialRow{
				{goodCredential("user-a", notifycred.ChannelDiscord)},
			}},
			wantErr: false, wantSettingsSum: true, wantCredSum: true, wantCredCalls: 2,
			wantWhy: "a clean run of both walks is the success path",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			opts := &rewrapOptions{
				oldKey: oldKey, newKey: newKey, limit: 10,
				notificationCredentials: true,
				stdout:                  &stdout, stderr: &stderr,
			}

			err := runRewrapWalks(t.Context(), tc.settingsReader, &rewrapFakeWriter{},
				tc.credReader, &rewrapFakeCredentialWriter{}, opts, quietLogger())

			if (err != nil) != tc.wantErr {
				t.Errorf("%s: wantErr=%v, got err=%v — %s", tc.name, tc.wantErr, err, tc.wantWhy)
			}
			if len(tc.credReader.calls) != tc.wantCredCalls {
				t.Errorf("%s: expected %d notification list calls, got %d — %s",
					tc.name, tc.wantCredCalls, len(tc.credReader.calls), tc.wantWhy)
			}
			out := stdout.String()
			if tc.wantSettingsSum && !strings.Contains(out, "rewrap complete") {
				t.Errorf("%s: the settings summary must print, got %q", tc.name, out)
			}
			if tc.wantCredSum && !strings.Contains(out, "rewrap notification credentials complete") {
				t.Errorf("%s: the notification summary must print, got %q", tc.name, out)
			}
		})
	}
}

// TestRunRewrapWalksConflictsMakeTheRunPartial pins the review fix: when
// BOTH walks run, a conflicted row in EITHER walk makes the run return a
// partial-run error after both required summaries have printed. A conflict
// is UNRESOLVED — the competing writer may have preserved the old-key
// ciphertext while bumping the version, so the row is not known to be
// current under either key — and the run must not report success. The
// settings-only path is the documented exception: with no notification walk
// requested the old behaviour is preserved verbatim, including
// conflicted-only success. No read-back or retry is added, and the cursors
// keep advancing past failed/conflicted rows exactly as before.
func TestRunRewrapWalksConflictsMakeTheRunPartial(t *testing.T) {
	ctx := t.Context()
	oldKey, newKey := rewrapCredentialFixtureKeys(t)

	settingsConflictRow := func(userID string) store.UserSettingsRow {
		return rewrapRowRow(userID, rewrapSealUnder(t, userID, oldKey, testRewrapDoc), 1)
	}
	credConflictRow := func(userID string, channel notifycred.Channel) store.NotificationCredentialRow {
		return rewrapCredentialRow(userID, string(channel),
			rewrapSealCredentialUnder(ctx, t, userID, channel, oldKey, testRewrapCredentialDoc), true, 1)
	}

	tests := []struct {
		name             string
		settingsRows     []store.UserSettingsRow
		settingsMode     string
		credPages        [][]store.NotificationCredentialRow
		credMode         string
		notificationWalk bool
		wantErr          bool
		wantCredCalls    int
		wantWhy          string
	}{
		{
			name:         "a settings conflict with both walks running returns an error",
			settingsRows: []store.UserSettingsRow{settingsConflictRow("user-s")},
			settingsMode: rewrapFakeModeConflict,
			credPages: [][]store.NotificationCredentialRow{
				{credConflictRow("user-a", notifycred.ChannelDiscord)},
			},
			credMode:         rewrapFakeModeOK,
			notificationWalk: true,
			wantErr:          true,
			wantCredCalls:    2,
			wantWhy:          "a settings conflict is unresolved — the competing writer may have preserved the old-key ciphertext while bumping the version — so the run must not report success; the notification walk still runs and both summaries still print",
		},
		{
			name:         "a notification conflict with both walks running returns an error",
			settingsRows: nil,
			settingsMode: rewrapFakeModeOK,
			credPages: [][]store.NotificationCredentialRow{
				{credConflictRow("user-a", notifycred.ChannelDiscord)},
			},
			credMode:         rewrapFakeModeConflict,
			notificationWalk: true,
			wantErr:          true,
			wantCredCalls:    2,
			wantWhy:          "a notification conflict is unresolved and must not be reported as success",
		},
		{
			name:         "a settings-only conflict keeps the old conflicted-only success",
			settingsRows: []store.UserSettingsRow{settingsConflictRow("user-s")},
			settingsMode: rewrapFakeModeConflict,
			credPages:    nil,
			credMode:     rewrapFakeModeOK,
			// No notification flag and no notification cursor: the OLD
			// settings-only behaviour, verbatim.
			notificationWalk: false,
			wantErr:          false,
			wantCredCalls:    0,
			wantWhy:          "the settings-only path preserves its existing behaviour exactly, including conflicted-only success; the notification reader must never be called",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			opts := &rewrapOptions{
				oldKey: oldKey, newKey: newKey, limit: 10,
				notificationCredentials: tc.notificationWalk,
				stdout:                  &stdout, stderr: &stderr,
			}
			credReader := &rewrapFakeCredentialReader{pages: tc.credPages}

			err := runRewrapWalks(ctx,
				&rewrapFakeReader{rows: tc.settingsRows}, &rewrapFakeWriter{mode: tc.settingsMode},
				credReader, &rewrapFakeCredentialWriter{mode: tc.credMode},
				opts, quietLogger())

			if (err != nil) != tc.wantErr {
				t.Errorf("%s: wantErr=%v, got err=%v — %s", tc.name, tc.wantErr, err, tc.wantWhy)
			}
			if len(credReader.calls) != tc.wantCredCalls {
				t.Errorf("%s: expected %d notification list calls, got %d — %s",
					tc.name, tc.wantCredCalls, len(credReader.calls), tc.wantWhy)
			}
			out := stdout.String()
			if !strings.Contains(out, "rewrap complete") {
				t.Errorf("%s: the settings summary must print, got %q", tc.name, out)
			}
			if tc.notificationWalk && !strings.Contains(out, "rewrap notification credentials complete") {
				t.Errorf("%s: the notification summary must print when both walks run, got %q", tc.name, out)
			}
			if !tc.notificationWalk && strings.Contains(out, "rewrap notification credentials complete") {
				t.Errorf("%s: no notification summary may print in a settings-only run, got %q", tc.name, out)
			}

			// THE LEAK BOUNDARY ON THIS PATH: no key, no base64 key and no
			// plaintext fragment may appear in the error, stdout or stderr.
			needles := []string{
				testRewrapOldKey, testRewrapNewKey,
				base64.StdEncoding.EncodeToString(oldKey),
				base64.StdEncoding.EncodeToString(newKey),
				testRewrapDoc, `"theme"`, `"dark"`,
				testRewrapCredentialDoc, "test-secret-token",
			}
			streams := []struct {
				name string
				text string
			}{{"stdout", out}, {"stderr", stderr.String()}}
			if err != nil {
				streams = append(streams, struct {
					name string
					text string
				}{"error", err.Error()})
			}
			for _, stream := range streams {
				for _, needle := range needles {
					if strings.Contains(stream.text, needle) {
						t.Errorf("%s: needle %q must never appear in %s, got %q — a key or a plaintext in any stream or the error crosses the at-rest boundary",
							tc.name, needle, stream.name, stream.text)
					}
				}
			}
		})
	}
}

// TestRunRewrapWalksSettingsOnlyWhenNoNotificationWalkIsRequested pins the
// compatibility requirement: with no -notification-credentials flag and no
// -notification-cursor, the run is the OLD settings-only walk — the
// notification reader is never called and no notification summary prints.
func TestRunRewrapWalksSettingsOnlyWhenNoNotificationWalkIsRequested(t *testing.T) {
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	credReader := &rewrapFakeCredentialReader{pages: [][]store.NotificationCredentialRow{
		{rewrapCredentialRow("user-a", "discord", json.RawMessage(`"Z2FyYmFnZQ=="`), true, 1)},
	}}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	err := runRewrapWalks(t.Context(), &rewrapFakeReader{}, &rewrapFakeWriter{},
		credReader, &rewrapFakeCredentialWriter{}, opts, quietLogger())

	if err != nil {
		t.Fatalf("an empty settings walk with no notification walk requested must be clean, got %v", err)
	}
	if len(credReader.calls) != 0 {
		t.Errorf("the notification reader must never be called when no notification walk is requested, got %d calls", len(credReader.calls))
	}
	if strings.Contains(stdout.String(), "rewrap notification credentials complete") {
		t.Errorf("no notification summary may print in a settings-only run, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "rewrap complete") {
		t.Errorf("the settings summary must print, got %q", stdout.String())
	}
}
