// Tests for the notification-credential WALK and the two-walk orchestration of
// `lever rewrap`: the composite-cursor advance, the list-failure arms, the leak
// sweep over every log line, and the runRewrapWalks ordering and partial-failure
// rules.
//
// These tests moved out of rewrap_notification_credentials_test.go in the same
// commit that grew that file past the 600-line tripwire, per AGENTS.md's rule
// that the split happens in the commit that grows the file. The row-handler
// tests and the shared fakes stay in the original file; this file reaches them
// because it is the same package. No build tag, no database — the fakes satisfy
// the same seams *store.PG satisfies in production.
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

	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/store"
)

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

// TestRewrapNotificationCredentialsWalkEmptyCursorFormatsAsEmpty proves that a
// walk which never advanced past the initial cursor reports an empty cursor in
// both its result and its completion summary, not a slash with two empty halves.
func TestRewrapNotificationCredentialsWalkEmptyCursorFormatsAsEmpty(t *testing.T) {
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	reader := &rewrapFakeCredentialReader{}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	result := rewrapNotificationCredentialsWalk(t.Context(), reader, &rewrapFakeCredentialWriter{}, opts, quietLogger())

	if result.hardErr != nil {
		t.Fatalf("an empty walk must complete cleanly, got %v", result.hardErr)
	}
	if result.cursor != "" {
		t.Errorf("the empty walk result cursor = %q, want empty", result.cursor)
	}
	if !strings.Contains(stdout.String(), "rewrap notification credentials complete: cursor= rows=0") {
		t.Errorf("the empty walk summary must render an empty cursor field, got %q", stdout.String())
	}
	if strings.Contains(stdout.String(), "cursor=/") {
		t.Errorf("the empty walk summary must not invent a slash cursor, got %q", stdout.String())
	}
}

// TestRewrapNotificationCredentialsWalkInitialListFailureFormatsEmptyCursor
// pins the same empty-cursor shape on the abort path, including the returned
// result, hard error and stderr diagnostic.
func TestRewrapNotificationCredentialsWalkInitialListFailureFormatsEmptyCursor(t *testing.T) {
	oldKey, newKey := rewrapCredentialFixtureKeys(t)
	reader := &rewrapFakeCredentialReader{err: errors.New("connection reset by peer")}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	result := rewrapNotificationCredentialsWalk(t.Context(), reader, &rewrapFakeCredentialWriter{}, opts, quietLogger())

	if result.hardErr == nil {
		t.Fatal("an initial list failure must remain a hard error")
	}
	if result.cursor != "" {
		t.Errorf("the failed walk result cursor = %q, want empty", result.cursor)
	}
	if !strings.Contains(stdout.String(), "rewrap notification credentials complete: cursor= rows=0") {
		t.Errorf("the partial summary must render an empty cursor field, got %q", stdout.String())
	}
	if strings.Contains(result.hardErr.Error(), "after cursor / failed") ||
		strings.Contains(stderr.String(), "failed at cursor / after") {
		t.Errorf("the empty cursor must not be rendered as / in the error or diagnostic: error=%q stderr=%q", result.hardErr, stderr.String())
	}
	if !strings.Contains(result.hardErr.Error(), "after cursor  failed") ||
		!strings.Contains(stderr.String(), "failed at cursor  after rows=0") {
		t.Errorf("the empty cursor must remain an empty field in the error and diagnostic: error=%q stderr=%q", result.hardErr, stderr.String())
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
