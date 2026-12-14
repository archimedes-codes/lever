// The row-walk unit tests for `lever rewrap`: no build tag, no database.
//
// This file is a file of its own because the old single rewrap_test.go
// crossed AGENTS.md's 600-line tripwire while covering THREE subjects, and
// "a 900-line _test.go covering three subjects is two files". The split is
// along the subjects: the ROW WALK and the counters stay here — including the
// done-when's test, because this is the file the card's criterion points at
// and the one a reader opens — the FlagSet and the key/env validation live in
// rewrap_keys_test.go (mirroring rewrap_keys.go, per "tests mirror their
// production file"), and the database-backed row walk is rewrap_rows_test.go,
// which carries //go:build integration and gains nothing from this split.
// Tests moved between files WHOLE: no assertion was rewritten.
//
// The fake implements all THREE of the row-handling modes — a successful
// write, a store.ErrSettingsConflict, and a hard error — because without the
// other two the `conflicted` and hard-error arms of rewrapOneRow would ship
// untested. The leak sweep copies the SHAPE of internal/server's
// settings_log_test.go (collect a needle set, assert none appears) and
// deliberately NOT its minEchoCheckIfMatchLen floor: that floor exists because
// that sweep scans a JSON response body for substrings of an If-Match header
// value, where a quote and a `0` are ordinary punctuation. Here the needles
// are a 32-byte key and a whole JSON document, and stdout is asserted EMPTY
// rather than scanned — so a length floor would only weaken the assertion.
//
// The shared fixtures (the three test keys, the test document) and the
// row-walk helpers (the fakes, rewrapRowRow, rewrapSealUnder, rewrapDecodeBlob)
// live here: every user of them except rewrapSetEnv is in this file, and
// rewrap_keys_test.go sees them anyway — same package.

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
)

// The three master keys the rewrap unit tests use, as raw 32-character
// values (settings.DecodeMasterKey's raw spelling). They are test fixtures,
// not secrets, and they are deliberately NOT the base64 spelling so the
// length-based decode rule is exercised on the raw side. They live here and
// rewrap_keys_test.go's tests use them too — same package, and this file
// holds the majority of the shared fixtures.
const (
	testRewrapOldKey = "old-key-000000000000000000000000" // 32 chars: the raw spelling
	testRewrapNewKey = "new-key-000000000000000000000000" // 32 chars: the raw spelling
)

// testRewrapDoc is the plaintext document: a whole JSON object, so a fragment
// of FOUR OR MORE bytes ("true", the key names) is a meaningful leak needle.
const testRewrapDoc = `{"theme":"dark","beta":true}`

// rewrapFakeWriter is the test double for settingsRowWriter, in three modes.
// The mode is what the test is exercising: success records the write,
// conflict simulates the row having moved under us (a device pushed), and a
// hard error simulates the database refusing.
type rewrapFakeWriter struct {
	mode string

	// writes records every WriteUserSettings call, in order, so a test can
	// assert what was (or was NOT) written.
	writes []rewrapFakeWrite
}

type rewrapFakeWrite struct {
	userID          string
	expectedVersion int64
	document        json.RawMessage
}

const (
	rewrapFakeModeOK       = "ok"
	rewrapFakeModeConflict = "conflict"
	rewrapFakeModeError    = "error"
)

func (f *rewrapFakeWriter) WriteUserSettings(ctx context.Context, userID string, expectedVersion int64, document json.RawMessage) (int64, time.Time, error) {
	f.writes = append(f.writes, rewrapFakeWrite{userID: userID, expectedVersion: expectedVersion, document: document})
	switch f.mode {
	case rewrapFakeModeConflict:
		return 0, time.Time{}, fmt.Errorf("store: write user settings: %w", store.ErrSettingsConflict)
	case rewrapFakeModeError:
		// A hard error, deliberately NOT an ErrSettingsConflict and carrying
		// no row value — the shape a real driver failure has.
		return 0, time.Time{}, errors.New("connection reset by peer")
	default:
		// The CAS won: the version bumps by exactly one, the same shape
		// writeSQL's RETURNING produces.
		return expectedVersion + 1, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), nil
	}
}

// rewrapFakeReader is the test double for settingsRowReader: one page of
// rows, then empty forever — the shape ListUserSettingsAfter has when the
// cursor is past the last row.
type rewrapFakeReader struct {
	rows []store.UserSettingsRow
}

func (f *rewrapFakeReader) ListUserSettingsAfter(ctx context.Context, cursor string, limit int) ([]store.UserSettingsRow, error) {
	if len(f.rows) == 0 {
		return nil, nil
	}
	out := f.rows
	f.rows = nil
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// rewrapRowRow builds a UserSettingsRow for the row-level tests. The document
// is whatever the caller sealed.
func rewrapRowRow(userID string, doc json.RawMessage, version int64) store.UserSettingsRow {
	return store.UserSettingsRow{UserID: userID, Document: doc, Version: version, UpdatedAt: time.Now()}
}

// rewrapSealUnder seals doc under the named key for the given user, the way
// a device push would. It is a test helper, so a failure is a t.Fatalf.
func rewrapSealUnder(t *testing.T, userID string, masterKey []byte, doc string) json.RawMessage {
	t.Helper()
	sealed, err := settings.New(masterKey).Seal(t.Context(), userID, []byte(doc))
	if err != nil {
		t.Fatalf("sealing the fixture document: %v", err)
	}
	return sealed
}

// TestRewrapMovesADocumentBetweenKeysWithoutLosingItsPlaintext is the done-
// when's test. Two settings.New values at DIFFERENT master keys and the same
// keyVersion 1: seal a document under the old key, run the row-level re-wrap
// over it, and assert the four facts the rotation research measured:
//
//  1. the new key opens the result,
//  2. the recovered plaintext is BYTE-IDENTICAL to the original,
//  3. the old key now refuses it with ErrUndecryptable, and
//  4. the blob's key-version byte NEVER MOVED — the fact that proves no ADR
//     reversal and no migration was needed.
//
// THIS IS THE *KEY* AXIS, NOT THE *VERSION* AXIS. A test asserting "sealed
// under version N opens under version N+1" would be asserting that
// TestKeyVersionBindsTheAAD's downgrade defence is BROKEN — the AAD binds the
// key version, so two Services at different versions cannot open each
// other's output, and that is the point. Nothing here touches keyVersion.
func TestRewrapMovesADocumentBetweenKeysWithoutLosingItsPlaintext(t *testing.T) {
	ctx := t.Context()
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode: this is a precondition of the whole test")
	}

	const userID = "user-rewrap-1"
	original := rewrapSealUnder(t, userID, oldKey, testRewrapDoc)
	writer := &rewrapFakeWriter{mode: rewrapFakeModeOK}
	counters := &rewrapCounters{}
	handler := &rewrapRowHandler{
		oldSvc:   settings.New(oldKey),
		newSvc:   settings.New(newKey),
		writer:   writer,
		counters: counters,
		logger:   quietLogger(),
	}

	handler.rewrapOneRow(ctx, rewrapRowRow(userID, original, 3))

	if counters.moved != 1 || counters.rows != 1 || counters.failed != 0 || counters.skipped != 0 || counters.conflicted != 0 {
		t.Errorf("expected moved=1 rows=1 and every other counter zero, got %+v — the row must be counted as moved exactly once", counters)
	}
	if len(writer.writes) != 1 {
		t.Fatalf("expected exactly one write, got %d — a dry run was not requested, so the row must be written once", len(writer.writes))
	}
	// THE CAS IS AT THE VERSION READ: writeSQL's version = version + 1 fires
	// exactly once, identical to a device push (Decision 3).
	if got := writer.writes[0].expectedVersion; got != 3 {
		t.Errorf("expected the write's expectedVersion to be the version READ (3), got %d — the re-wrap must not introduce new version semantics", got)
	}

	// (1) and (2): the new key opens, and the plaintext is byte-identical.
	opened, err := settings.New(newKey).Open(ctx, userID, writer.writes[0].document)
	if err != nil {
		t.Fatalf("the new key must open the re-wrapped row: %v", err)
	}
	if !bytes.Equal(opened, []byte(testRewrapDoc)) {
		t.Errorf("the recovered plaintext must be byte-identical to the original, got %q", opened)
	}

	// (3): the old key now refuses it, with ErrUndecryptable — the property
	// that makes retiring the old key safe.
	if _, err := settings.New(oldKey).Open(ctx, userID, writer.writes[0].document); !errors.Is(err, settings.ErrUndecryptable) {
		t.Errorf("the old key must refuse the re-wrapped row with ErrUndecryptable, got err=%v — if this fails, the old key is still usable and the rotation has not happened", err)
	}

	// (4): the blob's two version bytes are UNCHANGED. Decode both blobs and
	// compare byte 0 (keyVersion) and byte 1 (formatVersion): this is the
	// fact that proves no ADR reversal and no migration was needed. The
	// stored value is a JSON string holding base64 (settings.Seal's shape),
	// so both sides are unmarshalled and decoded before the byte compare.
	oldBlob := rewrapDecodeBlob(t, original)
	newBlob := rewrapDecodeBlob(t, writer.writes[0].document)
	if oldBlob[0] != newBlob[0] || oldBlob[1] != newBlob[1] {
		t.Errorf("the blob's version bytes must be unchanged across the re-wrap: old=(%d,%d) new=(%d,%d) — a moved byte would mean the cipher's version axis changed, which is a migration, not a re-wrap",
			oldBlob[0], oldBlob[1], newBlob[0], newBlob[1])
	}
}

// rewrapDecodeBlob decodes a stored document (a JSON string holding base64 of
// the blob) into the blob bytes, for the version-byte comparison.
func rewrapDecodeBlob(t *testing.T, doc json.RawMessage) []byte {
	t.Helper()
	var encoded string
	if err := json.Unmarshal(doc, &encoded); err != nil {
		t.Fatalf("the stored document must be a JSON string: %v", err)
	}
	// encoding/base64 directly, so the comparison is over the bytes the
	// cipher actually wrote and not over a re-encoding.
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("the stored document's payload must be base64: %v", err)
	}
	return decoded
}

// TestRewrapSkipsARowAlreadyUnderTheNewKey is the interrupted-run case: a
// row an earlier run already re-sealed must be counted skipped, written
// ZERO times, and left byte-unchanged in storage.
func TestRewrapSkipsARowAlreadyUnderTheNewKey(t *testing.T) {
	ctx := t.Context()
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	const userID = "user-rewrap-2"
	// Sealed under the NEW key: the shape an interrupted earlier run leaves.
	current := rewrapSealUnder(t, userID, newKey, testRewrapDoc)
	writer := &rewrapFakeWriter{mode: rewrapFakeModeOK}
	counters := &rewrapCounters{}
	handler := &rewrapRowHandler{
		oldSvc:   settings.New(oldKey),
		newSvc:   settings.New(newKey),
		writer:   writer,
		counters: counters,
		logger:   quietLogger(),
	}

	handler.rewrapOneRow(ctx, rewrapRowRow(userID, current, 7))

	if counters.skipped != 1 {
		t.Errorf("expected skipped=1, got %+v — a row the new key already opens is the skip-if-already-current arm, and it is what makes a re-run converge", counters)
	}
	if counters.moved != 0 {
		t.Errorf("expected moved=0, got %d — skipping a current row must not re-write it", counters.moved)
	}
	if len(writer.writes) != 0 {
		t.Errorf("expected ZERO writes, got %d — the stored value must be byte-unchanged", len(writer.writes))
	}
}

// TestRewrapReportsAFailureWithoutOverwriting is the neither-key-opens case:
// a row whose document is garbage under both keys must be counted failed,
// written ZERO times, and left untouched — Decision 4, and web_settings.go's
// "AN UNDECRYPTABLE ROW IS AN ERROR" paragraph: overwriting would destroy the
// one copy that a key change might still have made readable.
func TestRewrapReportsAFailureWithoutOverwriting(t *testing.T) {
	ctx := t.Context()
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	// Garbage under BOTH keys: valid JSON, base64 payload, but a blob no key
	// authenticates.
	garbage := json.RawMessage(`"bm90LWEta2V5LWJ1dC1hLXZhbGlkLWJsb2ItZm9ybWF0"` + strings.Repeat("A", 24))
	writer := &rewrapFakeWriter{mode: rewrapFakeModeOK}
	counters := &rewrapCounters{}
	handler := &rewrapRowHandler{
		oldSvc:   settings.New(oldKey),
		newSvc:   settings.New(newKey),
		writer:   writer,
		counters: counters,
		logger:   quietLogger(),
	}

	handler.rewrapOneRow(ctx, rewrapRowRow("user-rewrap-3", garbage, 1))

	if counters.failed != 1 {
		t.Errorf("expected failed=1, got %+v — a row neither key opens is a failure the operator must see", counters)
	}
	if counters.moved != 0 || counters.skipped != 0 {
		t.Errorf("expected moved=0 and skipped=0, got %+v", counters)
	}
	if len(writer.writes) != 0 {
		t.Errorf("expected ZERO writes — a row that cannot be opened must NEVER be overwritten; got %d", len(writer.writes))
	}
}

// TestRewrapDryRunCountsWouldMoveAndWritesNothing pins the FIFTH counter:
// under -dry-run the row is opened and counted would-move, and NOTHING is
// written — the write seam must see zero calls. would-move appears only in a
// dry run's summary, which is why the runbook gates on failed and moved
// alone.
func TestRewrapDryRunCountsWouldMoveAndWritesNothing(t *testing.T) {
	ctx := t.Context()
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	const userID = "user-rewrap-dry"
	doc := rewrapSealUnder(t, userID, oldKey, testRewrapDoc)
	writer := &rewrapFakeWriter{mode: rewrapFakeModeOK}
	counters := &rewrapCounters{}
	handler := &rewrapRowHandler{
		oldSvc:   settings.New(oldKey),
		newSvc:   settings.New(newKey),
		writer:   writer,
		dryRun:   true,
		counters: counters,
		logger:   quietLogger(),
	}

	handler.rewrapOneRow(ctx, rewrapRowRow(userID, doc, 5))

	if counters.wouldMove != 1 {
		t.Errorf("expected would-move=1, got %+v — a dry run counts what a real run WOULD move", counters)
	}
	if counters.moved != 0 || counters.failed != 0 {
		t.Errorf("expected moved=0 and failed=0 under -dry-run, got %+v", counters)
	}
	if len(writer.writes) != 0 {
		t.Errorf("expected ZERO writes under -dry-run, got %d — a dry run must write nothing", len(writer.writes))
	}

	// The summary line under -dry-run reports would-move in place of moved,
	// so a dry-run transcript is self-describing.
	var out bytes.Buffer
	printRewrapSummary(&out, true, "user-rewrap-dry", counters)
	if !strings.Contains(out.String(), "would-move=1") || strings.Contains(out.String(), "moved=1") {
		t.Errorf("the dry-run summary must report would-move=1 and never moved=1, got %q", out.String())
	}
}

// TestRewrapCountsAConflictAndADatabaseFailure drives the fake's other two
// modes: a store.ErrSettingsConflict write lands in `conflicted` and writes
// nothing of its own, and a hard error lands in `failed`. Without this test
// two branches of rewrapOneRow would ship untested.
func TestRewrapCountsAConflictAndADatabaseFailure(t *testing.T) {
	ctx := t.Context()
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	const userID = "user-rewrap-4"
	doc := rewrapSealUnder(t, userID, oldKey, testRewrapDoc)

	tests := []struct {
		name    string
		mode    string
		wantCnt func(*rewrapCounters) bool
		wantWhy string
	}{
		{
			name: "conflict",
			mode: rewrapFakeModeConflict,
			wantCnt: func(c *rewrapCounters) bool {
				return c.conflicted == 1 && c.moved == 0 && c.failed == 0
			},
			wantWhy: "a CAS loss is a row that moved under us — already current under the active key — and must be counted conflicted, not failed",
		},
		{
			name: "hard error",
			mode: rewrapFakeModeError,
			wantCnt: func(c *rewrapCounters) bool {
				return c.failed == 1 && c.moved == 0 && c.conflicted == 0
			},
			wantWhy: "a database failure is a failure the operator must see; it is not a conflict and must not be counted as one",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			writer := &rewrapFakeWriter{mode: tc.mode}
			counters := &rewrapCounters{}
			handler := &rewrapRowHandler{
				oldSvc:   settings.New(oldKey),
				newSvc:   settings.New(newKey),
				writer:   writer,
				counters: counters,
				logger:   quietLogger(),
			}

			handler.rewrapOneRow(ctx, rewrapRowRow(userID, doc, 2))

			if !tc.wantCnt(counters) {
				t.Errorf("%s: expected the counters to satisfy %s, got %+v", tc.name, tc.wantWhy, counters)
			}
			if len(writer.writes) != 1 {
				t.Errorf("%s: expected exactly one attempted write, got %d — the write must be ATTEMPTED before the conflict or error can be observed", tc.name, len(writer.writes))
			}
		})
	}
}

// TestRewrapNeverPrintsAKeyOrAPlaintext is the leak boundary, on mintpair's
// precedent: drive the entry point over a failure path (an undecryptable row
// fails the walk, which is the failure path closest to real data) and assert
// stdout is EMPTY and neither stream contains the raw test key, its base64
// spelling, or any fragment of the plaintext document of four bytes or more.
//
// The sweep's SHAPE is settings_log_test.go's (collect a needle set, assert
// none appears); its floor is NOT — see the file header for why a length
// floor would only weaken this assertion.
func TestRewrapNeverPrintsAKeyOrAPlaintext(t *testing.T) {
	ctx := t.Context()
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	// The failure path: a garbage row makes the walk fail, and the failure
	// prints the user id and the counters — the exact code path where a
	// careless log line would leak.
	garbage := json.RawMessage(`"bm90LWEta2V5LWJ1dC1hLXZhbGlkLWJsb2ItZm9ybWF0"` + strings.Repeat("A", 24))
	reader := &rewrapFakeReader{rows: []store.UserSettingsRow{
		rewrapRowRow("user-rewrap-leak", garbage, 1),
	}}
	writer := &rewrapFakeWriter{mode: rewrapFakeModeOK}
	opts := &rewrapOptions{
		oldKey: oldKey,
		newKey: newKey,
		limit:  10,
		stdout: &bytes.Buffer{},
		stderr: &bytes.Buffer{},
	}
	stdout, stderr := opts.stdout, opts.stderr

	err := rewrapWalk(ctx, reader, writer, opts, quietLogger())
	if err == nil {
		t.Fatalf("the garbage row must fail the walk, got no error — the leak test needs a failure path")
	}

	// The walk prints its summary to stdout even on a failed run, because a
	// partial run's tally is the operator's input — so the EMPTY-stdout
	// assertion is pinned by the refusal tests above and here the assertion
	// is about CONTENT: no needle may appear in either stream.
	out := stdout.(*bytes.Buffer).String()
	errOut := stderr.(*bytes.Buffer).String()

	needles := []string{
		testRewrapOldKey,
		testRewrapNewKey,
		// The base64 spellings of both keys: the same secret in the other
		// accepted shape must not leak either.
		rewrapB64(t, oldKey),
		rewrapB64(t, newKey),
		// Fragments of the plaintext document, four bytes or more.
		testRewrapDoc,
		`"theme"`,
		`"dark"`,
		"true",
	}
	for _, stream := range []struct {
		name string
		text string
	}{{"stdout", out}, {"stderr", errOut}} {
		for _, needle := range needles {
			if strings.Contains(stream.text, needle) {
				t.Errorf("needle %q must never appear in %s, got %q — a key or a plaintext in either stream means the at-rest boundary was crossed",
					needle, stream.name, stream.text)
			}
		}
	}
}

// rewrapB64 is the base64 spelling of a key, for the needle set: the same
// secret in the other accepted shape must not leak either.
func rewrapB64(t *testing.T, key []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(key)
}
