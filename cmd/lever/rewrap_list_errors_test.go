// Tests for rewrap's list-failure arms: the type-only stderr diagnostic, the
// secret-free hardErr, and the printing seam that main.go uses to print the
// returned error. A driver error can carry a row value inside its text, and the
// row value on this route is the sealed document — so these tests pin that no
// driver text or row value escapes through any path main prints.
//
// These tests moved out of rewrap_test.go in the same commit that grew that file
// past the 600-line tripwire, per AGENTS.md's rule that the split happens in the
// commit that grows the file. The row-walk tests stay in rewrap_test.go; the
// notification-credential half lives in rewrap_notification_credentials_test.go.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestRewrapWalkListFailureDiagnosticLogsTheErrorTypeOnly pins the review
// fix in rewrap.go's list-failure arm: the stderr diagnostic must carry the
// error's TYPE (rewrapErrorType), never its raw text — a driver error can
// carry a row value inside, and the row value on this route is the sealed
// document. The hardErr is now a FIXED message (see
// TestRewrapWalkListFailureHardErrIsSecretFree): the walk still aborts with a
// hard error and still prints its partial summary, but the returned error
// carries no driver text because main prints it with %v.
func TestRewrapWalkListFailureDiagnosticLogsTheErrorTypeOnly(t *testing.T) {
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	// A driver-shaped error whose TEXT carries a row value: the exact shape
	// the type-only rule exists to keep out of the logs.
	const rowValue = "sealed-document-value-must-never-appear"
	listErr := errors.New("driver: row value " + rowValue + " rejected")
	reader := &rewrapFailingListReader{err: listErr}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	result := rewrapWalk(t.Context(), reader, &rewrapFakeWriter{}, opts, quietLogger())

	if result.hardErr == nil {
		t.Fatalf("a list failure must remain a hard error, got none — the fix must not change hardErr behaviour")
	}
	diag := stderr.String()
	if !strings.Contains(diag, "list failed at cursor") {
		t.Errorf("the list-failure diagnostic must still go to stderr, got %q", diag)
	}
	if !strings.Contains(diag, rewrapErrorType(listErr)) {
		t.Errorf("the diagnostic must log the error's TYPE (%s), got %q", rewrapErrorType(listErr), diag)
	}
	if strings.Contains(diag, listErr.Error()) || strings.Contains(diag, rowValue) {
		t.Errorf("the diagnostic must NOT carry the raw error text or any row value, got %q — the type-only logging rule is the leak boundary", diag)
	}
	if !strings.Contains(stdout.String(), "rewrap complete") {
		t.Errorf("the partial summary must still print on a hard error, got %q", stdout.String())
	}
}

// TestRewrapWalkListFailureHardErrIsSecretFree pins the review fix in
// rewrap.go's list-failure arm: the hardErr the walk RETURNS must be a fixed
// message that carries no driver text. The stderr diagnostic already logs the
// error's TYPE only (TestRewrapWalkListFailureDiagnosticLogsTheErrorTypeOnly),
// but main prints the RETURNED error with %v — so a wrapped driver error would
// put a row value on process stderr despite the type-only log. The needle is
// a row value inside the driver error's text, the exact shape a pgx error
// carries when the failing statement names a bound parameter.
func TestRewrapWalkListFailureHardErrIsSecretFree(t *testing.T) {
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	const rowValue = "sealed-document-value-must-never-appear"
	listErr := errors.New("driver: row value " + rowValue + " rejected")
	reader := &rewrapFailingListReader{err: listErr}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	result := rewrapWalk(t.Context(), reader, &rewrapFakeWriter{}, opts, quietLogger())

	if result.hardErr == nil {
		t.Fatalf("a list failure must remain a hard error, got none — the fix must not change hardErr behaviour")
	}
	// The returned error must be a fixed, non-wrapping message: it names the
	// failure and the cursor, and carries neither the driver text nor the row
	// value. The underlying error stays available internally only if a caller
	// needs it; it must never escape through this path.
	if strings.Contains(result.hardErr.Error(), rowValue) ||
		strings.Contains(result.hardErr.Error(), listErr.Error()) {
		t.Errorf("hardErr must not carry driver text or a row value, got %q — main prints the returned error with %%v, so the leak reaches process stderr", result.hardErr.Error())
	}
	// The hard-error vs row-level distinction is preserved: the walk still
	// aborts with a hardErr and the partial summary still prints.
	if !strings.Contains(stdout.String(), "rewrap complete") {
		t.Errorf("the partial summary must still print on a hard error, got %q", stdout.String())
	}
	// The settings-only adapter must return the same secret-free error.
	if err := rewrapWalkError(result); err == nil {
		t.Fatalf("rewrapWalkError must propagate the hard error, got nil")
	} else if strings.Contains(err.Error(), rowValue) {
		t.Errorf("rewrapWalkError must not reintroduce the row value, got %q", err.Error())
	}
}

// TestRewrapListFailureErrorTextIsSecretFreeAtThePrintingSeam drives the
// production path end to end — runRewrapWalks with a settings list failure —
// and asserts on the error the way main prints it: main's dispatch block does
// `fmt.Fprintf(os.Stderr, "rewrap: %v\n", err)` and then os.Exit(1). The test
// reproduces that formatting WITHOUT spawning os.Exit, so the exact bytes that
// would reach process stderr are asserted secret-free. A wrapped driver error
// here is the original leak: the type-only stderr diagnostic is fine, but the
// returned error's text is what main prints.
func TestRewrapListFailureErrorTextIsSecretFreeAtThePrintingSeam(t *testing.T) {
	oldKey := decodeMasterKey(testRewrapOldKey)
	newKey := decodeMasterKey(testRewrapNewKey)
	if oldKey == nil || newKey == nil {
		t.Fatalf("test fixture keys must decode")
	}

	const rowValue = "sealed-document-value-must-never-appear"
	settingsReader := &rewrapFailingListReader{err: errors.New("driver: row value " + rowValue + " rejected")}
	credReader := &rewrapFakeCredentialReader{}
	var stdout, stderr bytes.Buffer
	opts := &rewrapOptions{
		oldKey: oldKey, newKey: newKey, limit: 10,
		stdout: &stdout, stderr: &stderr,
	}

	err := runRewrapWalks(t.Context(), settingsReader, &rewrapFakeWriter{},
		credReader, &rewrapFakeCredentialWriter{}, opts, quietLogger())
	if err == nil {
		t.Fatalf("a settings list failure must fail the run, got nil")
	}

	// main.go's exact printing seam: "rewrap: %v\n" on stderr, then exit.
	printed := fmt.Sprintf("rewrap: %v\n", err)
	if strings.Contains(printed, rowValue) {
		t.Errorf("the error main prints must not contain the row value, got %q — this is the leak the fix removes", printed)
	}
	if len(credReader.calls) != 0 {
		t.Errorf("the notification walk must not start after a settings hard error, got %d list calls", len(credReader.calls))
	}
}

// rewrapFailingListReader is a settingsRowReader whose list always fails
// with the error it was built with.
type rewrapFailingListReader struct {
	err error
}

func (f *rewrapFailingListReader) ListUserSettingsAfter(ctx context.Context, cursor string, limit int) ([]store.UserSettingsRow, error) {
	return nil, f.err
}
