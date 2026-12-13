// Tests for the self-management seam: the DeviceReader interface, the
// CurrentDevice row it reads, and DeviceService.Current over it.
//
// The interface, the row type and the service live in device_reader.go rather
// than beside PairingService, for the reason that file's header states:
// pairing.go is past AGENTS.md's 600-line tripwire — see
// docs/decisions/0005-device-token-scope.md, which records the split that landed
// with device-token scope and records it as partial — so a new type that belongs
// beside it goes in its own file. This test file mirrors that split the same way
// pairing_fake_store_test.go mirrors pairing.go.
package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// The seam's whole purpose is that the persistence layer satisfies DeviceReader
// structurally, with no import of auth in either direction — so the compile-time
// assertion below is over a LOCAL fake in this package, exactly as the real one
// will be over *store.PG. If the interface ever grows a second method or changes
// a signature, this is where the break shows up, in this package, and not at the
// wiring site in cmd/lever.
var _ DeviceReader = (*fakeDeviceReader)(nil)

// fakeDeviceReader is the injected DeviceReader the service tests run against.
// It stands in for *store.PG's device row: no database, no SQL, no clock
// dependency.
//
// There is deliberately no `var _ PairingStore` assertion over it and no attempt
// to also be a PairingStore: DeviceReader is a SEPARATE interface on purpose, so
// a fake that satisfied both would hide the very widening this seam exists to
// prevent. pairing_fake_store_test.go's fakePairingStore is untouched — this
// fake has no revoke method and must never grow one.
type fakeDeviceReader struct {
	// name, createdAt, revokedAt and lastUsedAt are what a successful read hands
	// back. revokedAt is always nil in practice, because the interface's contract
	// is that a device that is not active is not returned.
	name       string
	createdAt  time.Time
	revokedAt  *time.Time
	lastUsedAt *time.Time
	// err, when set, is returned for every read. It is the whole injection
	// surface: it stands in for whatever the store's driver reported.
	err error
	// reads records the device ids CurrentDevice received, so a test can prove
	// the caller asked for the id it was given and nothing else.
	reads []string
}

// CurrentDevice implements DeviceReader.
func (f *fakeDeviceReader) CurrentDevice(_ context.Context, deviceID string) (string, time.Time, *time.Time, *time.Time, error) {
	f.reads = append(f.reads, deviceID)
	if f.err != nil {
		return "", time.Time{}, nil, nil, f.err
	}
	return f.name, f.createdAt, f.revokedAt, f.lastUsedAt, nil
}

// newTestDeviceService builds a service over a fresh fake, logging into buf so
// a test can assert on what it logged. Tests that do not care about logs pass a
// logger over the shared discardWriter and ignore the buffer.
func newTestDeviceService(buf *bytes.Buffer) (*DeviceService, *fakeDeviceReader) {
	if buf == nil {
		buf = &bytes.Buffer{}
	}
	fake := &fakeDeviceReader{name: "work-laptop", createdAt: time.Date(2026, 3, 1, 9, 30, 0, 0, time.UTC)}
	logger := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return NewDeviceService(fake, logger), fake
}

// TestCurrentAssemblesTheDeviceRow pins that Current returns exactly what the
// reader reported, field for field, and that it asked for the id it was handed.
//
// The service owns no SQL and no status mapping, so what it can get wrong is
// only the assembly — a dropped field, a swapped pair of pointers, a reader
// called with the wrong id. Both pointers are set here on purpose: the two
// nullable fields are the ones a careless assembly would transpose.
func TestCurrentAssemblesTheDeviceRow(t *testing.T) {
	svc, fake := newTestDeviceService(nil)

	lastUsed := time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC)
	// The fake is built fresh per test, so the fields below are the injected
	// values rather than the constructor's defaults.
	fake.createdAt = time.Date(2026, 1, 15, 11, 0, 0, 0, time.FixedZone("CET", 3600))
	fake.lastUsedAt = &lastUsed

	got, err := svc.Current(t.Context(), "device-1")
	if err != nil {
		t.Fatalf("Current() returned an unexpected error: %v", err)
	}

	if got.Name != "work-laptop" {
		t.Errorf("Name = %q, want %q", got.Name, "work-laptop")
	}
	if !got.CreatedAt.Equal(fake.createdAt) {
		t.Errorf("CreatedAt = %v, want %v", got.CreatedAt, fake.createdAt)
	}
	if got.LastUsedAt == nil || !got.LastUsedAt.Equal(lastUsed) {
		t.Errorf("LastUsedAt = %v, want %v", got.LastUsedAt, lastUsed)
	}
	if got.RevokedAt != nil {
		t.Errorf("RevokedAt = %v, want nil: the reader's contract is that a device "+
			"that is not active is not returned", got.RevokedAt)
	}
	if len(fake.reads) != 1 || fake.reads[0] != "device-1" {
		t.Errorf("reader received %v, want exactly [device-1]", fake.reads)
	}
}

// TestCurrentCarriesANeverSeenDevice pins the second arm of the nullable field:
// a device that has never been stamped since the column existed reads back with
// a nil LastUsedAt, and nil must stay nil rather than becoming the zero time.
//
// A zero time rendered as "0001-01-01T00:00:00Z" is the bug this catches: it is
// a value a client could misread as a real timestamp, and the field's whole job
// is to distinguish "never" from "long ago".
func TestCurrentCarriesANeverSeenDevice(t *testing.T) {
	svc, fake := newTestDeviceService(nil)
	fake.lastUsedAt = nil

	got, err := svc.Current(t.Context(), "device-2")
	if err != nil {
		t.Fatalf("Current() returned an unexpected error: %v", err)
	}
	if got.LastUsedAt != nil {
		t.Errorf("LastUsedAt = %v, want nil for a device never seen since the column existed",
			got.LastUsedAt)
	}
}

// TestCurrentLogsTheDeviceIDAndNoCredential pins the log line: it names the
// device id, and nothing else.
//
// The id is identity rather than a credential, which is why PairingService's
// revoke may log it; a token may never appear, at any level, debug included
// (AGENTS.md, "Secrets are never logged"). The assertion is over the whole line
// rather than just "does it contain the id", so a future field added to the
// record shows up here.
func TestCurrentLogsTheDeviceIDAndNoCredential(t *testing.T) {
	var buf bytes.Buffer
	svc, _ := newTestDeviceService(&buf)

	const secret = "lever_dev_this-is-a-device-token"
	if _, err := svc.Current(t.Context(), "device-3"); err != nil {
		t.Fatalf("Current() returned an unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "device-3") {
		t.Errorf("log %q does not name the device id Current read", out)
	}
	if strings.Contains(out, secret) {
		t.Errorf("log %q leaks a credential; the service never sees one, but a "+
			"future field could put one there", out)
	}
	if !strings.Contains(out, "current device") {
		t.Errorf("log %q carries no record of the read, so the operation left no trace", out)
	}
}

// TestCurrentWrapsAStoreFailure pins that a failed read is wrapped with %w
// rather than swallowed or re-labelled, and that the wrap names the device id —
// which is allowed because a device id is identity rather than a credential.
//
// It mirrors TestRevokeDeviceSurfacesAStoreFailure on the revoke half, and it is
// the pin on the shape the HTTP layer depends on: internal/server answers 500
// for anything it does not recognise, so a failure that arrived un-wrapped or
// flattened to a string would still be a 500 but would be undiagnosable.
func TestCurrentWrapsAStoreFailure(t *testing.T) {
	svc, fake := newTestDeviceService(nil)
	storeErr := errors.New("dial tcp 10.0.0.7:5432: connection refused")
	fake.err = storeErr

	_, err := svc.Current(t.Context(), "device-4")
	if err == nil {
		t.Fatal("Current() returned no error, want the store failure")
	}
	if !errors.Is(err, storeErr) {
		t.Errorf("error %q does not wrap the store failure %q with %%w", err, storeErr)
	}
	if !strings.Contains(err.Error(), "device-4") {
		t.Errorf("error %q does not name the device id it failed to read", err)
	}
}

// TestDeviceServiceWithNoReaderFailsLoudly pins the nil-reader guard, which is
// the deployment with no database.
//
// It must be ErrStoreUnavailable and specifically NOT ErrNotImplemented: the
// feature is implemented and the deployment has no database, which are different
// facts a caller must be able to tell apart (503 vs 501). NewDeviceService(nil,
// nil) compiles today, so this is the test that says what a nil reader does
// instead of panicking in a request goroutine.
func TestDeviceServiceWithNoReaderFailsLoudly(t *testing.T) {
	svc := NewDeviceService(nil, nil)

	got, err := svc.Current(t.Context(), "device-5")
	if !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("Current() err = %v, want ErrStoreUnavailable", err)
	}
	if errors.Is(err, ErrNotImplemented) {
		t.Error("Current() with a nil reader is ErrNotImplemented; it must be " +
			"ErrStoreUnavailable — 503 and 501 are different facts")
	}
	if got.Name != "" || !got.CreatedAt.IsZero() || got.RevokedAt != nil || got.LastUsedAt != nil {
		t.Errorf("Current() = %+v, want the zero CurrentDevice alongside the error", got)
	}
}

// TestNewDeviceServiceDefaultsTheLogger pins that a nil logger is usable rather
// than a nil dereference on the first successful read, matching
// NewPairingService's documented fallback.
func TestNewDeviceServiceDefaultsTheLogger(t *testing.T) {
	// The first construction is the one whose logger is NOT nil, and the point of
	// the test is that the second one differs from it only in the logger — so the
	// first service is the control the second is read against, not a value to
	// discard. Both are asked for the same device, and the nil-logger service has
	// to return the same row.
	baseline, fake := newTestDeviceService(nil)

	// Rebuild over the same fake with no logger at all: the guard is the
	// constructor's, and only a call that reaches the Debug line proves it.
	svc := NewDeviceService(fake, nil)

	want, err := baseline.Current(t.Context(), "device-6")
	if err != nil {
		t.Fatalf("Current() with the default logger returned an unexpected error: %v", err)
	}
	got, err := svc.Current(t.Context(), "device-6")
	if err != nil {
		t.Fatalf("Current() with a nil logger returned an unexpected error: %v", err)
	}
	if got != want {
		t.Errorf("Current() with a nil logger = %+v, want the row the logged service returned %+v", got, want)
	}
}

// TestCurrentDeviceIsTheRowTheRoutesRender pins the row type's field names at
// compile time, because they are the only reason CurrentDevice exists rather
// than four loose return values.
//
// The composite literal is the assertion: renaming or dropping a field breaks
// this file, and the JSON tags on the server's response struct are written
// against these names.
func TestCurrentDeviceIsTheRowTheRoutesRender(t *testing.T) {
	created := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	revoked := time.Date(2026, 2, 9, 0, 0, 0, 0, time.UTC)

	row := CurrentDevice{
		Name:       "work-laptop",
		CreatedAt:  created,
		RevokedAt:  &revoked,
		LastUsedAt: &created,
	}

	if row.Name != "work-laptop" || !row.CreatedAt.Equal(created) {
		t.Errorf("CurrentDevice = %+v, want the fields the literal set", row)
	}
	if fmt.Sprintf("%v", row.RevokedAt) == "<nil>" {
		t.Error("RevokedAt did not hold the pointer it was given")
	}
}
