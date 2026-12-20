// The test doubles and the harness behind the two self-management routes.
//
// Split from handlers_devices_test.go because the two together passed 680 lines,
// and AGENTS.md's 600-line tripwire says a file that crosses it gets split in the
// commit that grows it. The seam is the natural one: this file is the DOUBLE and
// the injection surface, handlers_devices_test.go is the tests. It is the same
// split the pairing card makes between pairing_fake_store_test.go and
// handlers_pairing_test.go, at the same boundary.
//
// Nothing here touches fakePairingStore, and adding a method to that type would
// be a bug: its DeviceByTokenHash and RevokeDevice bodies deliberately return
// errors saying "must not be called by the claim route", and the claim tests
// depend on those bodies staying unreachable.
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
)

// The device every test in the device-route tests authenticates as. The id is
// what the fake verifier injects into the request context, so it is also the id
// the handler must hand to the service and to the store — the whole point of a
// self-scoped route is that the id never comes from the URL.
const (
	testDeviceToken = "lever_dev_device-under-test-token"
	testDeviceID    = "device-under-test"
	testDeviceName  = "test-laptop"
	// testDeviceUserID is the owning human's users.id the fake verifier stamps
	// on the device it injects. It is IDENTITY, not a credential (see
	// auth.Device.UserID's own doc), so a literal in a test is fine — and it is
	// what lets the owner_id assertions discriminate a handler that reads the
	// context's device from one that hardcodes a value.
	testDeviceUserID = "user-under-test"
)

// devicesPath is the route both handlers serve.
const devicesPath = "/v1/devices/current"

// fakeDeviceReader is the injected auth.DeviceReader the read route is driven
// over.
//
// A fake SERVICE would be impossible — Deps.Devices is a concrete
// *auth.DeviceService with unexported fields — so the real service is built over
// this fake with auth.NewDeviceService, exactly as the pairing card builds a real
// *auth.PairingService over fakePairingStore. That is better than a fake service
// would be anyway: the behaviour under test is what the handler does with a row
// the service assembled, and the real service has to be in the path for that to
// mean anything.
//
// There is no `var _` assertion because this package uses none for its doubles;
// a drifted fake fails to compile at the auth.NewDeviceService call site, which
// is loud and local.
type fakeDeviceReader struct {
	// name and createdAt are what a successful read hands back.
	name       string
	createdAt  time.Time
	lastUsedAt *time.Time
	// err, when set, is returned for every read. It is the whole injection
	// surface, and it is what the 500 arm is pinned with.
	err error
	// reads records the device ids the service asked for, in order. This is how
	// a test proves the handler passed the CONTEXT's device id and not something
	// else — the assertion the route's self-scoping rests on.
	reads []string
}

// CurrentDevice implements auth.DeviceReader.
//
// revokedAt is always nil: the interface's contract is that a device which is not
// active is not returned, so a fake that stamped one would be testing a row the
// real store never hands back.
func (f *fakeDeviceReader) CurrentDevice(_ context.Context, deviceID string) (string, time.Time, *time.Time, *time.Time, error) {
	f.reads = append(f.reads, deviceID)
	if f.err != nil {
		return "", time.Time{}, nil, nil, f.err
	}
	return f.name, f.createdAt, nil, f.lastUsedAt, nil
}

// fakeDeviceVerifier is the injected auth.TokenVerifier.
//
// It answers ONE device for ONE token and nothing else, which is all the
// middleware needs to put a device in the context. It is deliberately not a map:
// a map of tokens would be a second source of truth about which credentials
// exist, and the only property under test is that a request carrying
// testDeviceToken reaches a handler with the right device in its context.
//
// The Device it returns CARRIES A SCOPE, and that field is load-bearing rather
// than decorative: RequireDeviceToken compares the route's requirement against
// Device.Scope, and a Device with an empty Scope covers nothing — every d.do()
// call in handlers_devices_test.go would answer 403 instead of reaching a
// handler.
type fakeDeviceVerifier struct {
	// tokens records the raw tokens the middleware presented. It is how the log
	// hygiene test knows which secret to scan the buffer for, and how it proves
	// the request really carried a credential rather than passing vacuously.
	tokens []string
	// userID is the owning human's users.id stamped on the Device. The zero
	// value therefore answers the UNOWNED device ("", per auth.Device.UserID's
	// doc), which is the arm the owner_id tests need to reach; an owned device
	// is built by passing testDeviceUserID through newDevicesServer. It is a
	// FIELD rather than a constant precisely so the unowned arm is reachable:
	// without a settable value here the arm is unreachable and its assertion
	// would pass against a handler hardcoding "".
	userID string
}

// VerifyDeviceToken implements auth.TokenVerifier.
func (f *fakeDeviceVerifier) VerifyDeviceToken(_ context.Context, token string) (auth.Device, error) {
	f.tokens = append(f.tokens, token)
	if token != testDeviceToken {
		return auth.Device{}, fmt.Errorf("auth: no device for token: %w", auth.ErrInvalidToken)
	}
	return auth.Device{ID: testDeviceID, Name: testDeviceName, Scope: auth.ScopeDevice, UserID: f.userID}, nil
}

// fakeDevicePairingStore is the injected auth.PairingStore the REVOKE route is
// driven over.
//
// It records the device ids RevokeDevice received, which is how a test proves
// the handler revoked the context's device. The other four methods answer errors
// saying they must not be called: the route mints nothing, claims nothing, and
// never verifies — verification is the middleware's, over its own verifier — so a
// call to any of them is a bug this fake reports rather than hides.
type fakeDevicePairingStore struct {
	// revoked records the device ids the handler revoked, in order.
	revoked []string
	// revokeErr, when set, is returned by RevokeDevice.
	revokeErr error
}

// RevokeDevice implements auth.PairingStore.
func (f *fakeDevicePairingStore) RevokeDevice(_ context.Context, deviceID string) error {
	f.revoked = append(f.revoked, deviceID)
	if f.revokeErr != nil {
		return f.revokeErr
	}
	return nil
}

// InsertPairingCode implements auth.PairingStore. The revoke route never mints.
func (*fakeDevicePairingStore) InsertPairingCode(context.Context, string, string, string, string, time.Time) error {
	return errors.New("fake: InsertPairingCode must not be called by the device routes")
}

// ClaimPairingCode implements auth.PairingStore. The device routes never claim.
func (*fakeDevicePairingStore) ClaimPairingCode(context.Context, string) (string, string, error) {
	return "", "", errors.New("fake: ClaimPairingCode must not be called by the device routes")
}

// DeviceByTokenHash implements auth.PairingStore. The device routes never verify
// a token: that is the middleware's job, and it goes through Deps.Verifier, not
// through a store the handlers can reach.
func (*fakeDevicePairingStore) DeviceByTokenHash(context.Context, string) (string, string, error) {
	return "", "", errors.New("fake: DeviceByTokenHash must not be called by the device routes")
}

// DeviceScopeByTokenHash implements auth.PairingStore, and the device routes never
// call it for the same reason they never call DeviceByTokenHash: verification is
// the middleware's, over the fakeDeviceVerifier above, and nothing a handler can
// reach verifies a token. The method exists because auth.PairingStore was
// widened with a scoped lookup, not because a device route grew one. Its four
// strings are the scoped lookup's whole shape, owner id included, so the miss is
// four empties.
func (*fakeDevicePairingStore) DeviceScopeByTokenHash(context.Context, string) (string, string, string, string, error) {
	return "", "", "", "", errors.New("fake: DeviceScopeByTokenHash must not be called by the device routes")
}

// devicesServer bundles the server under test with the doubles whose state a test
// asserts on.
//
// The log buffer comes back from newDevicesServer as a separate value rather than
// a field of this struct, because newTestLogger returns a *bytes.Buffer it has
// already handed to slog and a logger writes into the buffer it was built with —
// there is no way to read a stream back out of a running logger.
type devicesServer struct {
	// srv is the server under test, built the way newPairingServer builds one.
	srv *Server
	// reader is the injected auth.DeviceReader, and reader.reads is how a test
	// proves which device id the handler asked for.
	reader *fakeDeviceReader
	// pairingStore is the injected auth.PairingStore behind Deps.Pairing, and
	// pairingStore.revoked is how a test proves which device id was revoked.
	pairingStore *fakeDevicePairingStore
	// verifier is the injected auth.TokenVerifier; the log hygiene test reaches
	// for it to read back the token the middleware presented.
	verifier *fakeDeviceVerifier
}

// newDevicesServer builds a server with every collaborator the device routes need
// wired: a Verifier that authenticates testDeviceToken, a real DeviceService over
// a recording reader, and a real PairingService over a recording store.
//
// The userID argument is stamped on the Device the Verifier injects, so a caller
// controls whether the authenticated device is OWNED (pass testDeviceUserID) or
// UNOWNED (pass ""). It is a parameter rather than a constant because the
// unowned arm of owner_id is only testable through a settable value: a fake
// hardcoding the owned id makes the arm unreachable, and a test asserting ""
// there would pass against a handler hardcoding "".
//
// It is a NEW constructor rather than a widened newPairingServer, whose signature
// is shared by nineteen call sites and must not change. It builds over testDeps()
// and testConfig() rather than widening either: testDeps() must stay limiter-free
// and must stay free of a Devices field, because a non-nil Devices on every
// existing server test would turn the nil-collaborator cases into untestable ones.
//
// The log buffer is returned alongside the server for the reason on devicesServer.
func newDevicesServer(t *testing.T, userID string) (*Server, *bytes.Buffer, *devicesServer) {
	t.Helper()

	logger, buf := newTestLogger()

	fakes := &devicesServer{
		reader:       &fakeDeviceReader{name: testDeviceName, createdAt: time.Date(2026, 1, 15, 11, 0, 0, 0, time.UTC)},
		pairingStore: &fakeDevicePairingStore{},
		verifier:     &fakeDeviceVerifier{userID: userID},
	}

	deps := testDeps()
	deps.Verifier = fakes.verifier
	deps.Devices = auth.NewDeviceService(fakes.reader, logger)
	deps.Pairing = auth.NewPairingService(fakes.pairingStore, logger)

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	fakes.srv = srv
	return srv, buf, fakes
}

// do drives one request through the REAL router, so the request runs the global
// middleware chain, the group's throttle and s.requireDeviceToken() before it
// reaches the handler.
//
// This is the first test in the repository to drive a route PAST
// RequireDeviceToken into a real handler. Until now every PROTECTED route was a
// 501 seam and testDeps() supplied no Verifier, so no test ever reached a
// notifications handler with a working credential. That is why this file wires a
// fake Verifier at all, and why the shape of that wiring is worth reading before
// any case in handlers_devices_test.go is changed.
//
// (The notifications card is what ended the "every protected route was a seam"
// half of that sentence — there are no 501s left — but this file's reason for
// existing is untouched: it still wires the only fake verifier the device routes
// have.)
func (d *devicesServer) do(t *testing.T, method, path string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+testDeviceToken)
	rec := httptest.NewRecorder()
	d.srv.Router().ServeHTTP(rec, req)
	return rec
}
