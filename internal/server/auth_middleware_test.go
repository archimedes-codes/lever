// The auth seam at the router: the ONE place a request is proved to traverse
// lever's real chi mux, clear RequireDeviceToken on the strength of a valid
// device token, and land on a /v1 handler.
//
// Why this file exists. Two suites already drive POST /v1/notifications/test
// and neither covers this. server_test.go's TestProtectedRouteRequiresAToken
// and cmd/lever's TestPairingSeamsAreNilButHealthzStillAnswers both assert the
// NO-database answers — 503 with a bearer token, 401 without — and both are
// right to. internal/auth's TestPairingServiceDrivesTheRealMiddleware drives
// RequireDeviceToken with a hand-built handler and never touches a router. So
// before this file, nothing in the tree proved that a real token survives
// routeNotifications' r.Use(s.requireDeviceToken()) and reaches a handler: the
// wiring in routes.go could be dropped, or a group re-ordered so the
// middleware never runs, and every existing test would still be green.
//
// Split from server_test.go on the file-size rule (AGENTS.md: a file at the
// tripwire is not a file to append to), and named for its subject. The
// no-database answers stay exactly where they are and are untouched here.
package server

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/jackc/pgx/v5"
)

// liveDeviceToken is the bearer token this file presents. It is a fixture, not a
// credential: nothing verifies it against a database and it authenticates
// nothing anywhere. The hash the fake store resolves is derived from it with
// auth.HashToken rather than hardcoded, so the test exercises the same
// hash-then-lookup path the service ships.
const liveDeviceToken = "lever_dev_under-test"

// errDeviceMiss is the error a revoked or never-issued device produces, shaped
// exactly as internal/store produces it.
//
// It is pgx.ErrNoRows rather than an errors.New, because that is the value a
// revoked row really yields: deviceSQLName carries `AND revoked_at IS NULL`, so
// a revoked device is a miss, and store_pairing.go reports the miss as
// fmt.Errorf("store: no active device for token: %w", scanErr).
//
// This file uses it only to make an unseeded token MISS. Translating that miss
// into auth.ErrInvalidToken — the half that makes a revoked device a 401 rather
// than a 503 — is cmd/lever's job, and is what cmd/lever/verifier_test.go pins
// by driving the real pairingStoreAdapter. Pinning it here would pin a copy:
// errors.Is matches by identity, so a fake in this package can only ever
// exercise the middleware's generic-error arm.
var errDeviceMiss = fmt.Errorf("store: no active device for token: %w", pgx.ErrNoRows)

func TestValidDeviceTokenReachesTheNotificationsHandler(t *testing.T) {
	// THE 501 IS THE ASSERTION. Do not "fix" it to a 200.
	//
	// notificationTestHandler (handlers_seams.go) is an unimplemented seam, so
	// it answers 501 and nothing else. Getting 501 is only reachable if the
	// request was authenticated: RequireDeviceToken answers 401 with no
	// credential and 503 when it cannot check one, and 404/405 would mean the
	// route vanished. So 501 says exactly one thing — the middleware let this
	// request through to the handler the router registered for it.
	//
	// Rewriting the handler to a real 200 makes this test still meaningful
	// (change want to http.StatusOK). Rewriting the HANDLER and leaving want at
	// 501, or loosening want to "not 401 and not 503", would throw the proof
	// away, because every one of the failure modes above is also not-401 and
	// not-503.
	//
	// Three assertions, because one number is not enough to carry this claim.
	//
	// The 501 is the load-bearing one, and it is ONE-SIDED on its own: drop
	// requireDeviceToken from the notifications group and an unauthenticated
	// request also reaches notificationTestHandler and also gets 501. Verified by
	// breaking routes.go and watching this test stay green while its sibling below
	// went red. So neither the 501 nor the route pattern proves auth ran; only
	// the store lookup at the bottom of this function does.
	//
	// The route pattern and the logged status are kept because they are the
	// request log's contract and they are free: they say the request was matched
	// to /v1/notifications/test and that what the client received is what lever
	// logged. If the route stopped being registered, the status check below would
	// already fire; the route field is the direct evidence of which pattern
	// matched.
	logger, buf := newTestLogger()
	lookup := &liveDeviceStore{
		id:   "device-under-test",
		name: "work-laptop",
	}
	srv := newTestServerWithVerifier(t, logger, lookup)

	req := httptest.NewRequest(http.MethodPost, "/v1/notifications/test", nil)
	req.Header.Set("Authorization", "Bearer "+liveDeviceToken)
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("POST /v1/notifications/test with a valid device token = %d, want 501 "+
			"(body %q): the request did not reach notificationTestHandler, so either "+
			"requireDeviceToken refused it, or routeNotifications stopped mounting it, "+
			"or the router no longer registers the route at all", rec.Code, rec.Body.String())
	}

	record := lastJSONRecord(t, buf.String())
	if got := record["route"]; got != "/v1/notifications/test" {
		t.Errorf("request log route = %v, want %q: the request was matched to a "+
			"different pattern than the one this test is about", got, "/v1/notifications/test")
	}
	if got := record["status"]; got != float64(http.StatusNotImplemented) {
		t.Errorf("request log status = %v, want 501: what the client got and what was "+
			"logged disagree, so one of them is not the router's answer", got)
	}

	// THE STORE LOOKUP IS THE HALF THAT PROVES AUTH RAN. The middleware is the
	// only thing in the program that ever calls VerifyDeviceToken, so a lookup
	// arriving at the store is direct evidence that requireDeviceToken ran and
	// let the request through. This is also a second tripwire: the hash recorded
	// is auth.HashToken of the presented bearer token, so a service that stopped
	// hashing before looking up fails here rather than silently querying with the
	// wrong key.
	if len(lookup.hashes) != 1 {
		t.Fatalf("DeviceScopeByTokenHash was called %d time(s), want exactly 1: the "+
			"middleware never ran, so the 501 above was not earned by a valid token",
			len(lookup.hashes))
	}
	if want := auth.HashToken(liveDeviceToken); lookup.hashes[0] != want {
		t.Errorf("the store was asked about hash %q, want %q: the presented token was "+
			"not the one verified, so the service did not hash the bearer token before "+
			"looking it up", lookup.hashes[0], want)
	}
}

func TestTheRouterDistinguishesAValidTokenFromNoToken(t *testing.T) {
	// The counterexample that keeps the test above honest, in one request: same
	// router, same route, same store, only the credential differs — and the
	// answer moves from 501 to 401.
	//
	// Without it, a 501 from /v1/notifications/test could in principle come from
	// a router whose middleware chain never runs; pairing the two answers rules
	// that out, because a chain that never runs answers every request the same
	// way.
	srv := newTestServerWithVerifier(t, quietTestLogger(), &liveDeviceStore{
		id:   "device-under-test",
		name: "work-laptop",
	})

	rec := serve(srv, http.MethodPost, "/v1/notifications/test")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("POST /v1/notifications/test with no credential = %d, want 401", rec.Code)
	}
}

// The device identity itself is NOT asserted here, and that is a property of the
// tree rather than an oversight: auth.DeviceFrom is the only reader, it is
// unexported-key so no other package can reach the value, and
// notificationTestHandler is a seam that ignores its request entirely — so there
// is no way for a test in internal/server to observe the injected Device without
// editing production code to expose it. The status is the assertion this file can
// make. The identity half IS pinned, one layer over, in internal/auth's
// TestPairingServiceDrivesTheRealMiddleware, which drives the same middleware
// directly with a handler that reads DeviceFrom.

// newTestServerWithVerifier builds a server exactly as main does, over a store
// this test supplies, with Deps.Verifier set to a REAL auth.PairingService
// running over it.
//
// The bare service is legitimate here and is the point. The mis-wiring this
// package must NOT pin is cmd/lever's — whether the verifier it wires translates
// a device miss — and that lives in cmd/lever/verifier_test.go, which drives the
// real pairingStoreAdapter and tokenVerifier through the same router. internal/server
// is one layer below and can only ever assert the middleware's contract: a
// verifier that resolves a token is accepted, one that returns
// auth.ErrInvalidToken is refused.
func newTestServerWithVerifier(t *testing.T, logger *slog.Logger, lookup auth.PairingStore) *Server {
	t.Helper()

	deps := Deps{
		Store:    store.NewDisabled(),
		Notifier: nil, // the server must supply a working default
		Version:  "v0.0.0-test",
		Commit:   "abc1234",
		// The bare service, on purpose: this package is below cmd/lever and can
		// only assert the middleware's contract.
		Verifier: auth.NewPairingService(lookup, logger),
	}

	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return srv
}

// quietTestLogger is a logger that writes nowhere, for the tests in this file
// that assert on the response rather than on the log.
func quietTestLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// liveDeviceStore is an auth.PairingStore that answers one hash with one device
// and every other hash with the same "no such device" miss the persistence layer
// produces for a revoked row.
//
// It is deliberately NOT an extension of fakePairingStore in
// pairing_fake_store_test.go. That file's doc comment states its method set
// mirrors auth.PairingStore exactly and that its whole injection surface is
// claimErr — a claim-route double, whose DeviceByTokenHash exists only to fail
// loudly if the claim route ever grows a lookup. Adding a second subject to it
// would make it two doubles wearing one name.
type liveDeviceStore struct {
	// id and name are what the one live device resolves to.
	id   string
	name string
	// hashes records the token hashes DeviceScopeByTokenHash was asked about,
	// which is how the test proves the SERVICE hashed the presented bearer token
	// before touching the store — the same tripwire fakePairingStore.codes gives
	// the claim tests.
	//
	// It counts the SCOPED lookup, not DeviceByTokenHash: the service resolves
	// through DeviceScopeByTokenHash (see auth.PairingService.VerifyDeviceToken,
	// which delegates to VerifyDeviceTokenWithScope), so DeviceByTokenHash is
	// never reached from a router request. Counting the method the lookup
	// actually goes through is the only way the assertion in
	// TestValidDeviceTokenReachesTheNotificationsHandler still covers the lookup
	// at all — a counter on an unreachable method reads 0 forever and quietly
	// stops asserting anything.
	hashes []string
}

// DeviceScopeByTokenHash resolves the hash the test seeded, and misses otherwise.
//
// This is the one fake in the tree that MUST resolve, and the reason is the
// scope: the middleware answers 403 for a Device whose Scope covers nothing the
// route names, so a fake handing back "" would 403 every request and the 501 the
// notifications tests assert would become unreachable. It returns the real
// ScopeDevice for the same reason auth.PairingService does.
//
// It returns "user-1" as the fourth string, the device's OWNER, because a
// settings route in a later wave authenticates through this store and a route
// scoped by Device.UserID must be able to find an owner. A fake answering "" here
// would make every owner-scoped assertion in those tests assert about nobody.
func (s *liveDeviceStore) DeviceScopeByTokenHash(_ context.Context, tokenHash string) (string, string, string, string, error) {
	s.hashes = append(s.hashes, tokenHash)

	if tokenHash == auth.HashToken(liveDeviceToken) {
		return s.id, s.name, auth.ScopeDevice, "user-1", nil
	}
	return "", "", "", "", errDeviceMiss
}

// DeviceByTokenHash stays as it is, because auth.PairingStore kept the method
// when the scoped one was added: its two-string return is what keeps
// internal/store from importing auth, and its shape is pinned by an assertion on
// *store.PG. Nothing in this package reaches it any more — the service resolves
// through DeviceScopeByTokenHash — so it answers the same miss and is not the
// one the lookup counter above watches.
func (s *liveDeviceStore) DeviceByTokenHash(_ context.Context, tokenHash string) (string, string, error) {
	s.hashes = append(s.hashes, tokenHash)

	if tokenHash == auth.HashToken(liveDeviceToken) {
		return s.id, s.name, nil
	}
	return "", "", errDeviceMiss
}

// InsertPairingCode fails loudly: nothing in this file mints.
func (*liveDeviceStore) InsertPairingCode(context.Context, string, string, string, time.Time) error {
	panic("liveDeviceStore.InsertPairingCode must not be called by a router auth test")
}

// ClaimPairingCode fails loudly: nothing in this file claims.
func (*liveDeviceStore) ClaimPairingCode(context.Context, string) (string, string, error) {
	panic("liveDeviceStore.ClaimPairingCode must not be called by a router auth test")
}

// RevokeDevice fails loudly: nothing in this file revokes.
func (*liveDeviceStore) RevokeDevice(context.Context, string) error {
	panic("liveDeviceStore.RevokeDevice must not be called by a router auth test")
}
