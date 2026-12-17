package main

// The revoked-device seam, from the composition root: a request carrying a token
// whose device row is revoked must be refused 401 by lever's real router, and
// the only thing standing between that request and a 503 is the
// pairingStoreAdapter translation in pairing.go.
//
// This is the gap TDD step 2 of the device-token card is about, and it exists
// here rather than in internal/server for one structural reason. pairingStoreAdapter
// and tokenVerifier are unexported, so only this package can drive them — and
// only this package can produce the error they translate, because the miss is
// pgx.ErrNoRows and errors.Is matches by identity. A fake standing in for the
// store from internal/server can hand the middleware an auth.ErrInvalidToken and
// prove the middleware's 401 arm, but it cannot prove lever turns a revoked row
// into one. Both halves are pinned; they just have to live in the two packages
// that are allowed to pin them.
//
// Split from pairing_test.go on the file-size rule (AGENTS.md: a file at the
// tripwire is not a file to append to, and cmd/lever/pairing_test.go is 428
// lines already); this file is named for its subject, the verifier wiring.
//
// Helpers reused rather than duplicated: quietLogger, testConfig and newServer
// are shared with pairing_test.go and main_test.go. revokedStore is a new
// double because missStore answers ONE fixed error for every hash and cannot
// express "live device resolves, revoked device misses" in one store.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestRevokedDeviceIsRefusedByTheRouterNotTreatedAsABrokenLever(t *testing.T) {
	// A revoked laptop is the whole point of the card: the device row still
	// exists, revoked_at is stamped, and deviceSQLName's
	// `AND revoked_at IS NULL` makes the lookup a MISS. The client must be told
	// its credential is dead (401), not that lever is down (503).
	//
	// Two shapes of the same miss are pinned, because pairing.go's
	// deviceMissSentinels is a list and either could regress on its own:
	// store_pairing.go's wrap (the value that arrives today) and the raw driver
	// value the store's own comment says it is derived from.
	misses := []struct {
		name string
		err  error
	}{
		{"the miss store_pairing.go really returns for a revoked row", errRevokedDeviceMiss},
		{"the raw driver miss", pgx.ErrNoRows},
	}

	// The control, driven through the SAME router in the SAME test: a token that
	// resolves reaches the notification handler and answers 400 for its ABSENT
	// BODY. Without it a 401 would be satisfied by a router that refuses
	// everything, and the difference between 401 and "the handler ran" would be
	// unproven.
	//
	// THE CONTROL STATUS IS A 400 NOW and the choice is deliberate rather than a
	// re-typing of the old 501. The route was a seam when this test was written, so
	// its one stable answer was 501; it is implemented now, and the statuses it can
	// answer with an empty request are 401 (middleware), 400 (an absent body, from
	// inside the handler) and 503 (a nil collaborator — which this file's Deps
	// supplies, so it is live here). 400 is the one that can ONLY come from the
	// handler: no middleware produces it and no success path reaches it. A 204 would
	// not do, because 204 is also what a recipient MISS answers.
	t.Run("a live device reaches the handler", func(t *testing.T) {
		rec, body := postNotificationsWithToken(t, revokedDeviceVerifier(true), liveDeviceToken)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /v1/notifications/test for a live device with no body = %d, "+
				"want 400 (body %q): the handler behind the route is not being reached, "+
				"so the 401 below proves nothing", rec.Code, body)
		}
	})

	for _, miss := range misses {
		t.Run("a revoked device is refused: "+miss.name, func(t *testing.T) {
			rec, body := postNotificationsWithToken(t, revokedDeviceVerifier(false), "lever_dev_revoked")
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("POST /v1/notifications/test for a revoked device = %d, want 401 "+
					"(body %q): the store's device miss was not labelled "+
					"auth.ErrInvalidToken, so it matched neither arm of "+
					"RequireDeviceToken and fell through to 503 — which tells the "+
					"client its credential is fine and that lever is broken",
					rec.Code, body)
			}
		})
	}
}

func TestCompositionRootAnswers503WhenNoVerifierIsConfigured(t *testing.T) {
	// The contrast that gives the test above its meaning, from the real
	// composition root. With no LEVER_DATABASE_URL, buildPairing returns nil for
	// both seams, so the middleware has no verifier at all and falls back to
	// auth's unconfiguredVerifier: 503 for a bearer token, because nothing could
	// check it.
	//
	// "No verifier" and "revoked device" are different facts and must stay
	// different answers. This is the same assertion TestPairingSeamsAreNilButHealthzStillAnswers
	// makes from outside the process; here it is the in-process half of the pair
	// whose other half is the 401 above.
	cfg := testConfig()
	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with no database returned an error: %v", err)
	}
	defer app.store.Close()

	srv, err := newServer(cfg, quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/notifications/test", nil)
	req.Header.Set("Authorization", "Bearer lever_dev_anything")
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("POST /v1/notifications/test with a bearer token and no verifier = %d, "+
			"want 503: nothing configured a verifier, so this is lever saying it "+
			"could not check, which is a different fact from a dead credential", rec.Code)
	}
}

// errRevokedDeviceMiss is the error a revoked device produces today: the row is
// there, revoked_at is stamped, deviceSQLName's `AND revoked_at IS NULL` makes
// the lookup a miss, and store_pairing.go wraps pgx.ErrNoRows in its own message.
//
// Duplicated rather than imported on purpose. pairing.go names this shape in its
// doc comment as the reason the adapter exists, and a test that borrowed the
// store's construction would stop being a tripwire the day that wrap changed.
var errRevokedDeviceMiss = fmt.Errorf("store: no active device for token: %w", pgx.ErrNoRows)

// liveDeviceToken is the fixture token for the live-device case. Nothing
// verifies it against a database; auth.HashToken(liveDeviceToken) is the hash
// revokedStore resolves.
const liveDeviceToken = "lever_dev_under-test"

// revokedStore is an auth.PairingStore standing in for the devices table: one
// live device, and every other hash is the miss a revoked row produces.
//
// missStore in pairing_test.go is the same shape but answers ONE fixed error for
// every hash, so it cannot express "live device resolves, revoked device misses"
// in a single store — and that contrast is the assertion this file needs.
type revokedStore struct{ live bool }

// DeviceByTokenHash resolves the seeded hash when live is set and misses
// otherwise.
func (s *revokedStore) DeviceByTokenHash(_ context.Context, tokenHash string) (string, string, error) {
	if s.live && tokenHash == auth.HashToken(liveDeviceToken) {
		return "device-under-test", "work-laptop", nil
	}
	return "", "", errRevokedDeviceMiss
}

// DeviceScopeByTokenHash is the same two branches as DeviceByTokenHash, with the
// scope in the third position and the OWNER in the fourth.
//
// This is the one that matters in production: auth.PairingService.VerifyDeviceToken
// reaches the store through it, so it is the lookup the 401 for a revoked laptop
// is actually produced by. It answers the same miss value for the same reason —
// deviceSQLName's `AND revoked_at IS NULL` makes a revoked row a miss in either
// query — and it returns auth.ScopeDevice for the resolved device, because a
// resolved device with no scope covers nothing and the middleware would answer
// 403 instead of letting the live-device control reach its handler. The fourth
// string, "user-1", is that device's owner, and it is real rather than empty
// because a settings route in a later wave authenticates through this store and
// scopes itself by Device.UserID: an ownerless device would make every such
// assertion assert about nobody.
func (s *revokedStore) DeviceScopeByTokenHash(_ context.Context, tokenHash string) (string, string, string, string, error) {
	if s.live && tokenHash == auth.HashToken(liveDeviceToken) {
		return "device-under-test", "work-laptop", auth.ScopeDevice, "user-1", nil
	}
	return "", "", "", "", errRevokedDeviceMiss
}

// InsertPairingCode fails loudly: nothing here mints.
func (*revokedStore) InsertPairingCode(context.Context, string, string, string, string, time.Time) error {
	panic("revokedStore.InsertPairingCode must not be called by a revoked-device test")
}

// ClaimPairingCode fails loudly: nothing here claims.
func (*revokedStore) ClaimPairingCode(context.Context, string) (string, string, error) {
	panic("revokedStore.ClaimPairingCode must not be called by a revoked-device test")
}

// RevokeDevice fails loudly: nothing here revokes; revocation is simulated by
// the miss rather than performed.
func (*revokedStore) RevokeDevice(context.Context, string) error {
	panic("revokedStore.RevokeDevice must not be called by a revoked-device test")
}

// postNotificationsWithToken drives POST /v1/notifications/test on a real router
// built over verifier, and returns the recorder and the body text.
//
// The router is server.New rather than auth.RequireDeviceToken with a
// hand-built handler, because the gap being closed is the ROUTER's: that
// routeNotifications mounts requireDeviceToken on the group, and that the
// notifications route is reachable behind it. internal/auth already pins the
// middleware itself.
//
// THE REQUEST CARRIES NO BODY, and that is now part of what the helper means rather
// than an accident of its age. The route is implemented, so a request that reaches
// the handler with no body is refused by decodeNotificationBody with a 400 — a
// deterministic answer that says "the handler ran" and nothing about the transport,
// the notifier or the address lookup. Sending a body instead would drive the
// collaborator this file deliberately does NOT wire (Deps has no NotifierAddress and
// no Notifier beyond the server's log default), and the assertion would be about a
// deployment fact rather than about the credential.
func postNotificationsWithToken(t *testing.T, verifier auth.TokenVerifier, token string) (*httptest.ResponseRecorder, string) {
	t.Helper()

	srv, err := server.New(testConfig(), quietLogger(), server.Deps{
		Store:    store.NewDisabled(),
		Verifier: verifier,
	})
	if err != nil {
		t.Fatalf("server.New() returned an error: %v", err)
	}

	// No body, and no Content-Type: the 400 below is the absent-body refusal.
	req := httptest.NewRequest(http.MethodPost, "/v1/notifications/test", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)

	return rec, rec.Body.String()
}

// revokedDeviceVerifier assembles the production chain by hand, because
// buildPairing takes a *store.PG and a poolless one cannot answer a lookup.
//
// Every element is the type that ships: pairingStoreAdapter over a fake devices
// table, the real auth.PairingService over the adapter, and tokenVerifier — the
// type buildPairing wires into server.Deps.Verifier and the only type in the
// program with that method. live=false makes every hash a miss, which is what a
// revoked row is; live=true lets the one seeded token through.
func revokedDeviceVerifier(live bool) auth.TokenVerifier {
	adapter := productionSetPairingStore(nil)
	adapter.lookup = &revokedStore{live: live}

	return tokenVerifier{pairing: auth.NewPairingService(adapter, quietLogger())}
}
