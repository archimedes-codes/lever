//go:build integration

package main

// The router-level end-to-end proof of the device card's Done-when: a real
// device, a real token, a real revoke, and the token stopping. This is the one
// criterion that cannot be met by a unit test, because it spans all three tasks
// — the last_used_at column, the routes, and the throttled writer on the auth
// path.
//
// It is a NEW FILE rather than an extension of pairing_test.go because that
// file carries no integration tag (package main on line 1), and AGENTS.md's
// "tests mirror their production file" favours a devices_test.go beside the
// buildDevices wiring in main.go. This second split exists because devices_test.go
// crossed AGENTS.md's 600-line breakpoint: the fixture header there anticipated
// this move — "a test that needs a MIGRATED schema but not the composition root's
// app — one that drives the store or an adapter directly — must not have to build
// the app it is not testing" — and the tests below are the router half of that
// split, while devices_test.go keeps the fixtures, the owner chain and the
// adapter tests. The helpers it needs — testConfig, quietLogger, buildLiveApp,
// deviceIDForToken — live in devices_test.go and main_test.go, same package.
//
// WHAT IS DELIBERATELY NOT HAND-ROLLED: store.Open → buildPairing →
// server.New. buildApp(ctx, cfg, logger) is the composition root's own path,
// and going around it would test a wiring that does not ship. The store is
// opened, the pairing service and the device service are built and the
// TokenVerifier is wrapped by the composition root — all of it exactly as
// `run` does it.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
)

// TestDeviceSelfManagementEndToEnd is the card's Done-when, end to end:
//
//  1. a device is claimed through auth.PairingService over a minted code — the
//     same chain internal/store's device integration test uses;
//  2. GET /v1/devices/current answers 200 with the device's name, and
//     last_used_at is now non-null — Task 3's writer, proven through the real
//     RequireDeviceToken middleware rather than through the store directly;
//  3. DELETE /v1/devices/current answers 204;
//  4. the SAME token on a GET answers 401 with the body exactly
//     {"error":"invalid token"} — the card's Done-when. ADR 0002
//     (docs/decisions/0002-device-token-lifetime-revocation-and-scope.md)
//     defines the window as immediate; this assertion is what proves it
//     rather than citing it;
//  5. /healthz still answers 200 afterwards;
//  6. the device row still exists — soft revoke, research F4.
func TestDeviceSelfManagementEndToEnd(t *testing.T) {
	pairing, _, router, pg := buildLiveApp(t)
	ctx := t.Context()

	// 1. Mint a code through the service, claim it, and hold the token. The
	// service hashes the code and the store creates the device in one
	// transaction; the returned token is the plaintext that exists exactly
	// once, and nothing below logs it. The service's claim path returns the
	// token and nothing else, so the row is found by the token's hash — see
	// deviceIDForToken.
	const deviceName = "e2e-work-laptop"
	// The "" owner is the operator path's shape: this end-to-end test drives a
	// device token, and there is no signed-in human behind it. MintPairingCode
	// takes the owner explicitly for exactly that reason — a human session passes
	// the id UserService.Provision returned. The scope is "" too, which means THE
	// DEFAULT SCOPE rather than "no scope": the mint substitutes ScopeDevice, so
	// the device this test claims is born holding the value every route accepts.
	code, err := pairing.MintPairingCode(ctx, "", deviceName, "")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an error: %v", err)
	}
	token, err := pairing.ClaimPairingCode(ctx, code)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}
	if token == "" {
		t.Fatal("the claim returned an empty token")
	}
	deviceID := deviceIDForToken(ctx, t, pg, token)

	bearer := "Bearer " + token

	// 2. The self-read. The middleware authenticates, stamps last_used_at
	// (throttled, on the auth path), and the handler reads the row the device
	// asked for by its own context id.
	getReq := httptest.NewRequest(http.MethodGet, "/v1/devices/current", nil)
	getReq.Header.Set("Authorization", bearer)
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/devices/current = %d, want 200: %s", getRec.Code, getRec.Body.String())
	}
	var body struct {
		Name       string     `json:"name"`
		CreatedAt  time.Time  `json:"created_at"`
		LastUsedAt *time.Time `json:"last_used_at"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if body.Name != deviceName {
		t.Errorf("name = %q, want %q", body.Name, deviceName)
	}
	// last_used_at non-null through the REAL middleware: the stamp is Task 3's
	// writer, reached by RequireDeviceToken's call into auth.PairingService, which
	// resolves the token through DeviceScopeByTokenHash — the scoped lookup is what
	// the auth path runs, and it is where the stamp lives. Nothing in the store
	// stamps on the unscoped DeviceByTokenHash any more, so a reader who follows
	// this failure to the wrong method finds no writer there.
	if body.LastUsedAt == nil {
		t.Fatal("last_used_at is null after an authenticated request; the throttled " +
			"writer on DeviceScopeByTokenHash is not reached through the middleware")
	}
	// And the same fact at the row, so a response-assembly bug cannot hide it.
	var stamped *time.Time
	if err := pg.Pool().QueryRow(ctx,
		`SELECT last_used_at FROM devices WHERE id = $1`, deviceID).Scan(&stamped); err != nil {
		t.Fatalf("reading devices.last_used_at: %v", err)
	}
	if stamped == nil {
		t.Fatal("devices.last_used_at is NULL in the row after an authenticated request")
	}

	// 3. The revoke: the SAME token, now retiring the device that holds it.
	delReq := httptest.NewRequest(http.MethodDelete, "/v1/devices/current", nil)
	delReq.Header.Set("Authorization", bearer)
	delRec := httptest.NewRecorder()
	router.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /v1/devices/current = %d, want 204: %s", delRec.Code, delRec.Body.String())
	}

	// 4. THE CARD'S DONE-WHEN: the same token, the very next request. The
	// window is immediate (ADR 0002,
	// docs/decisions/0002-device-token-lifetime-revocation-and-scope.md:
	// verification is a per-request database read), so the middleware's scoped
	// lookup misses — revoked_at IS NULL excludes the row — and the miss is
	// labelled auth.ErrInvalidToken by the composition root's adapter, which is
	// what makes this a 401 rather than a 503. The body is lever's existing
	// single 401, unchanged.
	get2 := httptest.NewRequest(http.MethodGet, "/v1/devices/current", nil)
	get2.Header.Set("Authorization", bearer)
	get2Rec := httptest.NewRecorder()
	router.ServeHTTP(get2Rec, get2)
	if get2Rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v1/devices/current with the revoked token = %d, want 401: %s",
			get2Rec.Code, get2Rec.Body.String())
	}
	if got := strings.TrimSpace(get2Rec.Body.String()); got != `{"error":"invalid token"}` {
		t.Errorf("401 body = %s, want exactly {\"error\":\"invalid token\"}: a revoked "+
			"device gets lever's existing single 401, no new vocabulary", got)
	}

	// 5. /healthz is outside every route group, so it answers whatever the rest
	// of the composition looks like — including after a revoke.
	hzReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hzRec := httptest.NewRecorder()
	router.ServeHTTP(hzRec, hzReq)
	if hzRec.Code != http.StatusOK {
		t.Errorf("GET /healthz after the revoke = %d, want 200", hzRec.Code)
	}

	// 6. Soft revoke: the row survives, so audit history outlives the machine
	// (research F4). revoked_at is stamped, last_used_at keeps its value — the
	// touch's WHERE clause excludes a revoked device, so the stamp cannot move
	// after the revoke either.
	var (
		revokedAt *time.Time
		lastUsed  *time.Time
		nameAfter string
	)
	err = pg.Pool().QueryRow(ctx,
		`SELECT revoked_at, last_used_at, name FROM devices WHERE id = $1`, deviceID).
		Scan(&revokedAt, &lastUsed, &nameAfter)
	if err != nil {
		t.Fatalf("the revoked device's row is gone — RevokeDevice deleted it instead "+
			"of stamping it: %v", err)
	}
	if revokedAt == nil {
		t.Error("devices.revoked_at is NULL after DELETE /v1/devices/current; the stamp never landed")
	}
	if lastUsed == nil {
		t.Error("devices.last_used_at is NULL after the revoke; it was stamped by the read above")
	}
	if nameAfter != deviceName {
		t.Errorf("the row's name changed to %q after the revoke, want %q", nameAfter, deviceName)
	}

	// And the store-level lookup agrees with the route: the same token the
	// middleware rejected is the one the store reports as no active device.
	if _, _, err := pg.DeviceByTokenHash(ctx, auth.HashToken(token)); err == nil {
		t.Error("DeviceByTokenHash() still resolves the revoked token; the route's 401 " +
			"and the store's miss disagree")
	}
}
