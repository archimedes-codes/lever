//go:build integration

package main

// The end-to-end proof of the device card's Done-when: a real device, a real
// token, a real revoke, and the token stopping. This is the one criterion that
// cannot be met by a unit test, because it spans all three tasks — the
// last_used_at column, the routes, and the throttled writer on the auth path.
//
// It is a NEW FILE rather than an extension of pairing_test.go because that
// file carries no integration tag (package main on line 1), and AGENTS.md's
// "tests mirror their production file" favours a devices_test.go beside the
// buildDevices wiring in main.go. The helpers it needs — testConfig,
// quietLogger — come from main_test.go, same package.
//
// WHAT IS DELIBERATELY NOT HAND-ROLLED: store.Open → buildPairing →
// server.New. buildApp(ctx, cfg, logger) is the composition root's own path,
// and going around it would test a wiring that does not ship. The store is
// opened, the pairing service and the device service are built and the
// TokenVerifier is wrapped by the composition root — all of it exactly as
// `run` does it.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/store/migrations"
)

// devicesTestSchema is this file's PRIVATE schema. It is deliberately not
// `public`: internal/store/migrations' testPool does `DROP SCHEMA public
// CASCADE` whenever that package's tests share the database, and
// `make test-integration` runs ./... — the exact hazard
// internal/store/store_pairing_integration_test.go's openLivePG records. Its
// pairingTestURL is the in-tree example of the rewrite, but it is unexported
// and in another package, so devicesTestURL below is this file's own.
const devicesTestSchema = "lever_devices_test"

// devicesTestURL rewrites rawURL's search_path to the private schema, dropping
// any search_path the caller supplied first so a duplicate parameter cannot let
// the caller's win. pgx reads search_path out of the connection string's query
// parameters and sends it as a runtime parameter, so every statement —
// including buildApp's and the migrations' unqualified ones — resolves inside
// the schema this test created.
func devicesTestURL(rawURL string) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	base := rawURL
	for {
		i := strings.Index(base, "search_path=")
		if i < 0 {
			break
		}
		start := i
		for start > 0 && base[start-1] != '?' && base[start-1] != '&' {
			start--
		}
		end := strings.IndexByte(base[i:], '&')
		if end < 0 {
			base = base[:start]
		} else {
			base = base[:start] + base[i+end:]
		}
	}
	if strings.HasSuffix(base, "?") || strings.HasSuffix(base, "&") {
		base = base[:len(base)-1]
	}
	return base + sep + "search_path=" + devicesTestSchema
}

// buildLiveApp is the whole construction in one place: the private schema, the
// migrations applied INTO it, buildApp over the rewritten URL, and the
// assertions that prove the wiring ran. It returns the router — the real chain
// through srv.Router(), no socket, per ARCHITECTURE.md's "adding an endpoint" —
// plus a reader for the row-level assertions at the end.
//
// The schema is created through a SEPARATE pool: buildApp's store.Open is
// reached only after the URL is set, and the schema has to exist before the
// first statement runs, so this helper opens its own throwaway connection to
// create and then drop it. Everything after that point travels through
// buildApp's own pool.
func buildLiveApp(t *testing.T) (*auth.PairingService, *auth.DeviceService, http.Handler, *store.PG) {
	t.Helper()

	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping the end-to-end device test")
	}
	url := devicesTestURL(rawURL)

	// Create the private schema through a throwaway pool, then drop it on
	// cleanup. This touches lever_devices_test only — never `public`, which is
	// the migrations package's to break. The pool is opened against the
	// REWRITTEN url, so the unqualified statements migrations.Up runs below
	// land in the private schema and not in public.
	ctx := t.Context()
	admin, err := store.Open(ctx, *testConfigWithURL(url), nil)
	if err != nil {
		t.Fatalf("opening the admin pool for the private schema: %v", err)
	}
	pg, ok := admin.(*store.PG)
	if !ok {
		t.Fatalf("store.Open returned %T, want *store.PG", admin)
	}
	if _, err := pg.Pool().Exec(ctx,
		`DROP SCHEMA IF EXISTS `+devicesTestSchema+` CASCADE; CREATE SCHEMA `+devicesTestSchema); err != nil {
		t.Fatalf("recreating the private schema %s: %v", devicesTestSchema, err)
	}
	t.Cleanup(func() {
		// WithoutCancel: t.Context() is already done at cleanup time, and the
		// drop still has to run or the next run finds a stale schema.
		_, _ = pg.Pool().Exec(context.WithoutCancel(ctx),
			`DROP SCHEMA IF EXISTS `+devicesTestSchema+` CASCADE`)
		pg.Close()
	})

	// Migrate BEFORE buildApp: buildApp → store.Open applies NO schema, and
	// runMigrations is reached only by the -migrate flag. Skipping this is the
	// most likely first failure and it presents as `relation "devices" does
	// not exist`.
	if _, err := migrations.Up(ctx, pg.Pool()); err != nil {
		t.Fatalf("migrations.Up() into the private schema returned an error: %v", err)
	}

	// The app under test, built by the composition root's own path.
	cfg := testConfig()
	cfg.DatabaseURL = url
	app, err := buildApp(ctx, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with the private-schema database returned an error: %v", err)
	}
	t.Cleanup(app.store.Close)

	// Both services non-nil is the proof that store.Open gave a *store.PG and
	// that the buildDevices wiring ran. A Disabled store makes both nil, so the
	// two assertions together pin the property from this side; pairing_test.go's
	// TestBuildAppLeavesPairingNilWithoutADatabase pins it from the other.
	if app.deps.Pairing == nil {
		t.Fatal("Deps.Pairing is nil with a configured database: buildApp did not " +
			"get a *store.PG, so nothing below this point can run")
	}
	if app.deps.Devices == nil {
		t.Fatal("Deps.Devices is nil with a configured database: the buildDevices " +
			"wiring did not run")
	}

	srv, err := newServer(cfg, quietLogger(), app.deps)
	if err != nil {
		t.Fatalf("newServer() returned an error: %v", err)
	}

	return app.deps.Pairing, app.deps.Devices, srv.Router(), pg
}

// testConfigWithURL is testConfig with the database set, for the throwaway
// admin pool that creates and drops the private schema.
func testConfigWithURL(url string) *config.Config {
	cfg := testConfig()
	cfg.DatabaseURL = url
	return cfg
}

// deviceIDForToken resolves the device row the token authenticates as. The
// service's claim path returns the token and nothing else — the device id is
// logged and dropped — so the id is found the way the middleware finds it: by
// the token's hash. auth.HashToken is the same function the store hashed with
// on write, so this is not a second hash of the credential; it is the lookup
// key.
func deviceIDForToken(t *testing.T, pg *store.PG, token string) string {
	t.Helper()

	var id string
	err := pg.Pool().QueryRow(t.Context(),
		`SELECT id FROM devices WHERE token_hash = $1`, auth.HashToken(token)).Scan(&id)
	if err != nil {
		t.Fatalf("resolving the device id for the claimed token: %v", err)
	}
	return id
}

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
	code, err := pairing.MintPairingCode(ctx, deviceName)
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
	deviceID := deviceIDForToken(t, pg, token)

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
	// writer, reached by RequireDeviceToken's DeviceByTokenHash call, not by
	// anything this test did directly.
	if body.LastUsedAt == nil {
		t.Fatal("last_used_at is null after an authenticated request; the throttled " +
			"writer on DeviceByTokenHash is not reached through the middleware")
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
	// verification is a per-request database read), so the middleware's
	// DeviceByTokenHash misses — revoked_at IS NULL
	// excludes the row — and the miss is labelled auth.ErrInvalidToken by the
	// composition root's adapter, which is what makes this a 401 rather than a
	// 503. The body is lever's existing single 401, unchanged.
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
