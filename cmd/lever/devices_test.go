//go:build integration

package main

// The fixtures and the owner-chain proof for the device card's integration
// tests: the private schema, the migrated live app (with and without the
// router), and the two tests that cross a seam no other test in the tree
// crosses — the users-writer-to-device-row owner chain, and the adapter's
// verbatim (label, subject) pair.
//
// The router-level end-to-end proof (claim through the service, self-read,
// revoke, token stops) lives in devices_e2e_test.go, split out when this file
// crossed AGENTS.md's 600-line breakpoint; buildLiveApp below is that file's
// fixture and stays here, beside the fixtures it builds. The helpers the
// fixtures need — testConfig, quietLogger — come from main_test.go, same
// package.
//
// WHAT IS DELIBERATELY NOT HAND-ROLLED in the fixtures: store.Open →
// buildPairing → server.New. buildApp(ctx, cfg, logger) is the composition
// root's own path, and going around it would test a wiring that does not ship.
// The store is opened, the pairing service and the device service are built and
// the TokenVerifier is wrapped by the composition root — all of it exactly as
// `run` does it.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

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
	base, query, _ := strings.Cut(rawURL, "?")
	parameters := url.Values{}
	if query != "" {
		var err error
		parameters, err = url.ParseQuery(query)
		if err != nil {
			panic("invalid devices test database URL query: " + err.Error())
		}
	}
	parameters.Set("search_path", devicesTestSchema)
	return base + "?" + parameters.Encode()
}

func TestDevicesTestURLReplacesSearchPathAndPreservesOtherParameters(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "no query",
			raw:  "postgres://db.invalid/lever",
			want: "postgres://db.invalid/lever?search_path=lever_devices_test",
		},
		{
			name: "only search_path",
			raw:  "postgres://db.invalid/lever?search_path=old_schema",
			want: "postgres://db.invalid/lever?search_path=lever_devices_test",
		},
		{
			name: "search_path plus another parameter",
			raw:  "postgres://db.invalid/lever?search_path=old_schema&sslmode=disable",
			want: "postgres://db.invalid/lever?search_path=lever_devices_test&sslmode=disable",
		},
		{
			name: "unrelated query",
			raw:  "postgres://db.invalid/lever?sslmode=disable",
			want: "postgres://db.invalid/lever?search_path=lever_devices_test&sslmode=disable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := devicesTestURL(tc.raw); got != tc.want {
				t.Errorf("devicesTestURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

// buildLiveApp is the whole construction in one place: the private schema, the
// migrations applied INTO it, buildApp over the rewritten URL, and the
// assertions that prove the wiring ran. It returns the router — the real chain
// through srv.Router(), no socket, per ARCHITECTURE.md's "adding an endpoint" —
// plus a reader for the row-level assertions at the end. It is buildMigratedLiveApp
// plus the composition root's buildApp and the wiring assertions.
func buildLiveApp(t *testing.T) (*auth.PairingService, *auth.DeviceService, http.Handler, *store.PG) {
	t.Helper()

	pg := buildMigratedLiveApp(t)

	// The app under test, built by the composition root's own path.
	cfg := testConfig()
	cfg.DatabaseURL = devicesTestURL(os.Getenv("LEVER_DATABASE_URL"))
	app, err := buildApp(t.Context(), cfg, quietLogger())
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

// buildMigratedLiveApp is the fixture buildLiveApp needs and nothing else: the
// PRIVATE schema created, the migrations applied INTO it, and the pool returned
// with a cleanup that drops the schema. The pool travels over the REWRITTEN url,
// so every unqualified statement — the migrations' included — resolves inside
// the private schema and never in `public`, which internal/store/migrations'
// testPool drops. The schema is created through a SEPARATE pool: buildApp's
// store.Open is reached only after the URL is set, and the schema has to exist
// before the first statement runs, so this helper opens its own throwaway
// connection to create and then drop it. Everything after that point travels
// through buildApp's own pool.
//
// It is split out of buildLiveApp because a test that needs a MIGRATED schema
// but not the composition root's app — one that drives the store or an adapter
// directly — must not have to build the app it is not testing. The order
// proof at the bottom of this file is that test: it uses this fixture so its
// UpsertUser lands in a real users table instead of an empty schema.
func buildMigratedLiveApp(t *testing.T) *store.PG {
	t.Helper()

	rawURL := os.Getenv("LEVER_DATABASE_URL")
	if rawURL == "" {
		t.Skip("LEVER_DATABASE_URL is unset, skipping the private-schema fixture")
	}
	url := devicesTestURL(rawURL)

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

	// Migrate BEFORE anything opens a store against the schema: store.Open
	// applies NO schema, and runMigrations is reached only by the -migrate
	// flag. Skipping this is the most likely first failure and it presents as
	// `relation "users" does not exist` — the exact failure this fixture
	// exists to prevent.
	if _, err := migrations.Up(ctx, pg.Pool()); err != nil {
		t.Fatalf("migrations.Up() into the private schema returned an error: %v", err)
	}

	return pg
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
//
// ctx is the CALLER's context, and taking it as a parameter rather than deriving
// one here is the point: a helper that reached for t.Context() dropped the caller's
// deadline, so a lookup that outlived the test's own budget would hang instead of
// failing. Every caller already has a ctx in scope.
func deviceIDForToken(ctx context.Context, t *testing.T, pg *store.PG, token string) string {
	t.Helper()

	var id string
	err := pg.Pool().QueryRow(ctx,
		`SELECT id FROM devices WHERE token_hash = $1`, auth.HashToken(token)).Scan(&id)
	if err != nil {
		t.Fatalf("resolving the device id for the claimed token: %v", err)
	}
	return id
}

// buildLiveAppOver builds the app over a pool the CALLER already holds — the
// pool the chain test asserts against — and returns the composition root's own
// collaborators built over it.
//
// The pool travels over the same private schema (devicesTestURL), so the app
// and its reader cannot disagree about which schema is under test: the chain
// test asserts against the very pool the store wrote through. buildLiveApp's
// fixture opens the schema's pool twice (its own admin pool plus buildApp's)
// for a test that needs the router; this one exists because a test that needs
// the services rather than the routes should read its assertions off the pool
// that wrote them. The schema lifecycle is buildMigratedLiveApp's, unchanged:
// the caller creates the schema, migrates it, and drops it at cleanup.
//
// The returned *app is carried so the caller may close the store it owns; the
// chain test drops it because buildMigratedLiveApp's cleanup already closes
// the pool underneath it.
//
// It is a ONE-LINE CALLER of buildLiveAppOverWithConfig, and the split exists so a
// test can inject configuration the fixture cannot know about. buildLiveAppOver
// built its own config from testConfig() internally and never received one from
// the caller, so a settings master key could not be set through it at all — and
// without a key Deps.Settings is nil and every settings route answers 503. The
// database URL is the one thing this fixture must set itself, because the private
// schema rewrite is this file's business and no caller should have to remember it.
func buildLiveAppOver(t *testing.T, pg *store.PG) (*app, *auth.PairingService, *auth.UserService) {
	t.Helper()
	return buildLiveAppOverWithConfig(t, pg, testConfig())
}

// buildLiveAppOverWithConfig is buildLiveAppOver with the configuration supplied
// by the caller, which is the only way a test can reach a collaborator that
// buildApp builds from a field testConfig() leaves empty.
//
// WHY THE CONFIG COMES IN RATHER THAN testConfig() GROWING A FIELD: testConfig()
// has 26 call sites in package main (and there is a second, unrelated testConfig()
// in internal/server/server_test.go), so changing its signature or its contents to
// serve one test would be a 26-file diff — and a master key in the shared fixture
// would silently turn every unit test that builds an app into an encrypted one.
// buildLiveAppOver itself has exactly one call site and this whole file carries
// //go:build integration, so reducing it to a caller of this function cannot affect
// `make ci`.
//
// The caller does NOT decide the database URL: this function OVERWRITES
// cfg.DatabaseURL with the private-schema rewrite, so a config handed in with a
// DatabaseURL of its own is ignored rather than merged. A pool over the wrong
// schema would make every assertion below read a different database from the one
// the caller holds, and that failure presents as a missing row rather than as a
// misconfiguration.
func buildLiveAppOverWithConfig(t *testing.T, pg *store.PG, cfg *config.Config) (*app, *auth.PairingService, *auth.UserService) {
	t.Helper()

	cfg.DatabaseURL = devicesTestURL(os.Getenv("LEVER_DATABASE_URL"))
	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() over the caller's private-schema pool returned an error: %v", err)
	}
	t.Cleanup(app.store.Close)

	pairing := app.deps.Pairing
	if pairing == nil {
		t.Fatal("Deps.Pairing is nil with a configured database: buildApp did not " +
			"get a *store.PG, so nothing below this point can run")
	}
	// buildApp builds the users service over the SAME pool, via the same
	// buildUsers the website is wired through — so the chain below crosses the
	// userStoreAdapter without naming it, the way the OIDC callback does.
	users := buildUsers(app.store, quietLogger())
	if users == nil {
		t.Fatal("buildUsers() returned nil over a configured database: the chain below " +
			"has no writer to run, and a fake would defeat this test's whole point")
	}
	return app, pairing, users
}

// TestUserIDRoundTripsThroughEverySeamToTheDeviceRow is the card's criterion 4
// SPANNING EVERY LAYER AT ONCE, against the same real database the rest of this
// file runs against:
//
//	auth.UserService.Provision -> userStoreAdapter -> store.UpsertUser -> users.id
//	  -> minterAdapter.MintForUser -> PairingService.MintPairingCode -> store
//	  -> pairing_codes (user_id = that id, code_hash = HashToken(code))
//	  -> PairingService.ClaimPairingCode -> store's claim transaction
//	  -> devices (user_id copied from the code, name from the mint)
//	  -> SELECT user_id FROM devices WHERE id = <the claimed device>
//
// Every seam in that chain is crossed by no single existing test: the store's
// own order-proof seeds a user with a raw INSERT and never runs the service or
// the adapters, the service's tests run over a FAKE store, and web_adapters_test.go's
// minter test asserts the adapter against a fake too. A users.id from
// UpsertUser becoming a pairing_codes.user_id and then a devices.user_id is
// crossed only here. That matters concretely: MintPairingCode(ctx, userID,
// deviceName, scope) takes four strings the compiler cannot tell apart — this
// exact hazard the tree documents three times — so a swapped pair (userID,
// deviceName) compiles, inserts the device name into the user_id column, and
// fails ONLY against a real database, at the user_id foreign key, inside the
// mint. This test is what makes that failure visible.
//
// The NEGATIVE half runs the identical chain with "" as the owner, because the
// owned assertion alone would pass for an implementation that simply dropped
// the owner everywhere: "" -> NULL -> the device lands unowned proves the
// nullable contract on the same path the owned one proved, so the owner column
// is shown to be live in both directions end to end.
func TestUserIDRoundTripsThroughEverySeamToTheDeviceRow(t *testing.T) {
	// The migrated private schema WITHOUT the router: this test drives the
	// adapters and the services directly, so it must not build a server it does
	// not use. buildMigratedLiveApp is the fixture TestUserStoreAdapterHandsThe
	// StoreTheVerbatimPair uses, for the same reason.
	pg := buildMigratedLiveApp(t)
	_, pairing, users := buildLiveAppOver(t, pg)
	ctx := t.Context()

	// --- the owned half: a real human's id, end to end -----------------------

	const (
		issuerLabel = "chain-test"
		subject     = "chain-test-subject"
		deviceName  = "chain-test-laptop"
	)
	// UserService.Provision is the users writer the OIDC callback actually runs
	// (over userStoreAdapter, which is why the id below is the adapter's, not a
	// hand-written one).
	user, err := users.Provision(ctx, issuerLabel, subject, nil, false)
	if err != nil {
		t.Fatalf("Provision() returned an error: %v", err)
	}
	if user.ID == "" {
		t.Fatal("Provision() returned an empty users.id")
	}

	// The mint runs through the REAL minterAdapter over the REAL service over
	// the REAL store — the seam web_adapters_test.go's TestMinterAdapterForwardsTheOwner
	// AndTheDeviceName pins against a fake, crossed here for real.
	minter := minterAdapter{pairing: pairing}
	code, err := minter.MintForUser(ctx, user.ID, deviceName)
	if err != nil {
		t.Fatalf("MintForUser() returned an error: %v", err)
	}
	if code == "" {
		t.Fatal("MintForUser() returned an empty code")
	}

	// The hash is what the claim path computes from the presented code
	// (PairingService.ClaimPairingCode -> HashToken), so this is the lookup key
	// the store will see — not a second hash of anything.
	codeHash := auth.HashToken(code)
	var storedOwner any
	err = pg.Pool().QueryRow(ctx,
		`SELECT user_id FROM pairing_codes WHERE code_hash = $1`, codeHash).Scan(&storedOwner)
	if err != nil {
		t.Fatalf("the minted code is not in pairing_codes under its hash: %v", err)
	}
	if storedOwner != any(user.ID) {
		t.Errorf("pairing_codes.user_id = %v, want %q: the owner did not survive the "+
			"mint (a swapped userID/deviceName would land the device name here)", storedOwner, user.ID)
	}

	// The claim is the service's own path — the same one POST /v1/pairing/claim
	// runs — so the presented code crosses the same HashToken the lookup above
	// computed by hand. The token is the only copy; nothing logs it.
	token, err := pairing.ClaimPairingCode(ctx, code)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an error: %v", err)
	}
	deviceID := deviceIDForToken(ctx, t, pg, token)

	// THE CRITERION, AT THE ROW: the device's owner is the id UpsertUser
	// returned, read back out of the database rather than trusted from any Go
	// value on the way here.
	var deviceOwner *string
	err = pg.Pool().QueryRow(ctx,
		`SELECT user_id FROM devices WHERE id = $1`, deviceID).Scan(&deviceOwner)
	if err != nil {
		t.Fatalf("reading devices.user_id for the claimed device: %v", err)
	}
	if deviceOwner == nil {
		t.Fatal("devices.user_id is NULL on a device minted for a real user: the owner " +
			"did not survive the claim")
	}
	if *deviceOwner != user.ID {
		t.Errorf("devices.user_id = %q, want %q: the claim did not copy the mint's owner "+
			"onto the device it created", *deviceOwner, user.ID)
	}

	// The name crossed the same chain, and this assertion is the one that turns
	// a (userID, deviceName) swap from a foreign-key error into a named
	// diagnostic if a future schema ever drops the user_id FK.
	var gotName string
	err = pg.Pool().QueryRow(ctx,
		`SELECT name FROM devices WHERE id = $1`, deviceID).Scan(&gotName)
	if err != nil {
		t.Fatalf("reading devices.name for the claimed device: %v", err)
	}
	if gotName != deviceName {
		t.Errorf("devices.name = %q, want %q", gotName, deviceName)
	}

	// --- the negative half: "" stays "" all the way to a NULL ----------------

	// The identical chain, owner-less. If the owner were dropped everywhere —
	// the failure the owned half above cannot see on its own — this claim would
	// SUCCEED and the NULL below would be the only thing that noticed.
	code2, err := minter.MintForUser(ctx, "", "chain-test-unowned")
	if err != nil {
		t.Fatalf("MintForUser() with an empty owner returned an error: %v", err)
	}
	token2, err := pairing.ClaimPairingCode(ctx, code2)
	if err != nil {
		t.Fatalf("ClaimPairingCode() of an ownerless code returned an error: %v", err)
	}
	var owner2 any
	err = pg.Pool().QueryRow(ctx,
		`SELECT user_id FROM devices WHERE id = $1`, deviceIDForToken(ctx, t, pg, token2)).Scan(&owner2)
	if err != nil {
		t.Fatalf("reading devices.user_id for the ownerless device: %v", err)
	}
	if owner2 != nil {
		t.Errorf("an ownerless mint produced a device owned by %v, want NULL: the nullable "+
			"contract is not proved alongside the owned one", owner2)
	}
}

// TestWebsiteIsMountedWithADatabaseAndAnswers503WithoutOIDCIstheOTHERhalfof
// TheTable, and the reason the two conditions must not be collapsed.
//
// With a database and no LEVER_OIDC_PROVIDERS the website IS mounted, so
// GET /auth/login is a real route whose collaborator is missing: a 503 from
// inside internal/web, never a 404 and never a form. An unmounted /auth/login
// would answer 404, which says "lever has no website" — a different fact, and one
// that would retire the "never a login page that half-works" criterion into a
// silence. ARCHITECTURE.md's taxonomy is that a route wired to a seam answers 501
// or 503, never a 404.
//
// It needs a database, so it skips without one; the no-database half of the table
// is pinned by TestAppBootsWithNoDatabaseAndNoOIDCAndServesNoLoginPage, which runs
// everywhere.
func TestWebsiteIsMountedWithADatabaseAndAnswers503WithoutOIDC(t *testing.T) {
	_, _, router, _ := buildLiveApp(t)

	// The website is mounted: buildLiveApp went through buildApp, and a nil
	// Deps.Web would mean the mount was skipped.
	app, err := buildApp(t.Context(), testConfigWithURL(os.Getenv("LEVER_DATABASE_URL")), quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with the live database returned an error: %v", err)
	}
	defer app.store.Close()
	if app.deps.Web == nil {
		t.Fatal("Deps.Web is nil with a configured database: buildWeb did not mount " +
			"the website, so every assertion below would be about the wrong router")
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /auth/login with a database and no providers = %d, want 503 (body %q)",
			rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "<form") || strings.Contains(body, "Sign in with") {
		t.Errorf("the un-configured deployment rendered a login form:\n%s", body)
	}
	if !strings.Contains(body, "sign-in is unavailable") {
		t.Errorf("the body does not carry internal/web's fixed unavailable message:\n%s", body)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("Content-Type = %q, want text/html: the website answers HTML", got)
	}

	// The root's own routes are untouched by the mount, which is the property
	// internal/server's web_mount_test.go pins with a stand-in.
	hz := httptest.NewRecorder()
	router.ServeHTTP(hz, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hz.Code != http.StatusOK {
		t.Errorf("GET /healthz with the website mounted = %d, want 200", hz.Code)
	}
	if got := hz.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("GET /healthz answered Content-Type %q, want application/json", got)
	}
}

// TestEveryFrontDoorRouteIsMountedAndAnswers503WithoutOIDC extends the row above
// from ONE front-door route to all three, because they are one door: a browser
// that can reach the login page can reach the per-provider start with any label
// it likes and the callback with any query string, all of them unauthenticated
// and all of them reachable by anyone on the internet.
//
// WITH A DATABASE AND NO PROVIDERS, buildOIDC returns a NIL registry, so
// NewRouter leaves Flows nil and the two handlers that consult it would each
// dereference a nil interface — a panic, which from outside is a 500 behind the
// recoverer, on a route nobody has to authenticate for. This test is the
// composition root's half of that fix: all three routes answer a fixed status,
// none answers 500, and none answers 404 (which would mean the door was never
// built).
//
//	/auth/login          503  the login page's own missing-registry answer
//	/auth/login/{label}  503  the start's, for a label no registry knows
//	/auth/login/callback 503  the callback's, for the same missing collaborator
//
// The callback's 401 refusal of a browser with no pre-login cookie is a
// DIFFERENT configuration — a registry that exists with no providers in it,
// where Flows is a real adapter and the cookie check fires first.
// internal/web's TestUnconfiguredDeploymentWithAnEmptyRegistryNeverPanics owns
// that row; the distinction is recorded there rather than here, because the
// deployment this test builds has no registry at all.
func TestEveryFrontDoorRouteIsMountedAndAnswers503WithoutOIDC(t *testing.T) {
	_, _, router, _ := buildLiveApp(t)

	for _, path := range []string{
		"/auth/login",
		"/auth/login/no-such-provider",
		"/auth/login/callback?code=x&state=y",
	} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

			if rec.Code == http.StatusInternalServerError {
				t.Fatalf("GET %s = 500: a pre-authentication route panicked on an un-"+
					"configured deployment (body %q)", path, rec.Body.String())
			}
			if rec.Code == http.StatusNotFound {
				t.Fatalf("GET %s = 404: the front door is mounted, so it must never "+
					"answer the route's absence (body %q)", path, rec.Body.String())
			}
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("GET %s = %d, want 503 (body %q)", path, rec.Code, rec.Body.String())
			}
			// The website answers HTML on every route it writes, the 503 included.
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
				t.Errorf("GET %s answered Content-Type %q, want text/html", path, got)
			}
			// One fixed message for all three, and no response body carrying a
			// stack trace or a Go runtime frame.
			body := rec.Body.String()
			if !strings.Contains(body, "sign-in is unavailable") {
				t.Errorf("GET %s does not carry the fixed unavailable message:\n%s", path, body)
			}
			if strings.Contains(body, "goroutine ") || strings.Contains(body, ".go:") {
				t.Errorf("GET %s rendered something that looks like a stack trace:\n%s", path, body)
			}
		})
	}
}

// TestUserStoreAdapterHandsTheStoreTheVerbatimPair: the strings
// userStoreAdapter forwards are interchangeable as far as the compiler is
// concerned, and a swapped pair provisions the same human under a different
// identity — which the address widening made a wider hazard, because three of the
// five arguments are strings rather than two. internal/store's own order-proof
// integration test owns the data-level proof for the store; this owns the ADAPTER's
// half of it, which is that the adapter does not reorder, trim or normalise
// anything on the way through.
func TestUserStoreAdapterHandsTheStoreTheVerbatimPair(t *testing.T) {
	pg := buildMigratedLiveApp(t)
	ctx := t.Context()

	adapter := userStoreAdapter{pg: pg}
	user, err := adapter.UpsertUser(ctx, "order-proof-label", "order-proof-subject", nil, false)
	if err != nil {
		t.Fatalf("UpsertUser() returned an error: %v", err)
	}
	if user.IssuerLabel != "order-proof-label" {
		t.Errorf("IssuerLabel = %q, want the label argument: the adapter swapped the pair",
			user.IssuerLabel)
	}
	if user.Subject != "order-proof-subject" {
		t.Errorf("Subject = %q, want the subject argument", user.Subject)
	}

	// And UserByID maps the row back the same way, so a read does not lose a
	// field the write kept.
	back, found, err := adapter.UserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("UserByID() returned an error: %v", err)
	}
	if !found {
		t.Fatal("UserByID() reported the row it had just been given as missing")
	}
	if back.IssuerLabel != user.IssuerLabel || back.Subject != user.Subject || back.ID != user.ID {
		t.Errorf("UserByID() returned %+v, want %+v", back, user)
	}
}
