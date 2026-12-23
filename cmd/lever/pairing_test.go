package main

// These tests cover the one piece of composition the pairing card adds: the
// auth.PairingService buildApp hands the server, the two Deps fields it fills,
// and the one translation the composition root owns and no other package can
// make. Everything else about the composition root is in main_test.go, and the
// helpers there (testConfig, quietLogger, startApp, mustGet, listenLoopback,
// freeAddr) are reused rather than duplicated. The settings half of the same
// composition root — buildSettings, buildSettingsService and
// buildNotifyCredentialService — lives in settings_test.go; memoryStore, the
// fake defined at the bottom of this file, is shared with it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/jackc/pgx/v5"
)

// The compile-time pins behind this file.
//
// The first is the design's premise: *auth.PairingService satisfies
// auth.TokenVerifier. It is asserted HERE and not only in internal/auth because
// cmd/lever is where the two Deps fields are filled. It is a statement about the
// TYPE, not about the wiring: buildPairing hands Deps.Verifier a tokenVerifier,
// not this value, precisely because a bare service satisfies the interface and
// would silently drop the device-miss translation. Which value is wired is
// TestBuildPairingWiresAVerifierThatIsNotABareService's job.
//
// The second is R10's premise: the adapter in pairing.go really is an
// auth.PairingStore. Asserting it here is legal and asserting it in
// internal/store is not — cmd/lever is the one package allowed to import both.
var (
	_ auth.TokenVerifier = (*auth.PairingService)(nil)
	_ auth.PairingStore  = (*pairingStoreAdapter)(nil)
)

// TestBuildAppLeavesPairingNilWithoutADatabase pins the load-bearing property of
// the wiring: with no LEVER_DATABASE_URL, buildApp still succeeds, both pairing
// seams stay nil, and the process still answers /healthz. A nil Deps.Pairing is
// a configuration answer — the claim route answers 503 — not a failure to boot.
func TestBuildAppLeavesPairingNilWithoutADatabase(t *testing.T) {
	cfg := testConfig()
	cfg.SMTP = config.SMTP{}

	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with no database returned an error: %v", err)
	}
	defer app.store.Close()

	if app.deps.Pairing != nil {
		t.Error("Deps.Pairing is non-nil with no database, want nil: " +
			"POST /v1/pairing/claim would answer 503 for the wrong reason")
	}
	// Devices is nil with Pairing for the SAME reason — both need a *store.PG
	// and store.Open returned store.Disabled — so the two routes answer 503
	// exactly when the claim route does. This is the no-database half of that
	// pair; TestBuildAppWiresDevicesWithADatabase is the other.
	if app.deps.Devices != nil {
		t.Error("Deps.Devices is non-nil with no database, want nil: GET " +
			"/v1/devices/current would answer 503 for the wrong reason")
	}
	if app.deps.Verifier != nil {
		t.Error("Deps.Verifier is non-nil with no database, want nil: a protected route " +
			"would answer 503 for a bearer token it never checked, rather than 503 " +
			"because nothing could check it")
	}
	// The failed assertion is the reason both are nil. Naming the driver keeps
	// that causal link visible in a failure instead of implied by it.
	if app.deps.Store == nil {
		t.Error("Deps.Store is nil, want the disabled store")
	}
	if got := app.store.Driver(); got != "disabled" {
		t.Errorf("store.Driver() = %q, want %q", got, "disabled")
	}
}

// TestPairingSeamsAreNilButHealthzStillAnswers runs the app the way main does
// and checks the property end to end at the composition root: no database, so
// Deps.Pairing and Deps.Verifier are nil, and /healthz still answers 200 while
// the two routes that need a database answer the documented answers.
func TestPairingSeamsAreNilButHealthzStillAnswers(t *testing.T) {
	base, stop := startApp(t, testConfig())
	defer stop()

	// /healthz is outside every route group, so it answers whatever the rest of
	// the composition looks like.
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(mustGet(t, base+"/healthz"))
	if err != nil {
		t.Fatalf("GET %s/healthz: %v", base, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("healthz body is not JSON: %v", err)
	}
	if body["status"] != "ok" {
		t.Errorf("healthz body = %v, want status ok", body)
	}

	// The claim route reads Deps.Pairing before it reads a body, so the answer
	// does not depend on the request at all. A bare {} is enough.
	claim := map[string]string{"Content-Type": "application/json"}
	if got := postJSON(t, base+"/v1/pairing/claim", "{}", claim); got != http.StatusServiceUnavailable {
		t.Errorf("POST /v1/pairing/claim with no database = %d, want 503", got)
	}

	// The other end of the stack. A nil Verifier is replaced by auth's
	// unconfiguredVerifier, whose VerifyDeviceToken fails with
	// auth.ErrNotImplemented, and the middleware answers 503 for any error that
	// is not an invalid token — so a bearer token with nothing to check it
	// against is 503, and no credential at all is 401. Those must stay two
	// different answers, and this pins both from the outside.
	bearer := map[string]string{"Authorization": "Bearer lever_dev_notalidtoken"}
	if got := postJSON(t, base+"/v1/notifications/test", "", bearer); got != http.StatusServiceUnavailable {
		t.Errorf("POST /v1/notifications/test with a bearer token and no verifier = %d, want 503", got)
	}
	if got := postJSON(t, base+"/v1/notifications/test", "", nil); got != http.StatusUnauthorized {
		t.Errorf("POST /v1/notifications/test with no bearer token = %d, want 401", got)
	}
}

// TestBuildPairingLeavesBothNilForANonPGStore covers the branch buildApp cannot
// reach in a test: store.Open returns *store.Disabled when LEVER_DATABASE_URL is
// unset, and *store.Disabled satisfies neither auth.PairingStore nor anything
// the pairing service can work from. The nil return is the answer, not an error.
func TestBuildPairingLeavesBothNilForANonPGStore(t *testing.T) {
	for name, st := range map[string]store.Store{
		"the disabled store":              store.NewDisabled(),
		"a store that is not a *store.PG": memoryStore{},
	} {
		t.Run(name, func(t *testing.T) {
			pairing, verifier := buildPairing(st, quietLogger())
			if pairing != nil {
				t.Errorf("buildPairing(%T).Pairing = %v, want nil: the store has no "+
					"pairing methods to build a service over", st, pairing)
			}
			if verifier != nil {
				t.Errorf("buildPairing(%T).Verifier = %v, want nil: a store.Store that is "+
					"not *store.PG cannot back a pairing service", st, verifier)
			}
		})
	}
}

// TestBuildDevicesLeavesNilForANonPGStore is buildDevices's own nil branch,
// covered the same way buildPairing's is: *store.Disabled and a store.Store
// that is not a *store.PG both answer nil, because the device read lives on
// *store.PG and no other store type has the method.
func TestBuildDevicesLeavesNilForANonPGStore(t *testing.T) {
	for name, st := range map[string]store.Store{
		"the disabled store":              store.NewDisabled(),
		"a store that is not a *store.PG": memoryStore{},
	} {
		t.Run(name, func(t *testing.T) {
			if devices := buildDevices(st, quietLogger()); devices != nil {
				t.Errorf("buildDevices(%T) = %v, want nil: the store has no device "+
					"read to build a service over", st, devices)
			}
		})
	}
}

// TestBuildDevicesSatisfiesDeviceReaderWithoutAnAdapter is the structural
// premise the wiring rests on, pinned at the type level: *store.PG satisfies
// auth.DeviceReader, so buildDevices can pass it through and cmd/lever needs no
// second adapter. pairing.go's pairingStoreAdapter exists for ONE method whose
// miss must be relabelled; a poolless *store.PG answers store.ErrDisabled from
// CurrentDevice, which is NOT a miss and proves the pass-through carries the
// real store rather than a wrapper.
func TestBuildDevicesSatisfiesDeviceReaderWithoutAnAdapter(t *testing.T) {
	pg := &store.PG{}
	devices := buildDevices(pg, quietLogger())
	if devices == nil {
		t.Fatal("buildDevices(*store.PG) = nil, want the device service over it")
	}
	// The service's reader is the *store.PG itself: the store error travels
	// through it untouched, which is the proof that what buildDevices holds is
	// the real store and not an adapter that could relabel it. ErrDisabled is
	// not a device miss, and a wrapper that invented one would say so here.
	if _, err := devices.Current(t.Context(), "device-1"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("devices.Current() over a poolless *store.PG = %v, want it to wrap "+
			"store.ErrDisabled", err)
	}
}

// TestBuildAppLogsNoPairingCodeOrToken captures every record buildApp writes and
// asserts no credential-shaped value appears at any level, debug included.
// buildApp opens the store and the service and logs nothing itself, which is
// exactly what this pins: the day someone adds a "pairing ready" line with a
// code in it, this goes red. The startup line is covered separately by
// TestLogStartupRecordsMaskedSettingsAsAnObject in main_test.go.
func TestBuildAppLogsNoPairingCodeOrToken(t *testing.T) {
	// None of these may reach any log record. The first two are the shapes a
	// credential has; the last two are the connection string's secret and scheme.
	forbidden := []string{"lever_pair_", "lever_dev_", "sup3rsecret", "postgres://"}

	t.Run("no database", func(t *testing.T) {
		var buf bytes.Buffer
		app, err := buildApp(t.Context(), testConfig(), recordingLogger(&buf))
		if err != nil {
			t.Fatalf("buildApp() with no database returned an error: %v", err)
		}
		defer app.store.Close()

		assertNoSecret(t, buf.String(), forbidden)
	})

	t.Run("unreachable database", func(t *testing.T) {
		// The failure path is the leak-prone one: a wrapped driver error is the
		// likeliest thing to carry a connection string, so it is checked too.
		var buf bytes.Buffer
		cfg := testConfig()
		cfg.DatabaseURL = "postgres://lever:sup3rsecret@127.0.0.1:1/lever?sslmode=disable&connect_timeout=1"

		if _, err := buildApp(t.Context(), cfg, recordingLogger(&buf)); err == nil {
			t.Fatal("buildApp() with an unreachable database returned no error, want one")
		}
		assertNoSecret(t, buf.String(), forbidden)
	})
}

// TestBuildPairingWiresAVerifierThatIsNotABareService pins what the R10 fix has
// to be structural rather than incidental: the verifier buildApp hands
// server.Deps must be an adapter type, never the bare *auth.PairingService.
//
// Every device miss reaches a 401 only because the translation sits inside the
// store the service was built over. A future card that writes
// auth.NewPairingService(pg, logger) straight into server.Deps — one line, and
// it compiles — would put revoked devices back on 503 with neither a compiler
// error nor a failing test, because *_auth.PairingService does satisfy
// auth.TokenVerifier. The pin above asserts the interface is satisfied; it says
// nothing about which value buildApp used.
func TestBuildPairingWiresAVerifierThatIsNotABareService(t *testing.T) {
	// A poolless *store.PG is enough: buildPairing only type-asserts the store,
	// and nothing here verifies a token, so no connection is ever needed.
	pairing, verifier := buildPairing(&store.PG{}, quietLogger())
	if pairing == nil || verifier == nil {
		t.Fatalf("buildPairing(*store.PG) = (%v, %v), want both non-nil", pairing, verifier)
	}

	if _, bare := verifier.(*auth.PairingService); bare {
		t.Errorf("Deps.Verifier is the bare *auth.PairingService: the device-miss " +
			"translation is incidental to how the service was built rather than " +
			"structural, so a future wiring that skips the adapter answers 503 for " +
			"every revoked device with no compiler or test signal")
	}
	if _, wrapped := verifier.(tokenVerifier); !wrapped {
		t.Errorf("Deps.Verifier is %T, want tokenVerifier: that is the type whose "+
			"method set makes a bare service or a bare *store.PG impossible to "+
			"wire as the verifier", verifier)
	}
	// The claim half is unchanged: Deps.Pairing is still the service, because
	// server.Deps.Pairing is a concrete *auth.PairingService.
	if pairing == verifier {
		t.Error("buildPairing returned the same value for both seams; the verifier is " +
			"supposed to be the adapter type, not the service itself")
	}
}

// TestVerifyDeviceTokenRejectsAMissingDevice is the R10 regression, from the
// client's side. A device that is not there — never issued, or revoked, which is
// how the store reports both — must be reported as an invalid token, so
// auth.RequireDeviceToken's 401 arm is the one that fires.
//
// Without the adapter in pairing.go the store's pgx.ErrNoRows arrives unlabelled,
// matches neither arm of the middleware, and answers 503: it tells the client its
// credential is fine and lever is broken, which is the opposite of the truth for
// a revoked laptop.
//
// The first case is the real thing, not a stand-in: *store.PG with no pool
// answers store.ErrDisabled, which is NOT a miss and must not become a 401, and
// a store whose lookup returns the pgx.ErrNoRows-wrapped error the landed
// store_pairing.go returns is the miss. Both go through the adapter, so the
// translation is exercised on the type that ships.
func TestVerifyDeviceTokenRejectsAMissingDevice(t *testing.T) {
	cases := []struct {
		name   string
		lookup auth.PairingStore
	}{
		{"a raw pgx.ErrNoRows", &missStore{err: pgx.ErrNoRows}},
		{"wrapped by a store, as store_pairing.go wraps it",
			&missStore{err: fmt.Errorf("store: no active device for token: %w", pgx.ErrNoRows)}},
		{"wrapped twice", &missStore{
			err: fmt.Errorf("lever: verify: %w", fmt.Errorf("auth: %w", pgx.ErrNoRows)),
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			adapter := productionSetPairingStore(nil)
			adapter.lookup = tc.lookup

			_, err := auth.NewPairingService(adapter, quietLogger()).
				VerifyDeviceToken(t.Context(), "lever_dev_anything")
			if err == nil {
				t.Fatal("VerifyDeviceToken() returned no error for a missing device, want one")
			}
			if !errors.Is(err, auth.ErrInvalidToken) {
				t.Errorf("VerifyDeviceToken() error = %v, want it to wrap auth.ErrInvalidToken: "+
					"without that, RequireDeviceToken falls to its 503 arm and a revoked "+
					"device is told its token is fine", err)
			}
		})
	}

	// And the real *store.PG: no pool means no lookup was possible, which is not
	// a miss. Pinned here because it is the one store-shaped error the adapter
	// must not touch.
	if _, _, err := (&store.PG{}).DeviceByTokenHash(t.Context(), "hash"); !errors.Is(err, store.ErrDisabled) {
		t.Fatalf("(*store.PG{}).DeviceByTokenHash() = %v, want store.ErrDisabled", err)
	}
}

// TestVerifyDeviceTokenPassesAnotherFailureThrough pins the other half of R10,
// which is just as load-bearing: the translation must not become a catch-all. A
// failure that is not a device miss means the check could not be performed — a
// database that is down, or LEVER_DATABASE_URL unset — and calling that "invalid
// token" would answer 401 for a perfectly good credential and blame the client
// for lever's outage.
func TestVerifyDeviceTokenPassesAnotherFailureThrough(t *testing.T) {
	misses := []struct {
		name string
		err  error
	}{
		{"a disabled store", store.ErrDisabled},
		{"a plain failure", errors.New("connection reset by peer")},
		{"an unrelated wrapped failure", errors.New("store: device by token hash: something else")},
		{"a revoked-but-unknown label", fmt.Errorf("store: %w", errors.New("device is not revocable"))},
	}

	for _, tc := range misses {
		t.Run(tc.name, func(t *testing.T) {
			adapter := productionSetPairingStore(nil)
			adapter.lookup = &missStore{err: tc.err}

			_, err := auth.NewPairingService(adapter, quietLogger()).
				VerifyDeviceToken(t.Context(), "lever_dev_anything")
			if err == nil {
				t.Fatal("VerifyDeviceToken() returned no error, want one")
			}
			if errors.Is(err, auth.ErrInvalidToken) {
				t.Errorf("VerifyDeviceToken() error = %v, want it NOT to wrap auth.ErrInvalidToken: "+
					"only a device miss is a credential failure", err)
			}
		})
	}

	// And the real *store.PG end to end through the adapter: no pool is not a
	// miss, so it must not be labelled one.
	adapter := productionSetPairingStore(&store.PG{})
	if _, err := auth.NewPairingService(adapter, quietLogger()).
		VerifyDeviceToken(t.Context(), "lever_dev_anything"); errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("VerifyDeviceToken() over a poolless *store.PG = %v, want it NOT to be "+
			"auth.ErrInvalidToken: a store with no pool is an outage, not a bad credential", err)
	}
}

// TestPairingStoreAdapterForwardsTheOtherThree pins that the adapter is a
// delegation and not a reimplementation: the three methods that need no
// translation reach the wrapped store untouched, argument for argument.
//
// *store.PG with a nil pool answers store.ErrDisabled from every pairing method,
// which is exactly what makes it usable as the recorded delegate — the error is
// the evidence that the call arrived.
func TestPairingStoreAdapterForwardsTheOtherThree(t *testing.T) {
	ctx := t.Context()
	adapter := productionSetPairingStore(&store.PG{})

	err := adapter.InsertPairingCode(ctx, "user-1", "hash", "work-laptop", "lever:device", time.Now())
	if !errors.Is(err, store.ErrDisabled) {
		t.Errorf("InsertPairingCode() = %v, want it to wrap store.ErrDisabled from the wrapped store", err)
	}
	if _, _, err := adapter.ClaimPairingCode(ctx, "hash"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("ClaimPairingCode() = %v, want it to wrap store.ErrDisabled from the wrapped store", err)
	}
	if err := adapter.RevokeDevice(ctx, "device-1"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("RevokeDevice() = %v, want it to wrap store.ErrDisabled from the wrapped store", err)
	}

	// The lookup the adapter does not translate is the one it delegates
	// verbatim, so a poolless store still answers ErrDisabled there rather than a
	// miss — ErrDisabled is not in deviceMissSentinels.
	if _, _, err := adapter.DeviceByTokenHash(ctx, "hash"); !errors.Is(err, store.ErrDisabled) {
		t.Errorf("DeviceByTokenHash() = %v, want it to wrap store.ErrDisabled from the wrapped store", err)
	}
}

// assertNoSecret fails if any of the forbidden fragments appears in the captured
// log output. A loop over a slice, as main_test.go's startup test does, so a new
// fragment is one line to add.
func assertNoSecret(t *testing.T, logged string, forbidden []string) {
	t.Helper()
	for _, fragment := range forbidden {
		if strings.Contains(logged, fragment) {
			t.Errorf("a log record from buildApp contains %q: %s", fragment, logged)
		}
	}
}

// recordingLogger writes every record into buf at the lowest level, so a test
// that asserts on the absence of a value is asserting at every level.
func recordingLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// postJSON posts body to url with the given headers and returns the status code.
// The request is bound to the test context, like every other outbound call in
// this package; the body is drained and closed, as main_test.go:166 does.
func postJSON(t *testing.T, url, body string, headers map[string]string) int {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build POST %s: %v", url, err)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}

	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer func() { _, _ = io.Copy(io.Discard, resp.Body) }()
	defer func() { _ = resp.Body.Close() }()

	return resp.StatusCode
}

// memoryStore is a store.Store that is deliberately not a *store.PG, so the type
// assertion in buildPairing can be exercised without a database. main_test.go is
// not in the owned set, so the fake lives here rather than beside its siblings.
type memoryStore struct{ *store.Disabled }

// missStore is an auth.PairingStore whose device lookups answer err, so the
// adapter's translation can be driven with the exact error the landed
// store_pairing.go produces rather than an invented one. Every other method is
// unreachable from these tests and fails loudly if it is ever reached.
type missStore struct{ err error }

// DeviceByTokenHash returns the recorded miss.
func (m *missStore) DeviceByTokenHash(context.Context, string) (string, string, error) {
	return "", "", m.err
}

// DeviceScopeByTokenHash returns the recorded miss in the scoped lookup's own
// shape, four strings and an error.
//
// It mirrors DeviceByTokenHash's body rather than the caller's expectation: this
// fake stands in for the STORE, and a store reports a miss as its own wrapped
// pgx.ErrNoRows, never as auth.ErrInvalidToken. Returning the auth sentinel
// here would assert the wrong layer — it would prove the fake can produce an
// error, not that the adapter translates one. The fourth string is the device's
// owner id, and on a miss there is no device, so it is empty with the rest.
func (m *missStore) DeviceScopeByTokenHash(context.Context, string) (string, string, string, string, error) {
	return "", "", "", "", m.err
}

// InsertPairingCode fails loudly: nothing in these tests mints. The scope
// argument is taken and ignored, because the panic below fires before it could
// matter.
func (m *missStore) InsertPairingCode(context.Context, string, string, string, string, time.Time) error {
	panic("missStore.InsertPairingCode must not be called by a verify test")
}

// ClaimPairingCode fails loudly: nothing in these tests claims.
func (m *missStore) ClaimPairingCode(context.Context, string) (string, string, error) {
	panic("missStore.ClaimPairingCode must not be called by a verify test")
}

// RevokeDevice fails loudly: nothing in these tests revokes.
func (m *missStore) RevokeDevice(context.Context, string) error {
	panic("missStore.RevokeDevice must not be called by a verify test")
}
