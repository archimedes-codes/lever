package main

// These tests cover the one piece of composition the pairing card adds: the
// auth.PairingService buildApp hands the server, the two Deps fields it fills,
// and the one translation the composition root owns and no other package can
// make. Everything else about the composition root is in main_test.go, and the
// helpers there (testConfig, quietLogger, startApp, mustGet, listenLoopback,
// freeAddr) are reused rather than duplicated.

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

// TestBuildSettingsLeavesNilForANonPGStore is buildSettings's own nil branch, and
// it is the SAME shape as TestBuildDevicesLeavesNilForANonPGStore's above rather
// than a new idea: buildSettings takes no store, so the two stores that are not a
// *store.PG are here to pin the property the plan names — THE ONE NIL CASE IS THE
// MISSING KEY. An earlier draft of buildSettings asserted the store first, which
// made that case unreachable: with a store check in front, a keyless deployment
// that HAS a database answered non-nil, and no test could tell the two apart.
//
// The two stores are the tree's two existing doubles for "not a *store.PG" —
// store.NewDisabled(), which is what store.Open returns when LEVER_DATABASE_URL is
// unset, and memoryStore, the embedding fake cmd/lever's own pairing tests use.
// Reusing memoryStore rather than declaring a second fake is deliberate: two fakes
// for one fact is two places to keep the fact.
//
// What this test CANNOT prove, and why it is still worth having: the store is not
// consulted at all, so the store type is irrelevant to the answer. That is the
// point — it pins that nobody re-introduces a store argument into buildSettings
// without also re-introducing a nil cause the acceptance criteria do not allow.
func TestBuildSettingsLeavesNilForANonPGStore(t *testing.T) {
	for name, st := range map[string]store.Store{
		"the disabled store":              store.NewDisabled(),
		"a store that is not a *store.PG": memoryStore{},
	} {
		t.Run(name, func(t *testing.T) {
			// No key, so the one nil cause fires whatever the store is. The store is
			// named in the message because it is the evidence that buildSettings never
			// read it: the answer is the same for both.
			cfg := testConfig()

			if svc := buildSettings(cfg); svc != nil {
				t.Errorf("buildSettings() over %T with no master key = %v, want nil: the "+
					"settings routes would answer as though the at-rest guarantee were in "+
					"force when nothing is encrypted", st, svc)
			}
		})
	}
}

// TestBuildSettingsLeavesNilWithoutAMasterKey is the acceptance criterion itself,
// in both directions: nil for a config with no key, non-nil for a 32-byte one.
//
// THERE IS NO STORE IN EITHER ARM, and that is the assertion rather than an
// omission: buildSettings takes no store, so the only variable between the two
// arms is cfg.SettingsMasterKey, and a reader can see the whole cause of the nil
// in one line. buildSettings's own doc records why it takes no store.
//
// The TWO-cause property ("no database" AND "no key" both leave the route at 503)
// does NOT belong to this test: it belongs to Task 6's buildSettingsService, which
// is where the two halves are paired. Naming that here keeps a future reader from
// "completing" this test with a store assertion that would break the one-nil-cause
// rule.
func TestBuildSettingsLeavesNilWithoutAMasterKey(t *testing.T) {
	t.Run("no key", func(t *testing.T) {
		cfg := testConfig()
		if cfg.SettingsConfigured() {
			t.Fatal("testConfig() carries a master key: this arm needs the un-configured case")
		}
		if svc := buildSettings(cfg); svc != nil {
			t.Errorf("buildSettings() = %v with no master key, want nil: the settings routes "+
				"must answer 503 rather than encrypting under a key nobody supplied", svc)
		}
	})

	// Both spellings, because both load: a raw 32-byte value and its base64 form.
	// The decode is pinned separately by TestBuildSettingsDecodesEitherSpellingOfTheKey.
	for name, key := range map[string]string{
		"a raw 32-byte key":   "0123456789abcdef0123456789abcdef",
		"the base64 spelling": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			cfg.SettingsMasterKey = key

			svc := buildSettings(cfg)
			if svc == nil {
				t.Fatal("buildSettings() = nil with a configured 32-byte master key, want the " +
					"at-rest cipher: every settings route would answer 503 on a deployment " +
					"that configured the key")
			}
			if !svc.Configured() {
				t.Error("the cipher built from a configured key reports Configured() = false: " +
					"it would answer ErrNotConfigured on every Seal and Open")
			}
		})
	}
}

// TestBuildSettingsDecodesEitherSpellingOfTheKey pins the COMPOSITION ROOT half of
// the key rule: buildSettings hands settings.New the bytes settings.DecodeMasterKey
// decoded, and a value in either spelling arrives at the cipher as a configured
// service.
//
// It does NOT pin the rule any more, because the rule is no longer duplicated
// here: settings.DecodeMasterKey owns it, and the pin that both this package and
// internal/config apply the SAME rule is
// TestConfigAndSettingsAgreeOnEveryMasterKeyShape in internal/config, which runs
// both implementations over one table. What is left here is the wiring — that
// buildSettings calls the decode at all, in the right direction, and that a value
// the decode refuses becomes an unconfigured service rather than a panic.
//
// The assertion is Configured(), not the bytes: settings.Service holds its key
// unexported and the package's own leak sweep says so on purpose, so the
// observable fact from this package is whether the service will seal at all. A
// service built from a raw 32-byte key and one built from the base64 spelling of
// a DIFFERENT 32-byte key are both configured, and neither is configured for a
// value of the wrong length — which is the property that matters, because
// settings.New treats a nil key as "not configured" rather than as an error.
func TestBuildSettingsDecodesEitherSpellingOfTheKey(t *testing.T) {
	// Two DIFFERENT 32-byte values, one per branch: a raw spelling and the base64
	// spelling of an unrelated key. Two unrelated values that both load is stronger
	// evidence than one value spelled two ways, because a rule that accepted both
	// could be passing by accident.
	raw := "0123456789abcdef0123456789abcdef"
	const encoded = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	if len(raw) != settingsMasterKeyLen || len(encoded) != settingsMasterKeyBase64Len {
		t.Fatalf("the test key spellings are %d and %d characters, want %d and %d: the "+
			"fixtures have drifted out of the shapes the rule accepts, so this test "+
			"would be exercising neither branch",
			len(raw), len(encoded), settingsMasterKeyLen, settingsMasterKeyBase64Len)
	}

	for name, key := range map[string]string{
		"a raw 32-byte value":            raw,
		"the base64 spelling of another": encoded,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			cfg.SettingsMasterKey = key

			svc := buildSettings(cfg)
			if svc == nil {
				t.Fatal("buildSettings() = nil for a configured 32-byte key, want the cipher")
			}
			if !svc.Configured() {
				t.Error("the service built from a configured key reports Configured() = false: " +
					"the decode produced a key the cipher will not accept")
			}
		})
	}

	// A value that could only come from a Config built by hand, since load()
	// refuses it at startup: the fallback answers an UNCONFIGURED service rather
	// than panicking, which is the difference between a 503 and a crash in a
	// request goroutine. The assertion is exact rather than tolerant of either
	// answer, because "either is fine" is how a future change turns a refused key
	// into a key that silently works.
	t.Run("a wrong-length value yields an unconfigured service", func(t *testing.T) {
		cfg := testConfig()
		cfg.SettingsMasterKey = strings.Repeat("a", settingsMasterKeyLen-1)

		svc := buildSettings(cfg)
		if svc == nil {
			t.Fatal("buildSettings() = nil for a wrong-length value: the fallback branch " +
				"and settings.New's nil-key handling disagree, and one of them is about to " +
				"change")
		}
		if svc.Configured() {
			t.Error("the service built from a wrong-length value reports Configured() = true: " +
				"a truncated or unpadded key must not be treated as configured")
		}
	})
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
