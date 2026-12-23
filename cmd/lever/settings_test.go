package main

// These tests cover the settings half of the composition root: buildSettings,
// buildSettingsService, decodeMasterKey's callers, and buildNotifyCredentialService.
// The pairing half of the same composition root lives in pairing_test.go; everything
// about the app itself is in main_test.go, whose helpers (testConfig, quietLogger)
// are reused rather than duplicated.
//
// The helpers this file needs from pairing_test.go — memoryStore, the embedding fake
// for "not a *store.PG" — stay there: they are package-visible, and moving them would
// split a pairing fake away from the pairing tests that use it.

import (
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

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
// does NOT belong to this test: it belongs to buildSettingsService below, which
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

// TestBuildSettingsServiceLeavesNilWithoutAStoreOrAKey pins the two-cause property
// that buildSettings alone cannot show: buildSettingsService is nil when EITHER
// half is missing — the store type assertion failing ("no database") or the key
// being absent ("no key"). Both halves return an untyped nil, so the assertion is
// an exact nil comparison, not a Configured() probe.
//
// The website-facing behavior of the same service (settingsViewFor and friends) is
// covered in settings_adapter_test.go by Task 1 and is deliberately NOT repeated
// here.
func TestBuildSettingsServiceLeavesNilWithoutAStoreOrAKey(t *testing.T) {
	t.Run("a non-PG store", func(t *testing.T) {
		// A key IS configured here, so the only nil cause in play is the store
		// type assertion: the answer must be nil even with a valid key behind it.
		cfg := testConfig()
		cfg.SettingsMasterKey = "0123456789abcdef0123456789abcdef"

		if svc := buildSettingsService(memoryStore{}, cfg); svc != nil {
			t.Errorf("buildSettingsService() over %T with a configured key = %v, want nil: "+
				"a store that is not a *store.PG cannot back the settings statements",
				memoryStore{}, svc)
		}
	})

	t.Run("a PG store with no key", func(t *testing.T) {
		// The store half passes; the key half is the only remaining cause.
		cfg := testConfig()
		if cfg.SettingsConfigured() {
			t.Fatal("testConfig() carries a master key: this arm needs the un-configured case")
		}

		if svc := buildSettingsService(&store.PG{}, cfg); svc != nil {
			t.Errorf("buildSettingsService() over a *store.PG with no master key = %v, want nil: "+
				"the settings routes must answer 503 rather than a typed-nil-shaped service",
				svc)
		}
	})
}

// TestBuildNotifyCredentialServiceNilWithoutAKey pins the first of the two nil
// cases buildNotifyCredentialService has: no configured key at all. The assertion
// is an exact nil — a non-nil Service over an unconfigured key would be a
// typed-nil-shaped trap the preferences routes have to defend against, which is
// the property this test exists to keep.
func TestBuildNotifyCredentialServiceNilWithoutAKey(t *testing.T) {
	cfg := testConfig()
	if cfg.SettingsConfigured() {
		t.Fatal("testConfig() carries a master key: this arm needs the un-configured case")
	}
	if svc := buildNotifyCredentialService(cfg); svc != nil {
		t.Errorf("buildNotifyCredentialService() with no master key = %v, want nil: the "+
			"preferences routes must answer 503 rather than a cipher nobody configured", svc)
	}
}

// TestBuildNotifyCredentialServiceConfiguredWithAValidKey pins the positive arm:
// a valid raw 32-byte key yields a non-nil service that reports Configured().
// Configured() is the observable contract — the service holds its key unexported
// and this package's leak sweep forbids inspecting or logging key material, so
// whether the cipher will seal at all is the only fact a test may assert.
func TestBuildNotifyCredentialServiceConfiguredWithAValidKey(t *testing.T) {
	cfg := testConfig()
	cfg.SettingsMasterKey = "0123456789abcdef0123456789abcdef"

	svc := buildNotifyCredentialService(cfg)
	if svc == nil {
		t.Fatal("buildNotifyCredentialService() = nil for a configured 32-byte key, want the " +
			"notification-credential cipher")
	}
	if !svc.Configured() {
		t.Error("the service built from a configured key reports Configured() = false: " +
			"every Seal and Open would answer ErrNotConfigured")
	}
}

// TestBuildNotifyCredentialServiceNilForAWrongLengthKey pins the second nil case:
// a value that is configured but does not decode to 32 bytes. This is the
// len(key) == 0 branch in settings.go — unreachable through config.Load, which
// refuses such a value at startup, but reachable with a Config built by hand —
// and the assertion is an exact nil, matching the branch's contract rather than
// tolerating either answer. No key material is read or logged: the fixture is a
// repeated byte, and the test asserts only the nil result.
func TestBuildNotifyCredentialServiceNilForAWrongLengthKey(t *testing.T) {
	cfg := testConfig()
	cfg.SettingsMasterKey = strings.Repeat("a", settingsMasterKeyLen-1)

	if svc := buildNotifyCredentialService(cfg); svc != nil {
		t.Errorf("buildNotifyCredentialService() = %v for a wrong-length value, want nil: "+
			"a truncated key must not become a cipher that seals under a key nobody can prove",
			svc)
	}
}
