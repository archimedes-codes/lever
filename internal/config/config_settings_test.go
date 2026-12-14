// LEVER_SETTINGS_MASTER_KEY's pins.
//
// WHY A NEW FILE RATHER THAN A ROW IN config_sweep_test.go: that file's subject is
// ONE sweep interval and this key is not a sweep — it is the at-rest master key,
// the second secret in this tree and the first reversible one. config_test.go and
// config_oidc_test.go are both near AGENTS.md's 600-line tripwire, and a secret
// with a leak sweep of its own belongs in a file named for it rather than
// appended to whichever file happened to grow last. fakeEnv stays in
// config_test.go and is shared; nothing here duplicates it.
//
// The shape mirrors config_sweep_test.go: a default pin, a read-a-value test, an
// empty-keeps-the-default case, a rejection table, and the Safe() render pin.
// Every test here is stdlib testing only, per AGENTS.md.

package config

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// The two spellings of a valid key, and the fragments a leak sweep looks for.
//
// testMasterKeyRaw is 32 bytes and therefore exercises the RAW branch;
// testMasterKeyB64 is a DIFFERENT 32 bytes spelled in base64, so it exercises the
// DECODE branch. They are deliberately not the same key: a rule that accepted both
// spellings of one value could be passing by accident, whereas two unrelated values
// that both load means the two branches are doing real work.
//
// The fragments are the ones TestSafeMasksEveryOIDCClientSecret uses the same way
// — a prefix long enough that a truncating renderer would still leak it.
const (
	testMasterKeyRaw  = "0123456789abcdef0123456789abcdef"
	testMasterKeyB64  = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	testMasterKeyFrag = "0123456789abcdef"

	// minLeakCheckValueLen is the shortest rejected value whose WHOLE value can be
	// checked for a leak by substring; below it the check is meaningless rather than
	// merely weak. The refusal message hardcodes "config: LEVER_SETTINGS_MASTER_KEY
	// is invalid: …", and that fixed sentence is 164 characters of ordinary English,
	// so a needle short enough to occur in it occurs there whatever the validator
	// rendered. Measured against this message: the letter "a" — which is this
	// table's own 1-char row — appears 8 times in it, so that row's value check can
	// never pass; of all 256 two-character
	// strings from this key's own alphabet, three ("32", "44", "64") already appear —
	// they are the lengths the message quotes, so a 2-char value's check reports an
	// innocent leak; three characters discriminates (2 of 4096 collide). Four is the
	// round number safely above that floor.
	//
	// It guards the VALUE half ONLY. testMasterKeyFrag is 16 characters and is
	// checked for every row, and cfgErr.Value is still required to be empty for
	// every row, so what the guard gives up is the substring check on one 1-char
	// value, not the leak assertion.
	minLeakCheckValueLen = 4
)

func TestLoadDefaultsForTheSettingsMasterKey(t *testing.T) {
	// THE BOOTS-WITH-NOTHING-CONFIGURED PROPERTY again, for this key: an empty
	// environment must load cleanly and leave settings sync UN-configured. There is
	// deliberately no default here — a default master key would be a hardcoded
	// secret, which is worse than an unencrypted column — so the zero value is the
	// only honest default.
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}

	if cfg.SettingsMasterKey != "" {
		t.Error("SettingsMasterKey is non-empty with an empty environment, want empty: a " +
			"default master key is a hardcoded secret")
	}
	if cfg.SettingsConfigured() {
		t.Error("SettingsConfigured() = true with no key, want false: the settings routes " +
			"would answer as though the at-rest guarantee were in force when nothing is encrypted")
	}
	// The other optional dependency is untouched by this key, and the two answers
	// are independent: a database without a key is a supported configuration, and
	// so is the other way round.
	if cfg.DatabaseConfigured() {
		t.Error("DatabaseConfigured() = true with an empty environment, want false: the two " +
			"optional dependencies are independent knobs")
	}
}

func TestLoadReadsTheSettingsMasterKey(t *testing.T) {
	// The RAW spelling: exactly 32 characters, taken verbatim. This is the branch
	// an `openssl rand -raw 32` value lands on, and it is the only spelling that
	// can carry the four non-alphanumeric characters base64 cannot represent.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_SETTINGS_MASTER_KEY": testMasterKeyRaw}))
	if err != nil {
		t.Fatalf("load() with a raw 32-byte key returned an error: %v", err)
	}
	if cfg.SettingsMasterKey != testMasterKeyRaw {
		t.Error("SettingsMasterKey is not the raw value verbatim: the loader trimmed, " +
			"re-encoded or rejected a shape the validator accepts")
	}
	if !cfg.SettingsConfigured() {
		t.Error("SettingsConfigured() = false with a raw 32-byte key loaded, want true")
	}

	// The BASE64 spelling: 44 characters. This package validates SHAPE ALONE and
	// stores the value it was given — the decode to bytes happens in cmd/lever's
	// buildSettings, because internal/settings is a leaf that knows nothing about
	// env spellings. Storing the base64 STRING is the correct behaviour here, and it
	// is the reason this assertion compares against testMasterKeyB64 rather than
	// against the decoded bytes.
	cfg2, err := load(fakeEnv(map[string]string{"LEVER_SETTINGS_MASTER_KEY": testMasterKeyB64}))
	if err != nil {
		t.Fatalf("load() with a base64 32-byte key returned an error: %v", err)
	}
	if cfg2.SettingsMasterKey != testMasterKeyB64 {
		t.Error("SettingsMasterKey is not the base64 value verbatim: this package validates " +
			"shape only and must not re-encode the operator's spelling")
	}
	if !cfg2.SettingsConfigured() {
		t.Error("SettingsConfigured() = false with a base64 32-byte key loaded, want true")
	}

	// The base64 value really is 32 bytes once decoded, which is the property the
	// loader's length rule is standing in for. Asserted here so a future change to
	// the constant pair cannot silently make the two spellings mean different keys.
	decoded, err := base64.StdEncoding.DecodeString(testMasterKeyB64)
	if err != nil {
		t.Fatalf("the base64 test key does not decode: %v", err)
	}
	if len(decoded) != masterKeyLen {
		t.Errorf("the base64 test key decodes to %d bytes, want %d", len(decoded), masterKeyLen)
	}
}

func TestEmptySettingsMasterKeyKeepsItUnset(t *testing.T) {
	// loader.field skips "" before it trims, so a blank line in a systemd
	// EnvironmentFile leaves the key unset rather than reading as a blank key. This
	// is the case that matters for a secret more than for any other kind of value:
	// a half-written env file must not boot lever with an encrypted-but-useless
	// settings table.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_SETTINGS_MASTER_KEY": ""}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.SettingsMasterKey != "" {
		t.Errorf("SettingsMasterKey = %q with an empty value, want empty", cfg.SettingsMasterKey)
	}
	if cfg.SettingsConfigured() {
		t.Error("SettingsConfigured() = true with an empty value, want false")
	}
}

// TestSettingsMasterKeyMustBe32Bytes is the rejection table, and every row's
// assertion includes that the RENDERED error carries no fragment of the value.
//
// The wrong lengths are the interesting rows: 31 and 33 are one byte off, which
// is what a hand-edited or line-wrapped key looks like, and 16 is a valid AES key
// for a DIFFERENT algorithm — AES-128 — so accepting it would mean lever silently
// encrypting under a key strength nobody chose.
//
// Every row is refused by the LENGTH rule, and that is the point of the table:
// the loader never truncates, pads or hashes a key down to 32 bytes, so every
// wrong shape is an error an operator can read rather than a silently weaker key.
// The two 44-character rows are the only ones that reach the base64 branch, and
// they are there to prove that branch exists and rejects rather than only that the
// length check does.
func TestSettingsMasterKeyMustBe32Bytes(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"a single byte", "a"},
		{"fifteen bytes", strings.Repeat("a", 15)},
		{"a 16-byte value, which is AES-128 not AES-256", strings.Repeat("a", 16)},
		{"thirty-one bytes", strings.Repeat("a", 31)},
		{"thirty-three bytes", strings.Repeat("a", 33)},
		{"the base64 length but not base64", strings.Repeat("!", masterKeyBase64Len)},
		{"44 characters of hex, which is the wrong alphabet",
			strings.Repeat("0123456789abcdef", 3)[:masterKeyBase64Len]},
		{"the base64 spelling with the padding swapped for spaces",
			strings.TrimRight(testMasterKeyB64, "=") + "  "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.value) == masterKeyLen {
				t.Fatalf("the test row %q is %d characters, which the loader ACCEPTS as a raw "+
					"key: a rejection row must not be a valid spelling", tc.name, len(tc.value))
			}

			_, err := load(fakeEnv(map[string]string{"LEVER_SETTINGS_MASTER_KEY": tc.value}))
			if err == nil {
				t.Fatalf("load() with a %d-character key returned nil error, want one", len(tc.value))
			}

			// The failure names the variable, which is what an operator needs: this
			// is the typed *Error contract, not a string comparison.
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want a *Error naming the variable", err, err)
			}
			if cfgErr.Key != keySettingsMasterKey {
				t.Errorf("the error names %q, want %q", cfgErr.Key, keySettingsMasterKey)
			}
			if !strings.Contains(err.Error(), keySettingsMasterKey) {
				t.Errorf("the rendered error does not name the variable: %v", err)
			}
			if !strings.Contains(err.Error(), "must decode to 32 bytes") {
				t.Errorf("the rendered error does not say what a valid key looks like: %v", err)
			}
			// THE LEAK HALF, and it is the reason this table lives here rather than
			// as a row in config_errors_test.go: a rejected key is still a secret,
			// and Error.Error() renders Value when Value is set — which is exactly
			// what loader.field's fallback does for a plain error.
			if cfgErr.Value != "" {
				t.Errorf("the error carries Value = %q: a rejected master key must never be "+
					"echoed, because Error.Error() renders Value", cfgErr.Value)
			}
			// THE LENGTH GUARD ON THE VALUE HALF, AND WHY IT IS NOT A WEAKENING.
			//
			// A one-character value CANNOT be checked for a leak by substring, and
			// not because the validator is careless. Error.Error() renders
			// "config: %s is %s: %s", so the refusal of ANY value renders
			//
			//	config: LEVER_SETTINGS_MASTER_KEY is invalid: must decode to 32
			//	bytes: supply either a raw 32-byte key or its 44-character base64
			//	encoding (openssl rand -base64 32)
			//
			// and that fixed 164-character sentence contains the letter "a" eight
			// times over. So a 1-char needle is present whatever the validator
			// rendered: the row's leak assertion is unsatisfiable at the table's
			// theoretical minimum, it can only ever fail, and no wording of the
			// message could make it pass. The defect is in the needle, not in
			// config.go, and the row still asserts everything a 1-byte key is owed:
			// that it is REFUSED, as a *Error naming LEVER_SETTINGS_MASTER_KEY,
			// with Value empty, saying "must decode to 32 bytes". Refusal is the
			// contract that matters for this case, and it is asserted above and
			// unchanged — the guard skips only the substring check that cannot
			// express "the key leaked".
			//
			// The threshold is four because four is where a substring check starts
			// to mean something, and the measurement behind that is in
			// minLeakCheckValueLen's comment: of all 256 two-character strings drawn
			// from this key's own alphabet, three ("32", "44", "64") already appear
			// in the fixed sentence — they are the lengths the message quotes — so a
			// 2-char value's leak check reports an innocent leak, while nothing
			// shorter can be checked at all. Three characters already discriminates
			// (2 of 4096 collide); four is the round number above that floor, and it
			// is a floor, not a safe harbour — a real leak is still loud here,
			// because every value this table refuses is 15 characters or longer
			// except this one row, and testMasterKeyFrag (16 characters) is checked
			// for every row regardless.
			valueLeakChecked := len(tc.value) >= minLeakCheckValueLen
			fragments := []string{testMasterKeyFrag}
			if valueLeakChecked {
				fragments = append([]string{tc.value}, fragments...)
			}
			for _, fragment := range fragments {
				if strings.Contains(err.Error(), fragment) {
					t.Errorf("the rendered error leaks the rejected key %q: %v", fragment, err)
				}
			}
		})
	}
}

// TestSafeMasksTheSettingsMasterKey is this file's most important assertion, in
// the shape config_oidc_test.go's TestSafeMasksEveryOIDCClientSecret sets: cmd/lever's
// logStartup prints cfg.Safe() at Info on every boot, so a secret Safe() forgets
// to mask is written to the journal in plaintext — and this one is the master key
// for every user's settings, so the leak is unrecoverable rather than merely bad.
func TestSafeMasksTheSettingsMasterKey(t *testing.T) {
	for name, key := range map[string]string{
		"the raw spelling":    testMasterKeyRaw,
		"the base64 spelling": testMasterKeyB64,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := load(fakeEnv(map[string]string{"LEVER_SETTINGS_MASTER_KEY": key}))
			if err != nil {
				t.Fatalf("load() returned an unexpected error: %v", err)
			}

			safe := cfg.Safe()
			got, ok := safe["LEVER_SETTINGS_MASTER_KEY"]
			if !ok {
				t.Fatal("Safe() dropped LEVER_SETTINGS_MASTER_KEY entirely, so the startup " +
					"line cannot say whether settings sync is configured")
			}
			if got != redacted {
				t.Errorf("Safe()[LEVER_SETTINGS_MASTER_KEY] = %q, want %q: the key is set and "+
					"must render masked", got, redacted)
			}

			// Fragments as well as whole values: a renderer that truncated rather
			// than masked would still pass a whole-value check, and the raw key's
			// 32-byte value is the one an attacker would want the first half of.
			fragments := []string{key, key[:len(testMasterKeyFrag)], testMasterKeyFrag}
			for _, fragment := range fragments {
				for k, val := range safe {
					if strings.Contains(val, fragment) {
						t.Errorf("Safe()[%q] = %q leaks a fragment of the master key %q; a "+
							"secret missing from Safe() is logged in plaintext by logStartup",
							k, val, fragment)
					}
				}
			}
		})
	}

	// And unset renders [unset], which is the same spelling the SMTP secret and the
	// database URL use: an empty string would be indistinguishable from "configured
	// to nothing", and this key's two states are the difference between encrypted
	// settings and no settings at all.
	def, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if got := def.Safe()["LEVER_SETTINGS_MASTER_KEY"]; got != unset {
		t.Errorf("Safe()[LEVER_SETTINGS_MASTER_KEY] = %q with an empty environment, want %q",
			got, unset)
	}
}
