// The pin that keeps internal/config's shape check and internal/settings' decode
// rule in step.
//
// WHY THIS FILE EXISTS. The key rule — {exactly 32 characters → raw bytes,
// exactly 44 characters → base64 that must decode to exactly 32} — is implemented
// TWICE, once in each package, and the duplication is not an oversight.
// internal/config may not import internal/settings: AGENTS.md documents config as
// "env parsing only; a leaf package everything may import", and turning a leaf
// into a dependent of a crypto package to share one line of arithmetic would
// invert a settled dependency direction. So config keeps its own shape-only check
// and settings owns the decode, and what stands between the two implementations is
// this test rather than a shared one.
//
// WHY THE DRIFT IS WORTH A TEST. It is silent and it is severe. A value config
// ACCEPTS and settings.DecodeMasterKey decodes differently yields a DIFFERENT but
// still valid 32-byte key: every existing document becomes undecryptable, the only
// symptom is a 500 on every settings route, and nothing in the build says which of
// the two rules moved. A value config REJECTS that the decoder accepts is the
// mirror image — a key that never reaches the cipher, because the process refused
// to boot on it.
//
// THE SHAPE OF THE ASSERTION, and why it is a table over BOTH sides rather than
// two tests over two fixtures: a fixture set that one side owns can only fail the
// side that owns it. Here one table is fed to both rules and the two ANSWERS are
// compared, so an edit to either side fails this file even when the other side was
// not touched and even when the edit is "just" a length constant.
//
// The values are the fixtures the rest of this package already uses
// (testMasterKeyRaw, testMasterKeyB64) plus the shapes TestSettingsMasterKeyMustBe
// 32Bytes refuses, so the acceptance and rejection sets are the same sets the
// package's own tests pin. Every value here is a TEST key — none is a secret — and
// none is logged.

package config

import (
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/settings"
)

// TestConfigAndSettingsAgreeOnEveryMasterKeyShape is the drift pin. One table, two
// rules, one comparison: validateSettingsMasterKey's accept/reject answer and
// settings.DecodeMasterKey's must agree on every value, and every value it ACCEPTS
// must decode to exactly masterKeyLen bytes.
//
// The accepted values are checked for their BYTES too, not only for the bool: the
// dangerous drift is not "the decoder says no to a key config says yes to" (loud,
// a 503 at worst) but "the decoder says yes to a DIFFERENT key" (silent, and every
// stored document is then undecryptable). So the raw spelling is asserted to come
// back verbatim and the base64 one to come back as the bytes it encodes.
func TestConfigAndSettingsAgreeOnEveryMasterKeyShape(t *testing.T) {
	// The 33-byte value 44 hex characters decode to: the AES-192 length, which is
	// the one mistake the shape rule exists to catch, because aes.NewCipher would
	// take it and Configured() would then call it configured. A var rather than a
	// const because the truncation to masterKeyBase64Len is not constant-foldable.
	hexOf33Bytes := strings.Repeat("0123456789abcdef", 3)[:masterKeyBase64Len]

	tests := []struct {
		name  string
		value string
		// wantDecoded is the 32 bytes an ACCEPTED value must decode to, and is
		// only consulted for the accepted rows.
		wantDecoded []byte
	}{
		// ---- the two accepted spellings ------------------------------------
		{
			name: "a raw 32-byte value", value: testMasterKeyRaw,
			wantDecoded: []byte(testMasterKeyRaw),
		},
		{
			name:  "the base64 spelling of a different 32-byte value",
			value: testMasterKeyB64,
		},
		// ---- the rejected shapes -------------------------------------------
		//
		// Every one of these is a row TestSettingsMasterKeyMustBe32Bytes already
		// refuses through load(); they are repeated here because the pin is about
		// the TWO RULES agreeing, and a shape only one of them refuses is exactly
		// the drift this file exists to catch.
		{name: "a single byte", value: "a"},
		{name: "fifteen bytes", value: strings.Repeat("a", 15)},
		{name: "a 16-byte value, which is AES-128 not AES-256", value: strings.Repeat("a", 16)},
		{name: "thirty-one bytes", value: strings.Repeat("a", 31)},
		{name: "thirty-three bytes", value: strings.Repeat("a", 33)},
		{name: "the base64 length but not base64", value: strings.Repeat("!", masterKeyBase64Len)},
		{name: "44 characters of hex, which decode to 33 bytes", value: hexOf33Bytes},
		{name: "the base64 spelling with the padding swapped for spaces",
			value: strings.TrimRight(testMasterKeyB64, "=") + "  "},
		// The empty value is config's own "un-configured" state and is NOT in
		// load()'s validation path at all, so it is checked here on its own
		// merits: both rules must refuse it, and a decoder that accepted an empty
		// string would hand aes.NewCipher a zero-length key.
		{name: "the empty value", value: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			configErr := validateSettingsMasterKey(tc.value)
			decoded, ok := settings.DecodeMasterKey(tc.value)

			if (configErr == nil) != ok {
				t.Fatalf("the two rules disagree about a %d-character value: "+
					"config's validateSettingsMasterKey = %v, settings.DecodeMasterKey "+
					"accepted = %v. One of them moved; the other did not, and a value "+
					"config accepts that decodes differently yields a DIFFERENT but "+
					"valid key, which makes every stored document undecryptable with a "+
					"500 as the only symptom",
					len(tc.value), configErr, ok)
			}
			if !ok {
				return
			}

			if len(decoded) != masterKeyLen {
				t.Errorf("settings.DecodeMasterKey returned %d bytes for a value config "+
					"accepted, want exactly %d", len(decoded), masterKeyLen)
			}
			if tc.wantDecoded != nil && string(decoded) != string(tc.wantDecoded) {
				t.Errorf("settings.DecodeMasterKey returned %q for a value config "+
					"accepted, want the bytes it names %q: the raw and base64 spellings "+
					"must not decode into each other", decoded, tc.wantDecoded)
			}
		})
	}
}

// TestConfigAndSettingsAgreeOnTheLengthConstants is the same pin one level down, on
// the two integers both rules branch on.
//
// WHY A SECOND TEST AND NOT A ROW IN THE TABLE ABOVE. The behaviour table can only
// exercise the lengths its fixtures happen to have, and a constant that moved to a
// length no fixture uses would leave that table green while the two rules read
// different worlds — a 33-character raw value would be accepted by one rule and
// refused by the other, and no row in the table would notice. So the BOUNDARIES of
// both lengths are probed directly: every length from 1 to 50 must get the same
// answer from both rules, which covers 31, 32 and 33 without anybody having to
// think to write those rows.
//
// This is the one place in the tree where config's rule and settings' rule are
// compared value by value, which is why this file is allowed to import settings at
// all: it is a test. AGENTS.md's dependency direction is about the packages that
// ship, and internal/config's non-test code still imports nothing of lever's.
func TestConfigAndSettingsAgreeOnTheLengthConstants(t *testing.T) {
	for length := 1; length <= 50; length++ {
		value := strings.Repeat("a", length)
		configErr := validateSettingsMasterKey(value)
		_, ok := settings.DecodeMasterKey(value)
		if (configErr == nil) != ok {
			t.Errorf("the two rules disagree at %d characters: config = %v, "+
				"settings.DecodeMasterKey accepted = %v", length, configErr, ok)
		}
	}

	// The base64 length, probed with values either side of it and one at it. These
	// rows are about the LENGTH switch rather than the decode: 'A' repeated is not
	// valid base64 at any length that is not a multiple of four, so what is being
	// compared here is where each rule stops accepting a raw spelling and starts
	// looking at base64.
	for _, length := range []int{masterKeyBase64Len - 1, masterKeyBase64Len, masterKeyBase64Len + 1} {
		value := strings.Repeat("A", length)
		configErr := validateSettingsMasterKey(value)
		_, ok := settings.DecodeMasterKey(value)
		if (configErr == nil) != ok {
			t.Errorf("the two rules disagree at %d characters of a base64-alphabet "+
				"value: config = %v, settings.DecodeMasterKey accepted = %v",
				length, configErr, ok)
		}
	}
}
