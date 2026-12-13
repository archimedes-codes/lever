package store

import (
	"strings"
	"testing"
)

// The two ways a token becomes a credential in this package: hashToken, which
// turns a minted token into the stored digest, and mintDeviceToken, which makes
// the token in the first place. Both are store_pairing.go's, and both are the
// subject of store_pairing.go's token-shape half rather than of its claim SQL.
//
// The tests in this file need no database, the same as store_pairing_test.go and
// its siblings store_pairing_claim_test.go and store_device_lookup_test.go — the
// split AGENTS.md's 600-line tripwire forced on the file that outgrew them. The
// database-bound ones live in store_pairing_integration_test.go and
// store_pairing_device_integration_test.go behind the `integration` build tag.
//
// None of these files imports internal/auth, and none may: internal/store imports
// nothing of ours except internal/config (ARCHITECTURE.md's dependency rule), so a
// test file here that named auth.HashToken would create the very import edge the
// production code is forbidden to have.

// TestHashShapeIsSHA256Hex bounds the store's local hash against published
// SHA-256 vectors from OUTSIDE the code under test.
//
// The expected values are properties of SHA-256, not of hashToken, and all
// four were computed on this box with `printf '%s' <input> | sha256sum` — note
// the printf, because a trailing newline changes the digest and a test that
// hashed a newline-terminated string would fail for the wrong reason.
//
// THE FOURTH VECTOR IS A SHARED PIN, NOT A FOURTH OPINION. Its input and digest
// are asserted verbatim by TestHashToken in internal/auth/pairing_test.go, which
// asserts them against auth.HashToken. internal/store may not import
// internal/auth and internal/auth may not import internal/store, so neither can
// call the other; the shared literal is the strongest pin the dependency rule
// allows. If either implementation starts hashing twice, or otherwise diverges,
// the test on that side goes red. docs/research/token-hash-parity.md records
// the invariant and what remains unproven.
//
// WHAT THIS DOES NOT DO: it does not prove hashToken(x) == auth.HashToken(x) for
// a minted token. A minted token is random, so no test can hold its digest, and
// internal/store may not import internal/auth to compare. The first two vectors
// are the same literals internal/auth's TestHashToken publishes, the fourth is
// the token-shaped literal both files share, and the third pins a token-shaped
// input unique to this file. That is the bound this test can honestly give.
func TestHashShapeIsSHA256Hex(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		// Token-shaped on purpose: the claim hashes a lever_dev_-prefixed string,
		// and pinning the algorithm on a string that looks like one is the point.
		{
			"lever_dev_QFq3Zm1nJ0kR8vTgLwYcXb7pSdAeUf2hNiO6jKtMxyz01",
			"7ac11e8bfc2815d281b37ba46988d7e23fa5a9cf65ce81b92f9889e7362c4f3a",
		},
		// The shared parity vector: identical input and digest in TestHashToken in
		// internal/auth/pairing_test.go. Do not edit one side of this pair alone.
		{
			"lever_dev_ParityVector00000000000000000000000000000000000000",
			"b3bf065e16ad58d2d16f93d90c30a97810adfb2ba578489e62a7bf69d7ec9780",
		},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			if got := hashToken(tc.input); got != tc.want {
				t.Errorf("hashToken(%q) = %q, want the published SHA-256 vector %q", tc.input, got, tc.want)
			}
		})
	}
}

// TestMintedTokenShape pins what mintDeviceToken returns: the prefix lever uses
// to make a leaked token self-identifying, and enough entropy behind it that two
// mints do not collide.
func TestMintedTokenShape(t *testing.T) {
	const wantBodyLen = 43 // 32 bytes base64url without padding

	seen := make(map[string]struct{}, 64)
	for range 64 {
		token, err := mintDeviceToken()
		if err != nil {
			t.Fatalf("mintDeviceToken() returned an error: %v", err)
		}
		if !strings.HasPrefix(token, deviceTokenPrefix) {
			t.Fatalf("mintDeviceToken() = %q, want it to start with %q", token, deviceTokenPrefix)
		}
		if body := strings.TrimPrefix(token, deviceTokenPrefix); len(body) != wantBodyLen {
			t.Fatalf("token body is %d characters, want %d (32 bytes base64url, unpadded)", len(body), wantBodyLen)
		}
		if _, dup := seen[token]; dup {
			t.Fatalf("mintDeviceToken() returned %q twice in 64 mints; the entropy is not doing its job", token)
		}
		seen[token] = struct{}{}
	}
}
