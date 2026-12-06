// Service-level tests for PairingService: the mint/claim/revoke/verify bodies
// over the reshaped PairingStore, the sentinel taxonomy, the nil-store guard,
// and the no-secret-in-logs property. The primitives and the middleware live
// in pairing_test.go; the fake the service runs against lives in
// pairing_fake_store_test.go; this file holds the tests themselves.
package auth

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The service is what RequireDeviceToken is handed once pairing is real, so
// the middleware's contract is pinned from the service side too. The fake's
// own PairingStore assertion lives next to the fake.
var _ TokenVerifier = (*PairingService)(nil)

// newTestService builds a service over a fresh fake, logging to a sink that
// throws everything away. Tests that assert on logs build their own logger.
func newTestService() (*PairingService, *fakePairingStore) {
	fake := newFakePairingStore()
	return NewPairingService(fake, slog.New(slog.NewTextHandler(&discardWriter{}, nil))), fake
}

// TestPairingCodeTTLIsTenMinutes pins the constant itself. The floor half of
// "cannot silently shrink": a future edit that halves the TTL fails here with
// a named test rather than showing up as a subtle expiry bug. The floor on the
// STORED value is TestMintPairingCodeStoresOnlyTheHashAndATenMinuteTTL.
func TestPairingCodeTTLIsTenMinutes(t *testing.T) {
	if PairingCodeTTL != 10*time.Minute {
		t.Errorf("PairingCodeTTL = %v, want 10m", PairingCodeTTL)
	}
}

// TestMintPairingCodeStoresOnlyTheHashAndATenMinuteTTL pins that the store
// receives HashToken(code) and not the code, the sanitised name, the empty
// owner, and a stored expiry of now()+TTL.
func TestMintPairingCodeStoresOnlyTheHashAndATenMinuteTTL(t *testing.T) {
	svc, fake := newTestService()

	before := time.Now()
	code, err := svc.MintPairingCode(t.Context(), "laptop")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	if len(fake.inserts) != 1 {
		t.Fatalf("store received %d inserts, want 1", len(fake.inserts))
	}
	got := fake.inserts[0]

	if got.codeHash == code {
		t.Error("store received the plaintext pairing code; only its hash may cross the boundary")
	}
	if got.codeHash != HashToken(code) {
		t.Error("stored code hash is not HashToken(code)")
	}
	if got.userID != "" {
		t.Errorf("insert userID = %q, want \"\" (no owner until users exists)", got.userID)
	}
	if got.deviceName != "laptop" {
		t.Errorf("stored device name = %q, want %q", got.deviceName, "laptop")
	}

	// expiresAt was stamped from before at mint time, so its remaining
	// lifetime is PairingCodeTTL minus the (tiny) minting interval, bounded
	// below by the clock resolution — never by a shorter TTL. A shorter TTL is
	// a regression, not a decision; a 100-year one is a different bug.
	remaining := got.expiresAt.Sub(before)
	if remaining < PairingCodeTTL-time.Second || remaining > PairingCodeTTL+time.Second {
		t.Errorf("stored expiry is %v before mint, want %v ±1s: a shorter TTL is a regression, not a decision", remaining, PairingCodeTTL)
	}
}

// TestMintPairingCodeRejectsAnEmptyName pins that an empty or blank name is
// rejected before the store is touched.
func TestMintPairingCodeRejectsAnEmptyName(t *testing.T) {
	svc, fake := newTestService()

	for _, name := range []string{"", "   \t\n"} {
		code, err := svc.MintPairingCode(t.Context(), name)
		if err == nil || code != "" {
			t.Errorf("MintPairingCode(%q) = (%q, %v), want the empty string and an error", name, code, err)
		}
	}
	if fake.calls["insert"] != 0 {
		t.Errorf("store received %d inserts, want 0: a rejected name must never reach it", fake.calls["insert"])
	}
}

// TestMintPairingCodeRejectsANameOverTheBound pins that an over-long name is
// rejected with an error that names the bound and never the name.
func TestMintPairingCodeRejectsANameOverTheBound(t *testing.T) {
	svc, fake := newTestService()

	name := strings.Repeat("a", MaxDeviceNameLength+1)
	code, err := svc.MintPairingCode(t.Context(), name)
	if err == nil {
		t.Fatalf("MintPairingCode() with a %d-char name returned no error, want a rejection", len(name))
	}
	if code != "" || strings.Contains(err.Error(), name) {
		t.Errorf("MintPairingCode() = (%q, %v): the error must not echo the rejected name back at the caller", code, err)
	}
	if !strings.Contains(err.Error(), "100") {
		t.Errorf("error %q does not name the bound, which it must do so the caller can fix the request", err)
	}
	if fake.calls["insert"] != 0 {
		t.Errorf("store received %d inserts, want 0", fake.calls["insert"])
	}
}

// TestMintPairingCodeStripsControlCharacters pins that control bytes are
// stripped before the name reaches the store, so no CR, LF or delimiter can.
func TestMintPairingCodeStripsControlCharacters(t *testing.T) {
	svc, fake := newTestService()

	if _, err := svc.MintPairingCode(t.Context(), "wo\trk\n\u007flaptop"); err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	if len(fake.inserts) != 1 {
		t.Fatalf("store received %d inserts, want 1", len(fake.inserts))
	}
	if got := fake.inserts[0].deviceName; got != "worklaptop" {
		t.Errorf("stored device name = %q, want %q", got, "worklaptop")
	}
}

// TestMintPairingCodeSurfacesAStoreFailure pins that a store insert failure is
// reported as itself: not a bad credential, not a claim sentinel, not an
// unimplemented seam.
func TestMintPairingCodeSurfacesAStoreFailure(t *testing.T) {
	svc, fake := newTestService()
	fake.insertErr = errors.New("db down")

	code, err := svc.MintPairingCode(t.Context(), "laptop")
	if err == nil {
		t.Fatal("MintPairingCode() returned no error, want the store failure")
	}
	if code != "" || !errors.Is(err, fake.insertErr) {
		t.Errorf("MintPairingCode() = (%q, %v): want the empty string and the store failure wrapped with %%w", code, err)
	}
	if errors.Is(err, ErrInvalidToken) {
		t.Error("a store failure must not be reported as an invalid token")
	}
	if errors.Is(err, ErrCodeExpired) || errors.Is(err, ErrCodeConsumed) || errors.Is(err, ErrCodeUnknown) {
		t.Error("a store failure must not carry a claim sentinel")
	}
	if errors.Is(err, ErrNotImplemented) {
		t.Error("a store failure must not be reported as an unimplemented seam")
	}
}

// TestClaimPairingCodeReturnsTheTokenAndConsumesTheCode pins two things.
// First, "same code claimed twice fails". Second — the pass-through pin, the
// highest-severity seam in the run: the token the service returns is the store's
// own plaintext, byte for byte, and the fake's devices key is a SINGLE hash of
// it. If the service ever re-hashed, it would return sha256(tok) while the
// fake's key is HashToken(tok), so a second hash would store sha256(sha256(tok))
// while returning tok — and every device issued would fail DeviceByTokenHash
// forever, silently at mint and claim time and totally at verify time.
func TestClaimPairingCodeReturnsTheTokenAndConsumesTheCode(t *testing.T) {
	svc, fake := newTestService()

	code, err := svc.MintPairingCode(t.Context(), "laptop")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	token, err := svc.ClaimPairingCode(t.Context(), code)
	if err != nil {
		t.Fatalf("first ClaimPairingCode() returned an unexpected error: %v", err)
	}
	if token == "" {
		t.Fatal("first ClaimPairingCode() returned an empty token")
	}

	// (a) The returned token is byte-identical to the one the fake minted.
	if len(fake.mints) != 1 || fake.mints[0] != token {
		t.Errorf("service returned %q, want the fake's own minted %v (the service must pass the store's plaintext through, not re-hash it)", token, fake.mints)
	}
	// (b) The key the fake stored is a single hash of the returned token.
	if _, ok := fake.devices[HashToken(token)]; !ok {
		t.Errorf("devices map has no entry under HashToken(returned token): the token was re-hashed somewhere, which locks the device out permanently")
	}

	// The same code claimed twice fails: consumed_at makes the code single use.
	if _, err := svc.ClaimPairingCode(t.Context(), code); err == nil {
		t.Error("second ClaimPairingCode() of the same code returned no error, want a failure")
	}
}

// TestClaimPairingCodeSurfacesEachSentinel pins the load-bearing property of
// the whole file: a claim failure carrying any of the store's four sentinels —
// including a hash that was never inserted — arrives at the caller with the
// store's own wrapped sentinel value intact, matchable with errors.Is two
// layers up. The HTTP layer's status switch cannot map 409/410/500 correctly
// unless this holds, and nothing one layer up can repair it if it does not.
func TestClaimPairingCodeSurfacesEachSentinel(t *testing.T) {
	tests := []struct {
		name     string
		prepare  func(t *testing.T, svc *PairingService, fake *fakePairingStore, code string)
		sentinel error
	}{
		{
			name:     "expired row",
			sentinel: errStoreCodeExpired,
			prepare: func(t *testing.T, svc *PairingService, fake *fakePairingStore, code string) {
				t.Helper()
				// The row is made unclaimable by expiry alone: re-insert it
				// with a past expiresAt through the same interface.
				fake.mu.Lock()
				row := fake.codes[HashToken(code)]
				row.expiresAt = time.Now().Add(-time.Minute)
				fake.codes[HashToken(code)] = row
				fake.mu.Unlock()
			},
		},
		{
			name:     "consumed row",
			sentinel: errStoreCodeConsumed,
			prepare: func(t *testing.T, svc *PairingService, fake *fakePairingStore, code string) {
				t.Helper()
				// Claim it once for real, so the second claim is a replay.
				if _, err := svc.ClaimPairingCode(t.Context(), code); err != nil {
					t.Fatalf("first ClaimPairingCode() returned an unexpected error: %v", err)
				}
			},
		},
		{
			name: "unknown sentinel injected",
			prepare: func(t *testing.T, svc *PairingService, fake *fakePairingStore, code string) {
				t.Helper()
				fake.claimErr = errStoreCodeUnknown
			},
			sentinel: errStoreCodeUnknown,
		},
		{
			// The minted row is deleted, so the claim's lookup misses and the
			// fake reports the never-inserted state.
			name:     "never-inserted hash",
			sentinel: errStoreCodeNotFound,
			prepare: func(t *testing.T, svc *PairingService, fake *fakePairingStore, code string) {
				t.Helper()
				fake.mu.Lock()
				delete(fake.codes, HashToken(code))
				fake.mu.Unlock()
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc, fake := newTestService()
			code, err := svc.MintPairingCode(t.Context(), "laptop")
			if err != nil {
				t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
			}
			tc.prepare(t, svc, fake, code)

			token, err := svc.ClaimPairingCode(t.Context(), code)
			if err == nil {
				t.Fatalf("ClaimPairingCode() returned no error, want a failure (%s)", tc.name)
			}
			if token != "" {
				t.Errorf("ClaimPairingCode() returned %q, want the empty string", token)
			}
			// (b) The store's own wrapped value survives the service's %w
			// unchanged and is matchable. THIS is the assertion the HTTP
			// layer's switch depends on.
			if !errors.Is(err, tc.sentinel) {
				t.Errorf("error %q does not match the store sentinel %q: the service must pass the wrapped value through, substituting nothing", err, tc.sentinel)
			}
			// (c) The service substituted no auth sentinel of its own. A
			// substitution would satisfy nobody: the HTTP layer matches on
			// the store's values, and auth's would then be a second label
			// on one response.
			if errors.Is(err, ErrCodeExpired) || errors.Is(err, ErrCodeConsumed) || errors.Is(err, ErrCodeUnknown) {
				t.Errorf("error %q carries an auth.ErrCode* value: the service must not substitute one", err)
			}
		})
	}
}

// TestClaimPairingCodeSurfacesAPlainDBErrorAsNoSentinel is the negative half
// of the test above: a broken database is NOT a claim failure. The plain error
// survives the service's %w as itself and matches none of the four store claim
// sentinels, so the HTTP layer's switch reaches its default arm and answers 500
// — never 401, never 410. That ordering is only safe if an outage is not
// classified as a claim failure, and what this package owes it is an
// unlabelled, identity-preserving pass-through.
func TestClaimPairingCodeSurfacesAPlainDBErrorAsNoSentinel(t *testing.T) {
	svc, fake := newTestService()
	plain := errors.New("connection reset")
	fake.claimErr = plain

	token, err := svc.ClaimPairingCode(t.Context(), "lever_pair_whatever")
	if err == nil {
		t.Fatal("ClaimPairingCode() returned no error, want the plain DB failure")
	}
	if token != "" {
		t.Errorf("ClaimPairingCode() returned %q, want the empty string", token)
	}
	if !errors.Is(err, plain) {
		t.Errorf("error %q does not wrap the plain DB error %q", err, plain)
	}
	if errors.Is(err, ErrInvalidToken) {
		t.Error("a DB failure must never be reported as an invalid token: that is the 401-vs-500 cut")
	}
	if errors.Is(err, ErrCodeExpired) || errors.Is(err, ErrCodeConsumed) || errors.Is(err, ErrCodeUnknown) {
		t.Error("a DB failure must not carry an auth claim sentinel")
	}
	if errors.Is(err, errStoreCodeExpired) || errors.Is(err, errStoreCodeConsumed) ||
		errors.Is(err, errStoreCodeUnknown) || errors.Is(err, errStoreCodeNotFound) {
		t.Error("a DB failure must not match any store claim sentinel: the HTTP layer's switch must reach its default arm and answer 500, never 401 or 410")
	}
	if errors.Is(err, ErrNotImplemented) {
		t.Error("a DB failure must not be reported as an unimplemented seam")
	}
}

// TestExpiredAndUnknownSentinelsAreDistinctButCollapseToOneMessage documents
// the taxonomy rather than proving the wire behaviour, which this package
// cannot observe (there is no HTTP here). It pins two things: the three auth
// sentinel VALUES are pairwise distinct, and the expired message is one fixed
// string with no code, hash or id interpolated into it.
//
// The real guarantee is the HTTP layer's switch over the store's sentinels,
// NOT this test — twice over. First, so the next reader does not treat this as
// the collapse check: "unknown is indistinguishable from expired at the wire"
// is asserted in the HTTP handler's test, not here. Second, so nobody reads
// "the three auth sentinels are the taxonomy" as "the handler should match on
// them": a real claim failure carries the store's values, because the store
// cannot import auth, and this test asserts the DOCUMENTED labels, which is
// what a fake or a test store produces directly.
func TestExpiredAndUnknownSentinelsAreDistinctButCollapseToOneMessage(t *testing.T) {
	tests := []struct {
		name     string
		sentinel error
	}{
		{"expired", ErrCodeExpired},
		{"consumed", ErrCodeConsumed},
		{"unknown", ErrCodeUnknown},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, other := range tests {
				if tc.name != other.name && tc.sentinel.Error() == other.sentinel.Error() {
					t.Errorf("sentinels %q and %q share a message: the values must be pairwise distinct for the taxonomy to mean anything", tc.name, other.name)
				}
			}
		})
	}

	if got := ErrCodeExpired.Error(); got != "auth: pairing code expired" {
		t.Errorf("ErrCodeExpired message = %q, want the one fixed string \"auth: pairing code expired\": no code, hash or id may be interpolated into it", got)
	}
}

// TestPairingServiceNeverLogsACodeOrAToken pins the no-secret rule at debug
// level: a log record carries neither the minted code nor the returned token,
// nor a hash of either. It does carry the device id and the sanitised name —
// identity, not a credential.
func TestPairingServiceNeverLogsACodeOrAToken(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fake := newFakePairingStore()
	svc := NewPairingService(fake, logger)

	code, err := svc.MintPairingCode(t.Context(), "work laptop")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	token, err := svc.ClaimPairingCode(t.Context(), code)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an unexpected error: %v", err)
	}
	if _, err := svc.VerifyDeviceToken(t.Context(), token); err != nil {
		t.Fatalf("VerifyDeviceToken() returned an unexpected error: %v", err)
	}
	if err := svc.RevokeDevice(t.Context(), "dev-1"); err != nil {
		t.Fatalf("RevokeDevice() returned an unexpected error: %v", err)
	}

	logged := buf.String()
	secrets := []string{code, token, HashToken(code), HashToken(token)}
	for _, secret := range secrets {
		if strings.Contains(logged, secret) {
			t.Error("a secret appears in the log: no code, token or hash of either, at any level including debug")
		}
	}
	if !strings.Contains(logged, "dev-1") || !strings.Contains(logged, "work laptop") {
		t.Error("the log does not name the device id and the sanitised device name, which it should: identity is safe to log")
	}
}

// TestVerifyDeviceTokenResolvesAMintedToken pins the mint → claim → verify
// chain: a token claimed through the fake resolves to the device the code was
// minted for.
func TestVerifyDeviceTokenResolvesAMintedToken(t *testing.T) {
	svc, _ := newTestService()

	code, err := svc.MintPairingCode(t.Context(), "laptop")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	token, err := svc.ClaimPairingCode(t.Context(), code)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an unexpected error: %v", err)
	}

	got, err := svc.VerifyDeviceToken(t.Context(), token)
	if err != nil {
		t.Fatalf("VerifyDeviceToken() returned an unexpected error: %v", err)
	}
	if got.ID != "dev-1" {
		t.Errorf("device id = %q, want %q", got.ID, "dev-1")
	}
	if got.Name != "laptop" {
		t.Errorf("device name = %q, want %q", got.Name, "laptop")
	}
}

// TestVerifyDeviceTokenRejectsAnUnknownToken pins that an unknown token is
// ErrInvalidToken, that no device comes back, and that the error string does
// not carry the token.
func TestVerifyDeviceTokenRejectsAnUnknownToken(t *testing.T) {
	svc, _ := newTestService()

	const token = "lever_dev_nope"
	got, err := svc.VerifyDeviceToken(t.Context(), token)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("VerifyDeviceToken() err = %v, want ErrInvalidToken", err)
	}
	if got.ID != "" || got.Name != "" {
		t.Errorf("VerifyDeviceToken() returned %v, want the zero Device", got)
	}
	if strings.Contains(err.Error(), token) {
		t.Errorf("error %q carries the token: never interpolate a credential into an error", err)
	}
}

// TestVerifyDeviceTokenReportsAStoreFailureAsNotInvalidToken pins the 401-vs-503
// cut: a broken database must never look like a bad credential.
func TestVerifyDeviceTokenReportsAStoreFailureAsNotInvalidToken(t *testing.T) {
	svc, fake := newTestService()
	fake.lookupErr = errors.New("db down")

	got, err := svc.VerifyDeviceToken(t.Context(), "lever_dev_anything")
	if err == nil {
		t.Fatal("VerifyDeviceToken() returned no error, want the store failure")
	}
	if errors.Is(err, ErrInvalidToken) {
		t.Errorf("error %q is ErrInvalidToken: a broken database must never answer 401", err)
	}
	if !errors.Is(err, fake.lookupErr) {
		t.Errorf("error %q does not wrap the store failure %q", err, fake.lookupErr)
	}
	if got.ID != "" || got.Name != "" {
		t.Errorf("VerifyDeviceToken() returned %v, want the zero Device", got)
	}
}

// TestVerifyDeviceTokenLooksUpTheHashNotTheToken pins that only the hash
// crosses the store boundary: the fake records the argument it received, and
// it must be HashToken(token), never the plaintext.
func TestVerifyDeviceTokenLooksUpTheHashNotTheToken(t *testing.T) {
	svc, fake := newTestService()

	const token = "lever_dev_secretvalue"
	if _, err := svc.VerifyDeviceToken(t.Context(), token); err == nil {
		t.Log("VerifyDeviceToken() returned no error; the lookup assertion below is what matters")
	}
	if len(fake.lookups) != 1 {
		t.Fatalf("store received %d lookups, want 1", len(fake.lookups))
	}
	if fake.lookups[0] != HashToken(token) {
		t.Errorf("store received %q, want HashToken(token): plaintext must never cross the store boundary", fake.lookups[0])
	}
}

// TestRevokeDeviceReachesTheStoreAndLogsTheID pins that a revoke reaches the
// store with the device id and that the log line names it.
func TestRevokeDeviceReachesTheStoreAndLogsTheID(t *testing.T) {
	var buf bytes.Buffer
	fake := newFakePairingStore()
	svc := NewPairingService(fake, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

	if err := svc.RevokeDevice(t.Context(), "dev-1"); err != nil {
		t.Fatalf("RevokeDevice() returned an unexpected error: %v", err)
	}
	if len(fake.revoked) != 1 || fake.revoked[0] != "dev-1" {
		t.Errorf("store revoked %v, want [dev-1]", fake.revoked)
	}
	if !strings.Contains(buf.String(), "dev-1") {
		t.Errorf("log %q does not name the revoked device id", buf.String())
	}
}

// TestRevokeDeviceSurfacesAStoreFailure pins that a failed revoke is wrapped
// with %w and not swallowed.
func TestRevokeDeviceSurfacesAStoreFailure(t *testing.T) {
	svc, fake := newTestService()
	storeErr := errors.New("db down")
	fake.revokeErr = storeErr

	err := svc.RevokeDevice(t.Context(), "dev-1")
	if err == nil {
		t.Fatal("RevokeDevice() returned no error, want the store failure")
	}
	if !errors.Is(err, storeErr) {
		t.Errorf("error %q does not wrap the store failure %q", err, storeErr)
	}
	if len(fake.revoked) != 0 {
		t.Errorf("a failed revoke recorded %v, want nothing", fake.revoked)
	}
}

// TestPairingServiceWithNoStoreFailsLoudlyWithoutPanicking is the rewrite of
// the deleted TestPairingServiceIsAnExplicitSeam. That test pinned "the pairing
// feature is a later card", which stops being true in this commit; what survives
// the card is the NEGATIVE seam test — a service that cannot perform the
// operation must fail loudly with the right sentinel and must not panic,
// because AGENTS.md forbids a panic outside main and NewPairingService(nil, nil)
// compiles today. Do not resurrect the old ErrNotImplemented assertion: the
// feature is implemented, and "the deployment has no database" is a different
// fact that a caller must be able to tell apart (503 vs 501).
func TestPairingServiceWithNoStoreFailsLoudlyWithoutPanicking(t *testing.T) {
	svc := NewPairingService(nil, nil)

	checks := []struct {
		name string
		err  error
	}{
		{"MintPairingCode", func() error { _, err := svc.MintPairingCode(t.Context(), "laptop"); return err }()},
		{"ClaimPairingCode", func() error { _, err := svc.ClaimPairingCode(t.Context(), "lever_pair_abc"); return err }()},
		{"RevokeDevice", svc.RevokeDevice(t.Context(), "dev-1")},
		{"VerifyDeviceToken", func() error { _, err := svc.VerifyDeviceToken(t.Context(), "lever_dev_any"); return err }()},
	}
	for _, tc := range checks {
		if !errors.Is(tc.err, ErrStoreUnavailable) {
			t.Errorf("%s() err = %v, want ErrStoreUnavailable", tc.name, tc.err)
		}
		// And none may be ErrNotImplemented: the feature is implemented.
		if errors.Is(tc.err, ErrNotImplemented) {
			t.Errorf("%s() err = %v: a nil store is ErrStoreUnavailable, never ErrNotImplemented — 503 and 501 are different facts", tc.name, tc.err)
		}
	}
}

// TestPairingServiceDrivesTheRealMiddleware pins the design's requirement that
// RequireDeviceToken stops answering 503 once pairing is real: a token minted
// through the fake authenticates with a 200 and the device in context, and an
// unknown token answers 401 — not 503, which is what an unconfigured verifier
// produces. The var _ TokenVerifier assertion is the compile-time half.
func TestPairingServiceDrivesTheRealMiddleware(t *testing.T) {
	svc, _ := newTestService()

	code, err := svc.MintPairingCode(t.Context(), "laptop")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	token, err := svc.ClaimPairingCode(t.Context(), code)
	if err != nil {
		t.Fatalf("ClaimPairingCode() returned an unexpected error: %v", err)
	}

	var gotDevice Device
	var sawDevice bool
	handler := RequireDeviceToken(svc)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotDevice, sawDevice = DeviceFrom(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	// A real token: 200, and the device is in the context.
	req := httptest.NewRequest(http.MethodGet, "/v1/anything", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if !sawDevice || gotDevice.ID != "dev-1" {
		t.Errorf("DeviceFrom found %v (ok=%v), want dev-1", gotDevice, sawDevice)
	}

	// An unknown token: 401, never 503.
	req = httptest.NewRequest(http.MethodGet, "/v1/anything", nil)
	req.Header.Set("Authorization", "Bearer lever_dev_unknown")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401 (body %q)", rec.Code, rec.Body.String())
	}
}
