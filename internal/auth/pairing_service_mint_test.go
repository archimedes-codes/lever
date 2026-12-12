// The mint path's service tests, split out of pairing_service_test.go.
//
// The split is AGENTS.md's file-size rule applied to a commit that edits this
// file at eleven call sites: pairing_service_test.go was 599 lines, one from
// the 600-line tripwire, and growing it is not allowed. Everything the MINT
// half owns now lives here — the TTL constant and the five TestMintPairingCode*
// tests — while the claim, verify, revoke, sentinel-taxonomy, nil-store and
// no-secret tests stay in pairing_service_test.go. Both files are under the
// tripwire, and the union of test function names across the two is the set the
// single 599-line file held: nothing was dropped and nothing was renamed.
//
// newTestService stays in pairing_service_test.go and is used from both.
package auth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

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
// receives HashToken(code) and not the code, the sanitised name, the owner
// argument it was handed, and a stored expiry of now()+TTL.
func TestMintPairingCodeStoresOnlyTheHashAndATenMinuteTTL(t *testing.T) {
	svc, fake := newTestService()

	before := time.Now()
	code, err := svc.MintPairingCode(t.Context(), "", "laptop")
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

// TestMintPairingCodeStoresTheOwnerItWasGiven is the card's headline on the
// mint side: the userID argument reaches the store, so a code minted for a
// signed-in human carries an owner. It is written against the argument rather
// than against the constant because the bug it would catch is silent — a mint
// path that keeps passing "" compiles, passes every other test in this file and
// produces an ownerless device for a human who was standing right there.
func TestMintPairingCodeStoresTheOwnerItWasGiven(t *testing.T) {
	svc, fake := newTestService()

	code, err := svc.MintPairingCode(t.Context(), "user-1", "laptop")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	if len(fake.inserts) != 1 {
		t.Fatalf("store received %d inserts, want 1", len(fake.inserts))
	}
	got := fake.inserts[0]

	if got.userID != "user-1" {
		t.Errorf("insert userID = %q, want %q: the mint path must pass its owner argument "+
			"through to the store, not a hardcoded \"\"", got.userID, "user-1")
	}
	// The owner did not come at the cost of anything else: the hash, the name
	// and the TTL are still what the ownerless test above pins.
	if got.codeHash != HashToken(code) {
		t.Error("stored code hash is not HashToken(code)")
	}
	if got.deviceName != "laptop" {
		t.Errorf("stored device name = %q, want %q", got.deviceName, "laptop")
	}
	if remaining := time.Until(got.expiresAt); remaining < PairingCodeTTL-time.Second || remaining > PairingCodeTTL+time.Second {
		t.Errorf("stored expiry is %v ahead, want %v ±1s", remaining, PairingCodeTTL)
	}

	// And "" is still a legal owner, for the operator path: an ownerless mint
	// must keep working, because that is what internal/cmd/mintpair passes.
	if _, err := svc.MintPairingCode(t.Context(), "", "mintpair-device"); err != nil {
		t.Fatalf("MintPairingCode() with an empty owner returned an error: %v — \"\" means no "+
			"owner and the operator path depends on it", err)
	}
	if last := fake.inserts[len(fake.inserts)-1]; last.userID != "" {
		t.Errorf("the operator-path insert has userID = %q, want \"\"", last.userID)
	}
}

// TestMintPairingCodeRejectsAnEmptyName pins that an empty or blank name is
// rejected before the store is touched.
func TestMintPairingCodeRejectsAnEmptyName(t *testing.T) {
	svc, fake := newTestService()

	for _, name := range []string{"", "   \t\n"} {
		code, err := svc.MintPairingCode(t.Context(), "", name)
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
	code, err := svc.MintPairingCode(t.Context(), "", name)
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

	if _, err := svc.MintPairingCode(t.Context(), "", "wo\trk\n\u007flaptop"); err != nil {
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

	code, err := svc.MintPairingCode(t.Context(), "", "laptop")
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
