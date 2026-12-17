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
	code, err := svc.MintPairingCode(t.Context(), "", "laptop", "")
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

	code, err := svc.MintPairingCode(t.Context(), "user-1", "laptop", "")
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
	if _, err := svc.MintPairingCode(t.Context(), "", "mintpair-device", ""); err != nil {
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
		code, err := svc.MintPairingCode(t.Context(), "", name, "")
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
	code, err := svc.MintPairingCode(t.Context(), "", name, "")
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

	if _, err := svc.MintPairingCode(t.Context(), "", "wo\trk\n\u007flaptop", ""); err != nil {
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

	code, err := svc.MintPairingCode(t.Context(), "", "laptop", "")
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

// TestMintPairingCodeDefaultsAnEmptyScope is the assertion that proves no existing
// device breaks: every caller that predates the scope parameter passes "" for it,
// and the store must receive ScopeDevice rather than the empty string.
//
// "" is NOT a legal thing for this column to hold. ScopeSet.Covers is exact and an
// empty candidate covers nothing, so a device born with "" authenticates and is
// 403'd on every protected route — and every test in the tree still passes on the
// way there. The substitution is the whole defence, so it is pinned at the store's
// door rather than reasoned about.
func TestMintPairingCodeDefaultsAnEmptyScope(t *testing.T) {
	svc, fake := newTestService()

	code, err := svc.MintPairingCode(t.Context(), "", "laptop", "")
	if err != nil {
		t.Fatalf("MintPairingCode() returned an unexpected error: %v", err)
	}
	if len(fake.inserts) != 1 {
		t.Fatalf("store received %d inserts, want 1", len(fake.inserts))
	}
	if got := fake.inserts[0].scope; got != ScopeDevice {
		t.Errorf("store received scope %q, want %q: \"\" means THE DEFAULT and the mint "+
			"substitutes it before the value reaches the store, so an empty one here is a "+
			"device that will authenticate and be 403'd on every protected route", got, ScopeDevice)
	}
	if code == "" {
		t.Error("MintPairingCode returned an empty code for a default-scope mint")
	}
}

// TestMintPairingCodeCarriesAScopeToTheStore is the other half: a NON-default scope
// reaches the store VERBATIM, untrimmed and unsubstituted, because the claim copies
// whatever it reads back and has no other way to receive the value.
//
// It is deliberately not a `resource:action` shape check: the mint validates that
// a scope is one non-blank token and nothing more, so a value with no colon at all
// is legal here and the assertion would be wrong to refuse one.
func TestMintPairingCodeCarriesAScopeToTheStore(t *testing.T) {
	svc, fake := newTestService()

	const minted = ScopeSync
	if _, err := svc.MintPairingCode(t.Context(), "", "laptop", minted); err != nil {
		t.Fatalf("MintPairingCode() with a %q scope returned an unexpected error: %v", minted, err)
	}
	if len(fake.inserts) != 1 {
		t.Fatalf("store received %d inserts, want 1", len(fake.inserts))
	}
	if got := fake.inserts[0].scope; got != minted {
		t.Errorf("store received scope %q, want %q verbatim: the claim copies this value onto "+
			"the device it creates, so substituting or trimming it here loses the caller's policy",
			got, minted)
	}
	// A scope is a policy INPUT, not a value the mint derives: an empty name and a
	// different mint produce a different scope on the row, which is the property
	// fakeCode's per-row field exists to preserve.
	if _, err := svc.MintPairingCode(t.Context(), "", "tablet", ""); err != nil {
		t.Fatalf("second MintPairingCode() returned an unexpected error: %v", err)
	}
	if len(fake.inserts) != 2 {
		t.Fatalf("store received %d inserts, want 2", len(fake.inserts))
	}
	if got := fake.inserts[1].scope; got != ScopeDevice {
		t.Errorf("the second insert's scope = %q, want %q: two mints with different scopes must "+
			"not cross", got, ScopeDevice)
	}
}

// TestMintPairingCodeRejectsABlankScope pins the rejections the mint makes of a
// scope, and the three properties they must share: a sentinel a caller can branch
// on with errors.Is, no code and no store round trip, and an error that never
// echoes the rejected value back — the same rule TestMintPairingCodeRejectsANameOverTheBound
// applies to a name, for the same reason.
//
// THE FOUR CASES BELOW ARE REFUSED BY TWO ARMS OF NormaliseScope, NOT THREE: a
// scope carrying whitespace (the space, the tab and the two-word value) trips the
// whitespace arm, and "\u007f" trips the control-character arm. There is no
// third, "blank", arm — see the note on NormaliseScope for why a
// strings.TrimSpace(scope) == "" one is unreachable and was deleted.
// TestNormaliseScopeErrorsNeverInterpolateAValue pins those two messages and
// nothing else, which is the same count stated from the other side.
//
// A scope is a policy value the caller chose rather than free text, so there is no
// cleaning half here the way sanitizeDeviceName has one: a value that is not one
// non-blank token is refused rather than repaired.
func TestMintPairingCodeRejectsABlankScope(t *testing.T) {
	svc, fake := newTestService()

	for _, scope := range []string{" ", "\t", "\u007f", "two words"} {
		code, err := svc.MintPairingCode(t.Context(), "", "laptop", scope)
		if !errors.Is(err, ErrInvalidScope) {
			t.Errorf("MintPairingCode(%q) error = %v, want it to wrap ErrInvalidScope", scope, err)
		}
		if code != "" {
			t.Errorf("MintPairingCode(%q) returned code %q, want the empty string", scope, code)
		}
	}
	if fake.calls["insert"] != 0 {
		t.Errorf("store received %d inserts, want 0: a rejected scope must cost no database "+
			"round trip and no generated randomness", fake.calls["insert"])
	}
}

// TestNormaliseScopePinsItsOwnTable is the validator's contract stated once, at
// its own layer: the one substitution, the pass-through, and the two rejections.
//
// It exists because internal/cmd/mintpair now calls NormaliseScope directly from
// its flag layer rather than restating the rule, and a second caller of an
// exported function is a caller whose expectations are worth pinning in the
// package that owns it. Every case here is also asserted through
// MintPairingCode above, at the store's door; this is the same contract one level
// down, where a change to an arm shows up as a named case rather than as a
// message diff.
func TestNormaliseScopePinsItsOwnTable(t *testing.T) {
	cases := []struct {
		name    string
		scope   string
		want    string
		wantErr string
		// noEcho asks for the rejected value to be checked against the message.
		// It is opt-in per case, and exactly ONE case below sets it.
		//
		// ⚠️ WHAT THIS GUARD CAN AND CANNOT CATCH, measured rather than assumed.
		// The check is `strings.Contains(err.Error(), tc.scope)` — the raw bytes of
		// the rejected value inside the message. It only bites when a leak would
		// leave those bytes VERBATIM in the message: a printable value, or a
		// control byte, interpolated with %s or %v. Interpolated with %q instead,
		// `fmt` escapes the control byte to the four characters \x7f, so the raw
		// byte is no longer there to be found. That part is a fact about `fmt`,
		// and it was checked directly: formatting "\u007f" with %q gives a message
		// that contains no "\u007f", so this guard stays green against a value that
		// leaked in plain sight.
		//
		// The escape is NOT what keeps the whitespace rows off this field, though —
		// a first account of them here credited %q and a reviewer refuted it, and
		// the refutation reproduces. The whitespace rows carry no noEcho AT ALL, so
		// nothing runs on them: make the whitespace arm leak the value with %s and
		// the table is GREEN, and leak it with %q and it is GREEN again, the two
		// indistinguishable. The verb was never the variable; the missing row is.
		// What reddens under all four mutations — control or whitespace arm, %s or
		// %q — is the exact-equality assertion on the message in
		// TestNormaliseScopeErrorsNeverInterpolateAValue, and that is the check the
		// no-echo property actually rests on.
		//
		// So the row below sets noEcho for the honest reason: DEL is not a
		// substring of the control-character message, the guard therefore runs and
		// can fail, and the property is asserted here rather than left to a field
		// no row sets. It earns its place for the VERBATIM leak alone — %s on that
		// arm reddens it — and is blind to the %q leak the paragraph above describes.
		noEcho bool
	}{
		// "" is THE DEFAULT, not a rejected value: it is substituted with the
		// scope vocabulary's default member, which is what every caller that
		// predates the parameter relies on.
		{name: "the empty string is the default", scope: "", want: ScopeDevice},
		// Everything else that is one non-blank token passes through VERBATIM:
		// no colon is required, no allowlist is applied, and nothing is trimmed.
		{name: "the default member", scope: ScopeDevice, want: ScopeDevice},
		{name: "the sync member", scope: ScopeSync, want: ScopeSync},
		{name: "a value with no colon", scope: "laptop", want: "laptop"},
		// The two rejection arms, one each: whitespace first, control characters
		// second. The rejected VALUE is never in the message, and the no-echo
		// guard is set on the DEL case alone rather than on a row per arm — see the
		// field comment for why the whitespace rows are not on it.
		{name: "a space", scope: " ", wantErr: "must be one token"},
		{name: "a tab", scope: "\t", wantErr: "must be one token"},
		{name: "two tokens", scope: "two words", wantErr: "must be one token"},
		// noEcho: true, and the guard DOES run here — DEL is not a substring of the
		// control-character message, so this is the case that makes the check an
		// assertion rather than a field no row can set. What it proves, and what it
		// cannot: see the field comment. It catches the verbatim leak (%s on this
		// arm) and is blind to the %q one; the exact-equality in
		// TestNormaliseScopeErrorsNeverInterpolateAValue kills a real leak in THIS
		// arm under either verb.
		{name: "DEL", scope: "\u007f", wantErr: "control characters", noEcho: true},
		{name: "a newline", scope: "\n", wantErr: "must be one token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormaliseScope(tc.scope)
			switch {
			case tc.wantErr != "":
				if err == nil {
					t.Fatalf("NormaliseScope(%q) = (%q, nil), want a rejection naming %q",
						tc.scope, got, tc.wantErr)
				}
				if got != "" {
					t.Errorf("NormaliseScope(%q) returned scope %q alongside the error, want \"\"", tc.scope, got)
				}
				if !errors.Is(err, ErrInvalidScope) {
					t.Errorf("NormaliseScope(%q) error = %v, want it to wrap ErrInvalidScope", tc.scope, err)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("NormaliseScope(%q) error = %q, want it to name %q", tc.scope, err, tc.wantErr)
				}
				// The no-echo property, asserted in the ONE case where it is a real
				// assertion: the DEL row sets noEcho, and DEL is not a substring of
				// the control-character message, so this line runs and can fail.
				// Of the three whitespace rows only the SPACE has the collision — " "
				// is a substring of the prose that rejects it, so the check would
				// fail against correct behaviour — and it is the only one that needs
				// to be; the tab and the newline are not substrings of that prose and
				// could carry noEcho today. They are left off to keep this field to
				// the one row where it is unambiguous, not because the other two
				// cannot have it. TestNormaliseScopeErrorsNeverInterpolateAValue
				// asks the stronger question for that whole arm — whether the message
				// depends on the input at all — rather than repeating a weaker one
				// here.
				if tc.noEcho && strings.Contains(err.Error(), tc.scope) {
					t.Errorf("NormaliseScope(%q) error = %q echoes the rejected value", tc.scope, err)
				}
			case err != nil:
				t.Errorf("NormaliseScope(%q) returned an unexpected error: %v", tc.scope, err)
			case got != tc.want:
				t.Errorf("NormaliseScope(%q) = %q, want %q", tc.scope, got, tc.want)
			}
		})
	}
}

// TestNormaliseScopeErrorsNeverInterpolateAValue is the no-echo rule stated as a
// property of the MESSAGES rather than of one call.
//
// It is a separate test from the loops above on purpose, and for a measured reason:
// " " is rejected by the whitespace arm, and a whitespace character appears inside
// the prose of every message this function could write. A per-value
// `strings.Contains(err.Error(), scope)` check therefore fails against a correctly
// behaving implementation — not because the value leaked, but because the rejected
// value is a substring of the explanation. Asking whether the message changed with
// the input is the assertion that actually means "no value is interpolated".
func TestNormaliseScopeErrorsNeverInterpolateAValue(t *testing.T) {
	rejected := []string{" ", "  ", "\t", "\n", "\u007f", "two words", "lever:device lever:sync"}

	for _, scope := range rejected {
		got, err := NormaliseScope(scope)
		if err == nil {
			t.Errorf("NormaliseScope(%q) = (%q, nil), want a rejection wrapping ErrInvalidScope", scope, got)
			continue
		}
		if got != "" {
			t.Errorf("NormaliseScope(%q) returned scope %q alongside the error, want \"\"", scope, got)
		}
		if !errors.Is(err, ErrInvalidScope) {
			t.Errorf("NormaliseScope(%q) error = %v, want it to wrap ErrInvalidScope", scope, err)
		}
		if !strings.Contains(err.Error(), "auth: invalid scope") {
			t.Errorf("NormaliseScope(%q) error = %q, want it to name the sentinel", scope, err)
		}
	}

	// No message depends on WHAT was refused, which is the property that matters:
	// the inputs below fail for two different reasons and produce messages that
	// share only the fixed prose and the sentinel. Nothing in any of them is
	// derived from the input.
	//
	// The messages are NOT all identical and must not be made so: the whitespace arm
	// and the control-character arm name different failure modes, and a caller
	// debugging a 400 is better served by "must be one token" than by one string
	// covering both. TWO messages is the whole fixed set — the deleted blank arm
	// used to make a third, and nothing in this table could ever have produced it.
	// What is pinned is the fixed set, so a future edit that starts interpolating a
	// value, or that grows an arm, reddens here.
	want := map[string]string{
		" ":         "auth: scope must be one token: auth: invalid scope",
		"\u007f":    "auth: scope must not contain control characters: auth: invalid scope",
		"two words": "auth: scope must be one token: auth: invalid scope",
	}
	for scope, message := range want {
		_, err := NormaliseScope(scope)
		if err == nil {
			t.Fatalf("NormaliseScope(%q) returned no error, so this test cannot check its message", scope)
		}
		if err.Error() != message {
			t.Errorf("NormaliseScope(%q) = %q, want exactly %q: no part of the message may be "+
				"derived from the rejected value", scope, err, message)
		}
	}
}
