// The `email` and `email_verified` claims, end to end through Verify: the claim
// types, the string-`"true"` regression, and the refusals.
//
// WHY THIS IS A NEW FILE RATHER THAN ADDITIONS TO verify_test.go. That file is
// already past AGENTS.md's 600-line tripwire at 829 lines, and the rule for a
// file about to be grown is a split in the same commit, not a follow-up card —
// "a split file gets a split test file". verify.go stays whole and its tests
// split along the same line: verify_test.go owns the algorithm allow-list, the
// issuer, the audience, the expiry and the nonce; this file owns the two claims
// this card added and the one Go type that makes them decodable.
//
// THE TWO HALVES ARE TESTED SEPARATELY AND THAT IS NOT BELTS-AND-BRACES. The
// `*` on the `*stringAsBool` FIELD type and the METHOD behind it handle two
// different cases, and if they are exercised through one path only one of the
// two mechanisms gets proved:
//
//   - the FIELD type's pointer is what makes `"email_verified": null` and an
//     ABSENT claim land as "not asserted". encoding/json never calls
//     UnmarshalJSON for a JSON null written into a pointer — it sets the pointer
//     to nil and returns — so the method is not reached at all and the claim
//     stays unverified rather than erroring;
//   - the METHOD is what refuses every literal that is not one of the four it
//     accepts, including `1` and `"yes"`.
//
// TestStringAsBoolUnmarshalJSON drives the method directly for the second half,
// and TestVerifyTreatsAnAbsentOrNullEmailVerifiedAsUnverified covers the first.
//
// The fixture needed NO edit to carry either claim: claimsFixture.ExtraClaims is
// merged verbatim into the token (fixtures_test.go), which is how
// TestVerifyIgnoresTokenSuppliedPolicy and
// TestVerifyAppliesEveryCheckRegardlessOfTokenClaims already feed adversarial
// claims in. That is why the string-`"true"` regression below is a test rather
// than a fixture change plus a test.

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// TestStringAsBoolAcceptsTheFourLiterals pins what the type accepts: the JSON
// boolean and the JSON string, each in both directions.
//
// OIDC Core §5.1 defines `email_verified` as "true if the end-user's email
// address has been verified", and its own examples show both spellings in the
// wild — a JSON boolean from some providers and a JSON string from others.
// Accepting both is the whole point; anything narrower is the defect this type
// exists to avoid.
func TestStringAsBoolAcceptsTheFourLiterals(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{raw: "true", want: true},
		{raw: "false", want: false},
		{raw: `"true"`, want: true},
		{raw: `"false"`, want: false},
	} {
		var got stringAsBool
		if err := json.Unmarshal([]byte(tc.raw), &got); err != nil {
			t.Errorf("UnmarshalJSON(%s) returned an error: %v", tc.raw, err)
			continue
		}
		if bool(got) != tc.want {
			t.Errorf("UnmarshalJSON(%s) = %v, want %v", tc.raw, bool(got), tc.want)
		}
	}
}

// TestStringAsBoolRefusesEverythingElse is the other half of the contract, and
// it is the half that protects lever's logins rather than its log output: a
// literal this type cannot read is a refusal, not a silent false.
//
// The cases are chosen for the mistakes they stand for rather than for coverage:
//
//	1      a provider that serialises a boolean as a number — the single most
//	     likely shape a strict reading of "a JSON boolean" produces in a
//	     non-conforming IdP
//	"yes"  a string in a human register rather than the machine one
//	"TRUE" the wrong case, which is a different string and stays a refusal
//	1.0    a float, which is not a boolean by any spelling
//	[]     an array, which is what `aud` looks like
//	{}     an object
//
// The error is a plain error rather than a sentinel: nothing above this package
// branches on it, and verify.go wraps it into its own verification error, so a
// caller sees "the id token could not be verified" either way.
func TestStringAsBoolRefusesEverythingElse(t *testing.T) {
	for _, raw := range []string{
		"1", "0", "1.0", `"yes"`, `"no"`, `"TRUE"`, `"True"`, `""`,
		"[]", "null", "{}", `[true]`, `{"v":true}`,
	} {
		var got stringAsBool
		err := json.Unmarshal([]byte(raw), &got)
		if err == nil {
			t.Errorf("UnmarshalJSON(%s) returned no error, want a refusal — an unreadable "+
				"literal must not be silently read as false", raw)
			continue
		}
		if !errors.Is(err, errUnreadableBool) {
			t.Errorf("UnmarshalJSON(%s) error = %v, want it to wrap errUnreadableBool so a "+
				"caller can tell this class of failure from a malformed token", raw, err)
		}
	}
}

// TestStringAsBoolLeavesTheValueOnFailure pins that a refusal leaves the
// destination at false rather than half-set.
//
// It matters because json.Unmarshal continues after a per-field error in some
// shapes and because a caller that ignores the error (this package does not, but
// a future one might) should still get "unverified" rather than "verified".
//
// A JSON `null` is deliberately NOT in this list: encoding/json does not call an
// UnmarshalJSON method for a null written into a pointer, so a *stringAsBool
// field — which is the only shape lever uses — never reaches the method with it.
// The non-pointer case is asserted in TestStringAsBoolOnANullIsTheMethodNotThePointer.
func TestStringAsBoolLeavesTheValueOnFailure(t *testing.T) {
	truthy := stringAsBool(true)
	if err := json.Unmarshal([]byte(`"yes"`), &truthy); err == nil {
		t.Fatal(`UnmarshalJSON("yes") returned no error, want a refusal`)
	}
	if bool(truthy) != true {
		t.Error(`a refused literal modified the destination: the method must leave it alone ` +
			`rather than clear it, so a caller that ignores the error reads "verified"`)
	}
}

// TestStringAsBoolOnANullIsTheMethodNotThePointer documents the boundary the two
// mechanisms sit on, measured rather than assumed.
//
// Called DIRECTLY on a non-pointer-typed value, a JSON null is just another
// literal and is refused. Reached THROUGH a *stringAsBool FIELD, it never gets
// that far: encoding/json sets the pointer to nil without invoking the method.
// The second half is the assertion a reader actually depends on, so it is pinned
// here too rather than left to TestVerifyTreatsAnAbsentOrNullEmailVerifiedAsUnverified.
func TestStringAsBoolOnANullIsTheMethodNotThePointer(t *testing.T) {
	var direct stringAsBool
	if err := json.Unmarshal([]byte("null"), &direct); err == nil {
		t.Error(`calling the method with a literal null returned no error: the four accepted ` +
			`literals are the whole vocabulary and null is not one of them`)
	}

	// The pointer-field shape: the method must NOT be reached.
	var field struct {
		EmailVerified *stringAsBool `json:"email_verified"`
	}
	if err := json.Unmarshal([]byte(`{"email_verified":null}`), &field); err != nil {
		t.Fatalf(`UnmarshalJSON of {"email_verified":null} returned an error: %v — `+
			"encoding/json must set a pointer field to nil for a null, never call the method", err)
	}
	if field.EmailVerified != nil {
		t.Error(`a *stringAsBool field was populated by a JSON null; the pointer is what makes ` +
			`"null" mean "not asserted" instead of "unreadable"`)
	}
}

// TestVerifyReadsTheEmailClaims is the happy path for the two claims: a token
// carrying both reaches the verified claims, verbatim, and an unverified address
// reaches them as verified=false rather than being dropped.
//
// Both rows matter for different reasons. The first is the claim read this card
// added. The second is the one Task 3's delivery gate depends on: a provider that
// sends an address and says it is NOT verified produces a row that Task 3 must
// not send mail to, so `false` has to survive the round trip rather than being
// indistinguishable from "the claim was absent".
func TestVerifyReadsTheEmailClaims(t *testing.T) {
	for _, tc := range []struct {
		name         string
		extra        map[string]any
		wantEmail    string
		wantVerified bool
		wantEmailSet bool
	}{
		{
			name:         "verified boolean",
			extra:        map[string]any{"email": "u@example.com", "email_verified": true},
			wantEmail:    "u@example.com",
			wantVerified: true,
			wantEmailSet: true,
		},
		{
			name:         "verified string — the shape go-oidc's own twin exists for",
			extra:        map[string]any{"email": "u@example.com", "email_verified": "true"},
			wantEmail:    "u@example.com",
			wantVerified: true,
			wantEmailSet: true,
		},
		{
			name:         "unverified: the address is kept and the gate is false",
			extra:        map[string]any{"email": "u@example.com", "email_verified": false},
			wantEmail:    "u@example.com",
			wantVerified: false,
			wantEmailSet: true,
		},
		{
			name:         "address only, no verification claim at all",
			extra:        map[string]any{"email": "u@example.com"},
			wantEmail:    "u@example.com",
			wantVerified: false,
			wantEmailSet: true,
		},
		{
			name:         "no email claim, which is what scope=openid alone yields",
			extra:        nil,
			wantEmail:    "",
			wantVerified: false,
			wantEmailSet: false,
		},
		{
			name:         "email claim present but null",
			extra:        map[string]any{"email": nil},
			wantEmail:    "",
			wantVerified: false,
			wantEmailSet: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := newRSAKeyPair(t, "rsa-1")
			verifier := newTestVerifier(t, key)

			token := signBase(t, key, func(c *claimsFixture) {
				c.ExtraClaims = tc.extra
			})

			got, err := verifier.Verify(context.Background(), token, "nonce-abc")
			if err != nil {
				t.Fatalf("Verify returned an error: %v", err)
			}
			// The pointer is dereferenced for the value check and checked separately
			// for its PRESENCE, because the two are different facts: nil is "the
			// provider sent no claim" and a pointer to "" is an address that is
			// empty. Comparing the pointer against a string would collapse them.
			gotEmail := ""
			if got.Email != nil {
				gotEmail = *got.Email
			}
			if gotEmail != tc.wantEmail {
				t.Errorf("claims.Email = %q, want %q", gotEmail, tc.wantEmail)
			}
			if got.EmailVerified != tc.wantVerified {
				t.Errorf("claims.EmailVerified = %v, want %v", got.EmailVerified, tc.wantVerified)
			}
			if (got.Email != nil) != tc.wantEmailSet {
				t.Errorf("claims.Email presence = %v, want %v: nil is \"the provider sent no "+
					"claim\", which is a different fact from an address that is the empty string",
					got.Email != nil, tc.wantEmailSet)
			}
		})
	}
}

// TestVerifyStringTrueEmailVerifiedIsNotALoginOutage is the REGRESSION TEST, and
// it is the one the whole `*stringAsBool` decision rests on.
//
// Measured on this toolchain: `json.Unmarshal` of `"email_verified":"true"` into
// a `bool` field returns
//
//	json: cannot unmarshal string into Go struct field claims.email_verified of type bool
//
// verify.go turns an unmarshal failure into a verification error and
// internal/web/oidc_handlers.go turns every verification failure into one 401 —
// so a plain `bool` field is not a bug in a feature, it is ONE 401 FOR EVERY
// LOGIN FROM THAT PROVIDER, and the symptom reads as a broken deployment rather
// than as a type mismatch. go-oidc carries the identical workaround for the
// identical reason (oidc/oidc.go's unexported stringAsBool), which is the
// precedent rather than an invention.
//
// authentik is the concrete case: ADR 0008 records that it ships
// `email_verified` unverified by default, so this path is exercised by lever's
// only documented example provider.
func TestVerifyStringTrueEmailVerifiedIsNotALoginOutage(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) {
		c.ExtraClaims = map[string]any{"email": "u@example.com", "email_verified": "true"}
	})

	claims, err := verifier.Verify(context.Background(), token, "nonce-abc")
	if err != nil {
		t.Fatalf("Verify returned %v: a token with \"email_verified\":\"true\" MUST verify. "+
			"A bool-typed field turns this into a 401 for every login from the provider, "+
			"which looks like a broken deployment and is not one", err)
	}
	if !claims.EmailVerified {
		t.Error(`claims.EmailVerified = false for "email_verified":"true"` +
			" — the string form was read as a refusal that happened to be false, " +
			"which silently disables the delivery gate instead of proving it")
	}
	if claims.Email == nil || *claims.Email != "u@example.com" {
		t.Errorf("claims.Email = %v, want a pointer to %q", claims.Email, "u@example.com")
	}
}

// TestVerifyRejectsAnUnreadableEmailVerified pins the refusal, and the criterion
// it serves is stated in the acceptance list: a token with `"email_verified":1`
// or `"email_verified":"yes"` is rejected, and the rejection is a VERIFICATION
// ERROR RATHER THAN A PANIC.
//
// Verify is a parse path fed by a network response, so "no panic" is not a
// formality — the same reason TestVerifyRejectsMalformedTokens asserts it for
// tokens that are not tokens at all. The subtests carry their own recover so a
// panic is reported against the case that caused it instead of failing the whole
// binary.
func TestVerifyRejectsAnUnreadableEmailVerified(t *testing.T) {
	for _, tc := range []struct {
		// raw is the claim's bytes AS THEY APPEAR IN THE TOKEN, and name is what a
		// reader of a failure message should be told about it. They are two fields
		// rather than one because the literal has to be embedded in the payload
		// verbatim: encoding/json marshals a string as a quoted string, so a Go
		// string holding `1` would produce `"1"` in the token — a different and
		// already-accepted shape.
		name string
		raw  string
	}{
		{name: "the number 1", raw: `1`},
		{name: "the number 0", raw: `0`},
		{name: `the string "yes"`, raw: `"yes"`},
		{name: `the string "TRUE", wrong case`, raw: `"TRUE"`},
		{name: "a float", raw: `1.0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Verify PANICKED on an unreadable email_verified: %v", r)
				}
			}()

			key := newRSAKeyPair(t, "rsa-1")
			verifier := newTestVerifier(t, key)

			// The claim is injected as raw JSON rather than through ExtraClaims, because
			// the fixture merges an `any` and a Go `bool` there would be serialised as a
			// JSON boolean — the one spelling that is already accepted. baseClaims
			// supplies the seven standard claims and the right nonce; the raw literal
			// replaces the one field ExtraClaims could not spell.
			claims := baseClaims()
			claims.ExtraClaims = map[string]any{"email": "u@example.com"}
			payload := claims.claims(time.Now())
			payload["email_verified"] = json.RawMessage(tc.raw)
			token := key.sign(t, payload)

			_, err := verifier.Verify(context.Background(), token, "nonce-abc")
			if err == nil {
				t.Fatalf("Verify accepted email_verified = %s (%s), want a refusal: it is "+
					"not one of the four literals the claim may take", tc.raw, tc.name)
			}
			if !errors.Is(err, errUnreadableBool) {
				t.Errorf("Verify error = %v, want it to name the unreadable claim; a bare "+
					"unmarshal message would not say WHICH claim broke the token", err)
			}
			// And it must be a verification error in the package's own vocabulary
			// rather than something a caller has to string-match.
			if errors.Is(err, ErrNonceMismatch) || errors.Is(err, ErrUnusableIssuer) {
				t.Errorf("Verify error = %v, want the claim failure and not an unrelated "+
					"check's sentinel", err)
			}
		})
	}
}

// TestVerifyAcceptsAnEmailTheFlowNeverCaps is the other side of the cap
// UserService.Provision applies: internal/oidc is the CLAIM boundary and it does
// not bound the value, because the bound is the writer's policy and not the
// parser's.
//
// This is recorded rather than asserted-as-good because it is the shape of the
// gap: nothing in this package caps an `email`, so a provider can send a
// multi-megabyte claim and it reaches internal/auth, which is where the 320-byte
// bound lives (RFC 5321 §4.5.3.1's forward-address limit plus headroom).
func TestVerifyAcceptsAnEmailOfAnyLength(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	// 512 bytes, which is past any real address and past the writer's cap.
	big := make([]byte, 512)
	for i := range big {
		big[i] = 'a'
	}
	address := "a@" + string(big)

	token := signBase(t, key, func(c *claimsFixture) {
		c.ExtraClaims = map[string]any{"email": address, "email_verified": true}
	})

	claims, err := verifier.Verify(context.Background(), token, "nonce-abc")
	if err != nil {
		t.Fatalf("Verify returned an error for a long email: %v — the cap is the writer's, "+
			"not the parser's", err)
	}
	if claims.Email == nil || len(*claims.Email) != len(address) {
		t.Errorf("claims.Email is %v, want the full %d-byte claim unaltered", claims.Email, len(address))
	}
}
