// ID-token claim validation: the algorithm allow-list, the exact `iss` match,
// the nonce and the audience.
//
// These are lever's own checks, not go-oidc's. go-oidc's own doc says "Verify does
// NOT do nonce validation, which is the caller's responsibility", and the
// 2022-2024 CVE record this package exists to answer — golang-jwt CVE-2024-51744,
// node-jsonwebtoken CVE-2022-23540, authlib CVE-2024-37568, jwt-go CVE-2020-26160 —
// is validation policy rather than cryptography. So the tests here sign real JWS
// with real keys and break one claim at a time, and the two algorithm cases are
// proved to be rejected BEFORE the key lookup rather than after it.

package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"
)

// baseClaims is the claim set every fixture token starts from, so each test
// breaks exactly one field and the happy path stays visible beside it.
func baseClaims() claimsFixture {
	return claimsFixture{
		Issuer:    fakeIssuer,
		Subject:   "user-123",
		Audience:  []string{testClientID},
		Nonce:     "nonce-abc",
		ExpiresIn: 5 * time.Minute,
	}
}

// signBase mintes a valid fixture token for the given pair.
func signBase(t *testing.T, pair keyPair, override func(*claimsFixture)) string {
	t.Helper()

	claims := baseClaims()
	if override != nil {
		override(&claims)
	}
	return pair.sign(t, claims.claims(time.Now()))
}

// TestVerifyAcceptsValidRS256Token is the happy path. Without it every rejection
// test below could pass simply because nothing ever verifies.
func TestVerifyAcceptsValidRS256Token(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	claims, err := verifier.Verify(context.Background(), signBase(t, key, nil), "nonce-abc")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if claims.Subject != "user-123" {
		t.Errorf("Subject = %q, want %q", claims.Subject, "user-123")
	}
	// The raw `iss` is carried for audit only and must arrive verbatim: it is what
	// an operator reads when a subject fails to resolve, and ADR 0003 keeps it in
	// an unkeyed column for exactly that reason.
	if claims.Issuer != fakeIssuer {
		t.Errorf("Issuer = %q, want %q", claims.Issuer, fakeIssuer)
	}
	if claims.Nonce != "nonce-abc" {
		t.Errorf("Nonce = %q, want %q", claims.Nonce, "nonce-abc")
	}
}

// TestVerifyAcceptsES256Token proves the allow-list admits the second key family
// rather than quietly becoming RS256-only.
func TestVerifyAcceptsES256Token(t *testing.T) {
	key := newECDSAKeyPair(t, "ec-1")
	verifier := newTestVerifier(t, key)

	if _, err := verifier.Verify(context.Background(), signBase(t, key, nil), "nonce-abc"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestVerifyRejectsNoneAlgorithmBeforeKeyLookup is the control-6 assertion.
//
// The token is signed with nothing at all, so the only thing standing between it
// and an accepted identity is the allow-list. The counting key set proves the
// ORDER: a key that was never consulted cannot have caused the rejection, so a
// zero-call count is the only proof that the policy ran first. Every CVE in the
// 2022-2024 record was a validation-policy bug whose failure was silent, and this
// is the one check whose failure mode is silent.
func TestVerifyRejectsNoneAlgorithmBeforeKeyLookup(t *testing.T) {
	pair := newRSAKeyPair(t, "rsa-1")
	keys := newCountingKeys(t, pair)
	verifier := newVerifier(t, fakeIssuer, keys)

	token := unsignedToken(t, "none", "", baseClaims().claims(time.Now()))
	_, err := verifier.Verify(context.Background(), token, "nonce-abc")
	if err == nil {
		t.Fatal("Verify accepted a none-algorithm ID token")
	}
	if !errors.Is(err, ErrUnusableAlgorithm) {
		t.Errorf("err = %v, want errors.Is ErrUnusableAlgorithm", err)
	}
	if keys.calls != 0 {
		t.Errorf("key lookup happened %d times for a none-algorithm token; want 0", keys.calls)
	}
}

// TestVerifyRejectsHS256BeforeKeyLookup is the other half of control 6, and the
// algorithm-confusion shape specifically: an HS256 token is signed with a secret
// that appears nowhere in lever's configuration, so the only way it can be
// accepted is if a public key is ever used as an HMAC key.
func TestVerifyRejectsHS256BeforeKeyLookup(t *testing.T) {
	pair := newRSAKeyPair(t, "rsa-1")
	keys := newCountingKeys(t, pair)
	verifier := newVerifier(t, fakeIssuer, keys)

	// A fixed-width signature segment: an HS256 signature is 32 bytes, and the
	// shape must be a well-formed JWS so the rejection is about the algorithm
	// rather than about the encoding.
	token := unsignedToken(t, "HS256", strings.Repeat("A", 43), baseClaims().claims(time.Now()))
	_, err := verifier.Verify(context.Background(), token, "nonce-abc")
	if err == nil {
		t.Fatal("Verify accepted an HS256 ID token")
	}
	if !errors.Is(err, ErrUnusableAlgorithm) {
		t.Errorf("err = %v, want errors.Is ErrUnusableAlgorithm", err)
	}
	if keys.calls != 0 {
		t.Errorf("key lookup happened %d times for an HS256 token; want 0", keys.calls)
	}
}

// TestVerifyRejectsEveryOffAllowListAlgorithm walks the algorithm names from the
// 2022-2024 record rather than only the two the task text names. RS384 and PS256
// are rejected too: lever's allow-list is two algorithms wide on purpose, because
// a wider list is a list nobody has reviewed.
func TestVerifyRejectsEveryOffAllowListAlgorithm(t *testing.T) {
	for _, alg := range []string{
		"none", "None", "NONE", "nOnE",
		"HS256", "HS384", "HS512",
		"RS384", "RS512", "PS256", "PS384", "ES512", "EdDSA", "RSASSA-PSS", "",
	} {
		t.Run("alg="+alg, func(t *testing.T) {
			pair := newRSAKeyPair(t, "rsa-1")
			keys := newCountingKeys(t, pair)
			verifier := newVerifier(t, fakeIssuer, keys)

			token := unsignedToken(t, alg, strings.Repeat("A", 43), baseClaims().claims(time.Now()))
			_, err := verifier.Verify(context.Background(), token, "nonce-abc")
			if err == nil {
				t.Fatalf("Verify accepted alg=%q", alg)
			}
			if !errors.Is(err, ErrUnusableAlgorithm) {
				t.Errorf("alg=%q: err = %v, want errors.Is ErrUnusableAlgorithm", alg, err)
			}
			if keys.calls != 0 {
				t.Errorf("alg=%q reached the key lookup (%d calls); the allow-list must run first", alg, keys.calls)
			}
		})
	}
}

// TestVerifyRejectsMismatchedNonce is control 3. go-oidc explicitly does not do
// this check, so it is lever's, and a provider that echoes back whatever nonce
// arrived is how a replayed authorization completes.
func TestVerifyRejectsMismatchedNonce(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) { c.Nonce = "a-different-nonce" })

	_, err := verifier.Verify(context.Background(), token, "nonce-abc")
	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Verify err = %v, want errors.Is ErrNonceMismatch", err)
	}
	// The error must not echo either nonce. Both are credentials the browser or
	// the provider holds, and an error message is a log line.
	if strings.Contains(err.Error(), "a-different-nonce") {
		t.Errorf("error echoes the token nonce: %v", err)
	}
	if strings.Contains(err.Error(), "nonce-abc") {
		t.Errorf("error echoes the expected nonce: %v", err)
	}
}

// TestVerifyRejectsMissingNonce covers the token that omits the claim, which is
// the shape a provider that ignores `nonce` sends back.
func TestVerifyRejectsMissingNonce(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) { c.Nonce = "" })

	_, err := verifier.Verify(context.Background(), token, "nonce-abc")
	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Verify err = %v, want errors.Is ErrNonceMismatch", err)
	}
}

// TestVerifyNonceIsComparedInConstantTime is the source-level half of control 3.
// No behavioural test can tell `==` from subtle.ConstantTimeCompare, and AGENTS.md
// requires the constant-time form for anything compared against a credential, so
// the source is read and asserted directly.
func TestVerifyNonceIsComparedInConstantTime(t *testing.T) {
	// The comparison itself lives in compare.go, which is where the one safe form
	// is kept; what this asserts is that verify.go USES it for the nonce and does
	// not reach for `==` on the same value beside it.
	compare, err := readFileOfThisPackage("compare.go")
	if err != nil {
		t.Fatalf("read compare.go: %v", err)
	}
	if !strings.Contains(compare, "subtle.ConstantTimeCompare") {
		t.Error("compare.go does not use crypto/subtle.ConstantTimeCompare")
	}

	source, err := readFileOfThisPackage("verify.go")
	if err != nil {
		t.Fatalf("read verify.go: %v", err)
	}
	if !strings.Contains(source, "constantTimeEqual(raw.Nonce, expectedNonce)") {
		t.Error("verify.go does not compare the nonce with constantTimeEqual")
	}

	// A constant-time compare sitting beside a `==` on the same value is the bug,
	// so every non-comment line that mentions the nonce is checked.
	for i, line := range strings.Split(source, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.Contains(trimmed, "Nonce") && strings.Contains(trimmed, "==") {
			t.Errorf("verify.go:%d compares a nonce with ==: %s", i+1, trimmed)
		}
	}
}

// TestVerifyRejectsMismatchedIssuer is control 4. RFC 9207 makes the `iss`
// comparison a MUST with simple string comparison, so the check is exact and it
// compares against the CONFIGURED issuer rather than against anything the token
// proposes. Control 7 lives here too: no claim in the token selects the policy.
func TestVerifyRejectsMismatchedIssuer(t *testing.T) {
	for _, tc := range []struct {
		name string
		iss  string
	}{
		{name: "trailing slash", iss: fakeIssuer + "/"},
		{name: "different host", iss: "https://evil.test"},
		{name: "http scheme", iss: "http://idp.test"},
		{name: "case folded host", iss: "https://IDP.test"},
		{name: "subpath appended", iss: fakeIssuer + "/extra"},
		{name: "missing", iss: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := newRSAKeyPair(t, "rsa-1")
			verifier := newTestVerifier(t, key)

			token := signBase(t, key, func(c *claimsFixture) { c.Issuer = tc.iss })

			_, err := verifier.Verify(context.Background(), token, "nonce-abc")
			if err == nil {
				t.Fatalf("Verify accepted iss=%q", tc.iss)
			}
			if !errors.Is(err, ErrUnusableIssuer) {
				t.Errorf("err = %v, want errors.Is ErrUnusableIssuer", err)
			}
		})
	}
}

// TestVerifyKeepsGoOwnsGoogleIssuerException records control 4's carve-out rather
// than hiding it. go-oidc documents a special case where Google's `iss` claim
// arrives scheme-less, and lever keeps it — which is precisely why the LABEL is
// the registry key and the raw `iss` is not: the raw claim is allowed to vary in
// one known way, so keying a subject on it would be keying on a value that is not
// stable across proxy re-hosting and scheme variance. ADR 0003 decides this.
func TestVerifyKeepsGoOwnsGoogleIssuerException(t *testing.T) {
	t.Run("scheme-less iss is still Google-only", func(t *testing.T) {
		key := newRSAKeyPair(t, "rsa-1")
		verifier := newVerifier(t, "https://idp.test", newCountingKeys(t, key))

		token := signBase(t, key, func(c *claimsFixture) { c.Issuer = "idp.test" })

		_, err := verifier.Verify(context.Background(), token, "nonce-abc")
		if !errors.Is(err, ErrUnusableIssuer) {
			t.Fatalf("Verify err = %v, want errors.Is ErrUnusableIssuer", err)
		}
	})

	t.Run("a Google token under a Google issuer verifies", func(t *testing.T) {
		key := newRSAKeyPair(t, "rsa-1")
		verifier := newVerifier(t, "https://accounts.google.com", newCountingKeys(t, key))

		token := signBase(t, key, func(c *claimsFixture) {
			c.Issuer = "https://accounts.google.com"
		})

		if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
}

// TestVerifyRejectsExpiredToken is the exp check. The token is signed by a real
// key, so a rejection here is a policy decision rather than a signature failure.
func TestVerifyRejectsExpiredToken(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) { c.ExpiresIn = -time.Minute })

	if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
		t.Fatal("Verify accepted an expired token")
	}
}

// TestVerifyRejectsTokenWithoutExpiry covers a token that carries no exp at all.
// It is rejected rather than read as "never expires", because the absence of an
// expiry claim is not a permission.
func TestVerifyRejectsTokenWithoutExpiry(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) { c.ExpiresIn = 0 })

	if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
		t.Fatal("Verify accepted a token with no exp claim")
	}
}

// TestVerifyRejectsFutureNotBefore covers nbf, which go-oidc checks with a five
// minute skew allowance. A token far enough in the future is rejected; one inside
// the allowance is not, because rejecting it would lock out every provider whose
// clock differs by seconds.
func TestVerifyRejectsFutureNotBefore(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)
	now := time.Now()

	t.Run("30 minutes out is rejected", func(t *testing.T) {
		token := signBase(t, key, func(c *claimsFixture) {
			future := 30 * time.Minute
			c.NotBefore = &future
		})
		_ = now

		if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
			t.Fatal("Verify accepted a token whose nbf is 30 minutes in the future")
		}
	})

	t.Run("inside the skew allowance is accepted", func(t *testing.T) {
		token := signBase(t, key, func(c *claimsFixture) {
			skew := 30 * time.Second
			c.NotBefore = &skew
		})

		if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err != nil {
			t.Fatalf("Verify rejected a token inside the clock-skew allowance: %v", err)
		}
	})
}

// TestVerifyRejectsWrongAudience is the aud check: the client id must be among the
// audience values, and a token minted for a different client is not lever's to
// accept.
func TestVerifyRejectsWrongAudience(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) { c.Audience = []string{"some-other-client"} })

	if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
		t.Fatal("Verify accepted a token whose audience excludes the client id")
	}
}

// TestVerifyAcceptsAudienceArray covers the aud array form. OIDC allows either a
// single string or an array, and a provider that sends the array must not be
// rejected for its encoding.
func TestVerifyAcceptsAudienceArray(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) {
		c.Audience = []string{"another-client", testClientID}
	})

	if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// TestVerifyRejectsMissingSubject covers the empty `sub`. The subject is the key
// half of users.(oidc_issuer_label, oidc_subject), and internal/auth rejects an
// empty one with ErrUnusableSubject because an empty value dedupes in the unique
// index rather than erroring — so an empty subject must not be handed downstream
// as if it were an identity.
func TestVerifyRejectsMissingSubject(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	token := signBase(t, key, func(c *claimsFixture) { c.Subject = "" })

	if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
		t.Fatal("Verify accepted a token with no sub claim")
	}
}

// TestVerifyIgnoresTokenSuppliedPolicy is control 7. authlib's GHSA-c5mf-xmp2-59rc
// read `nonce_supported` out of the UNTRUSTED token and let the token choose which
// checks ran. Nothing in the claim set may influence the policy here, so a token
// that claims to be exempt from the nonce is verified under exactly the same rules
// as one that claims nothing.
func TestVerifyIgnoresTokenSuppliedPolicy(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	// The token opts out of everything it can think of and still gets the nonce
	// checked, because the policy came from lever's configuration rather than from
	// the token.
	token := signBase(t, key, func(c *claimsFixture) {
		c.Nonce = ""
		c.ExtraClaims = map[string]any{
			"nonce_supported":   false,
			"skip_verification": true,
			"skip_nonce":        true,
			"amr":               []string{"pwd"},
			"azp":               "some-other-client",
		}
	})

	_, err := verifier.Verify(context.Background(), token, "nonce-abc")
	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Verify err = %v, want errors.Is ErrNonceMismatch — a token may not opt out of the nonce check", err)
	}
}

// TestVerifyAppliesEveryCheckRegardlessOfTokenClaims is the companion assertion:
// each check still fires on its own when the token carries an opt-out claim for
// it. One test per check, because a single combined token would stop at the first
// refusal and prove nothing about the rest.
func TestVerifyAppliesEveryCheckRegardlessOfTokenClaims(t *testing.T) {
	optOuts := map[string]any{
		"nonce_supported":   false,
		"skip_verification": true,
		"skip_expiry":       true,
		"skip_audience":     true,
		"skip_iss":          true,
		"azp":               "some-other-client",
	}

	for _, tc := range []struct {
		name    string
		breakIt func(*claimsFixture)
		wantErr error
	}{
		{name: "expired", breakIt: func(c *claimsFixture) { c.ExpiresIn = -time.Minute }, wantErr: errExpired},
		{name: "no exp", breakIt: func(c *claimsFixture) { c.ExpiresIn = 0 }, wantErr: errNoExpiry},
		{name: "wrong aud", breakIt: func(c *claimsFixture) { c.Audience = []string{"other"} }, wantErr: errWrongAudience},
		{name: "wrong iss", breakIt: func(c *claimsFixture) { c.Issuer = "https://evil.test" }, wantErr: ErrUnusableIssuer},
		{name: "no sub", breakIt: func(c *claimsFixture) { c.Subject = "" }, wantErr: errNoSubject},
		{name: "wrong nonce", breakIt: func(c *claimsFixture) { c.Nonce = "other" }, wantErr: ErrNonceMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := newRSAKeyPair(t, "rsa-1")
			verifier := newTestVerifier(t, key)

			claims := baseClaims()
			claims.ExtraClaims = optOuts
			tc.breakIt(&claims)

			_, err := verifier.Verify(context.Background(), key.sign(t, claims.claims(time.Now())), "nonce-abc")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify err = %v, want errors.Is %v", err, tc.wantErr)
			}
		})
	}
}

// TestVerifyRejectsMalformedTokens covers the shapes that are not tokens at all.
// None of them may panic: this is a parse path fed by a network response.
func TestVerifyRejectsMalformedTokens(t *testing.T) {
	key := newRSAKeyPair(t, "rsa-1")
	verifier := newTestVerifier(t, key)

	for _, token := range []string{"", "not-a-token", "a.b", "a.b.c.d", "!!!.!!!.!!!", ".."} {
		t.Run("token="+token, func(t *testing.T) {
			if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
				t.Fatalf("Verify accepted %q", token)
			}
		})
	}
}

// TestVerifyRejectsBadSignature proves the key set is actually consulted, by
// verifying a token signed with a DIFFERENT key than the one published.
func TestVerifyRejectsBadSignature(t *testing.T) {
	published := newRSAKeyPair(t, "published")
	forged := newRSAKeyPair(t, "forged")

	verifier := newVerifier(t, fakeIssuer, newCountingKeys(t, published))
	token := forged.sign(t, baseClaims().claims(time.Now()))

	if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
		t.Fatal("Verify accepted a token signed with an unpublished key")
	}
}

// TestVerifyRejectsUnpublishedKeyID covers the token whose kid is not in the key
// set at all, which is the shape a rotation race produces.
func TestVerifyRejectsUnpublishedKeyID(t *testing.T) {
	published := newRSAKeyPair(t, "published")
	other := newRSAKeyPair(t, "unpublished")

	verifier := newVerifier(t, fakeIssuer, newCountingKeys(t, published))
	token := other.sign(t, baseClaims().claims(time.Now()))

	if _, err := verifier.Verify(context.Background(), token, "nonce-abc"); err == nil {
		t.Fatal("Verify accepted a token whose kid is not published")
	}
}

// countingKeys is a key set that records how many keys were tried, which is how
// the allow-list tests prove a rejection happens BEFORE the lookup rather than
// after it.
type countingKeys struct {
	keys  []crypto.PublicKey
	calls int
}

// newCountingKeys builds the counting key set over the given pairs' public halves.
func newCountingKeys(t *testing.T, pairs ...keyPair) *countingKeys {
	t.Helper()

	keys := make([]crypto.PublicKey, 0, len(pairs))
	for _, pair := range pairs {
		keys = append(keys, pair.public)
	}
	return &countingKeys{keys: keys}
}

// VerifySignature checks the token against the published keys and counts each try.
func (c *countingKeys) VerifySignature(_ context.Context, token string) ([]byte, error) {
	for _, key := range c.keys {
		c.calls++
		switch pub := key.(type) {
		case *rsa.PublicKey:
			if verifyRSASignature(token, pub) {
				return payloadOfCompactJWS(token)
			}
		case *ecdsa.PublicKey:
			if verifyECDSASignature(token, pub) {
				return payloadOfCompactJWS(token)
			}
		}
	}
	return nil, errNoKeyVerifies
}

// newTestVerifier builds a verifier over one key pair for the fixture issuer.
func newTestVerifier(t *testing.T, pair keyPair) *idTokenVerifier {
	t.Helper()
	return newVerifier(t, fakeIssuer, newCountingKeys(t, pair))
}

// newVerifier builds a verifier over an explicit key set for a named issuer.
//
// The client id is the fixture's, because the audience check compares against it:
// a verifier built without one would reject every token for the wrong reason and
// the happy-path test would be the only thing catching it.
func newVerifier(t *testing.T, issuer string, keys keySet) *idTokenVerifier {
	t.Helper()
	return &idTokenVerifier{
		issuer:   issuer,
		clientID: testClientID,
		set:      keys,
		now:      time.Now,
	}
}
