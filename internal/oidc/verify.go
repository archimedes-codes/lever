// ID-token verification: the algorithm allow-list, the exact `iss` match, the
// nonce, the audience, the expiry, and the JWKS key set the signature is checked
// against.
//
// The 2022-2024 CVE record for this corner of the ecosystem is almost entirely
// validation policy rather than cryptography — golang-jwt CVE-2024-51744,
// node-jsonwebtoken CVE-2022-23540, authlib CVE-2024-37568, jwt-go CVE-2020-26160 —
// and it is silent when it goes wrong: a token that should have been refused is
// simply accepted, and nothing logs. So the policy is stated once, at the top of
// this file, and every check below it is a refusal rather than a default.
//
// go-oidc is NOT the verifier here, deliberately. Its own
// RemoteKeySet.VerifySignature doc says the caller "MUST NOT call this method
// directly" because it skips the alg check, its IDTokenVerifier's algorithm
// allow-list defaults to whatever the provider advertises, and it does not do
// the nonce at all. Delegating verification would also make the counting-key-set
// proof in verify_test.go impossible: the allow-list must run BEFORE any key
// lookup, and a library that fetches keys from inside its own Verify cannot be
// observed running the check first. So the signature check, the JWKS fetch and
// every claim check below are lever's, and the allow-list is applied to the
// published KEYS as well as to the token, so a key that declares HS256 can never
// be reached.

package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// allowedAlgorithms is lever's signing-algorithm allow-list, and it is two wide on
// purpose.
//
// RS256 and ES256 are the two the OIDC conformance profile names and the two every
// IdP lever targets. Everything else is refused: `none` because an unsigned token
// is an unsigned assertion, HS* because a public key used as an HMAC key is the
// algorithm-confusion bug, and the wider RSA/ECDSA/EdDSA families because a wider
// list is a list nobody has reviewed. Adding an algorithm is a decision, not a
// configuration change.
var allowedAlgorithms = map[string]bool{
	"RS256": true,
	"ES256": true,
}

// issuerGoogleAccounts and issuerGoogleAccountsNoScheme are go-oidc's documented
// Google special case: Google has been known to return the scheme-less form of its
// own issuer in the `iss` claim.
//
// lever keeps the carve-out, and it is the reason the LABEL is the registry key and
// the raw `iss` is not (ADR 0003). The raw claim is allowed to vary in one known
// way, so a subject keyed on it would be keyed on a value that moves — across proxy
// re-hosting, trailing-slash drift and this.
const (
	issuerGoogleAccounts         = "https://accounts.google.com"
	issuerGoogleAccountsNoScheme = "accounts.google.com"
)

// nbfLeeway is the clock-skew allowance for the `nbf` claim. It matches go-oidc's
// own five minutes, which is what the major providers' libraries use; rejecting a
// token for a few seconds of skew would lock out every provider whose clock is
// slightly off.
const nbfLeeway = 5 * time.Minute

// keySet is the signature-checking seam, declared in the consuming package for the
// reason internal/auth declares PairingStore and TokenVerifier there: a test can
// stand up a counting key set, and *remoteKeySet satisfies it with no import in
// either direction.
type keySet interface {
	// VerifySignature returns the token's payload if a published key verifies it.
	VerifySignature(ctx context.Context, token string) ([]byte, error)
}

// idTokenVerifier is lever's ID-token verifier: the allow-list, the key set, and
// the claims.
type idTokenVerifier struct {
	// issuer is the CONFIGURED issuer, the value the exact match compares against.
	issuer string
	// clientID is the audience the token must carry.
	clientID string
	// set checks the signature.
	set keySet
	// client is the HTTP client the JWKS fetch goes through.
	client *http.Client
	// now is the clock the expiry checks read.
	now func() time.Time
}

// claims is the verified subset of an ID token lever acts on.
type claims struct {
	// Subject is the `sub` claim, verbatim.
	Subject string
	// Issuer is the raw `iss` claim, for audit only. Never a key.
	Issuer string
	// Nonce is the `nonce` claim that was compared, so a caller can log that a
	// check happened without logging its value.
	Nonce string
	// Email is the `email` claim, or nil when the provider sent none.
	//
	// IT IS A POINTER AND THE NIL IS THE FACT, not a missing value: OIDC Core
	// §5.1 makes `email` optional and under `scope=openid` alone no major provider
	// sends it, so "the provider sent no claim" and "an address that is the empty
	// string" are two different statements and users.email's NULL is the first.
	// Collapsing nil into a pointer to "" would write the second one.
	//
	// Nothing here bounds its length. The 320-byte cap lives in
	// auth.UserService.Provision, because this package is the CLAIM boundary and
	// the bound is the writer's policy rather than the parser's.
	Email *string
	// EmailVerified is the `email_verified` claim normalised to a bool, and false
	// covers both "the claim was false" and "the claim was absent".
	//
	// It is decoded by stringAsBool rather than by a plain bool, and that is a
	// measured choice rather than a defensive one: a bool-typed field turns a
	// provider that sends the STRING "true" into a 401 for every login from it.
	// The two-state collapse is deliberate — a delivery gate needs one answer to
	// "is this address verified", and "not asserted" and "asserted false" are the
	// same answer to that question.
	EmailVerified bool
}

// newIDTokenVerifier builds the verifier for one provider.
//
// It takes no context, and that is a fact about this function rather than an
// oversight to be silenced: building a verifier performs NO I/O. Discovery already
// happened — newFlow fetched the metadata document and passed it in as metadata —
// and the JWKS key set it hands the verifier is deliberately lazy, fetching on the
// first verification rather than at construction, because a boot must not depend on
// a remote party answering. So there is nothing here for a context to bound, and
// the one it used to take was dropped rather than threaded through a function that
// could not use it.
//
// If a future change makes construction fetch — a key-set warm-up, say — the context
// comes back WITH that fetch, and this comment comes with it.
func newIDTokenVerifier(issuer, clientID string, metadata *providerMetadata, client *http.Client) (*idTokenVerifier, error) {
	if issuer == "" || clientID == "" {
		return nil, fmt.Errorf("oidc: verifier: %w", ErrNotConfigured)
	}
	if metadata.JWKSURI == "" {
		return nil, fmt.Errorf("oidc: verifier for %s: discovery advertised no jwks_uri", issuer)
	}
	if client == nil {
		client = http.DefaultClient
	}

	return &idTokenVerifier{
		issuer:   issuer,
		clientID: clientID,
		set:      newRemoteKeySet(metadata.JWKSURI, client),
		client:   client,
		now:      timeNow,
	}, nil
}

// Verify checks one raw ID token and returns the claims lever acts on.
//
// The order is the control. The algorithm is read and checked FIRST, before any
// key is looked up, because a key lookup against a disallowed algorithm is the
// algorithm-confusion shape and because the failure mode of a wrong order is
// silent. Only then is the signature checked, and only then the claims.
//
// expectedNonce is the nonce the flow minted. It is compared in constant time,
// which go-oidc explicitly does not do.
func (v *idTokenVerifier) Verify(ctx context.Context, rawToken, expectedNonce string) (claims, error) {
	header, err := decodeJWSHeader(rawToken)
	if err != nil {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", err)
	}

	// Control 6, and the reason this check is first: every CVE in the record was a
	// validation-policy bug whose failure was silent, and a key lookup that
	// happens before this check is the lookup that turns a public key into an HMAC
	// key.
	alg, _ := header["alg"].(string)
	if !allowedAlgorithms[alg] {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", ErrUnusableAlgorithm)
	}

	payload, err := v.set.VerifySignature(ctx, rawToken)
	if err != nil {
		return claims{}, fmt.Errorf("oidc: verify id token signature: %w", err)
	}

	var raw struct {
		Issuer    string   `json:"iss"`
		Subject   string   `json:"sub"`
		Nonce     string   `json:"nonce"`
		Audience  audience `json:"aud"`
		ExpiresAt *int64   `json:"exp"`
		NotBefore *int64   `json:"nbf"`
		// Email and EmailVerified are the two claims the notifications card reads.
		//
		// BOTH ARE POINTERS, AND FOR TWO DIFFERENT REASONS THAT HAPPEN TO LOOK THE
		// SAME. Email is a *string so an absent claim is nil rather than "", which
		// is the difference between "the provider sent none" and "an empty address"
		// (see claims.Email). EmailVerified is a *stringAsBool so an absent or null
		// claim never reaches the METHOD at all: encoding/json sets a pointer field
		// to nil for a null and does not call UnmarshalJSON, so the field stays nil
		// and no verification error is produced. The method's own refusals — the
		// number 1, the string "yes" — are the other half and are tested separately
		// in verify_email_test.go for exactly that reason.
		Email         *string       `json:"email"`
		EmailVerified *stringAsBool `json:"email_verified"`
	}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", err)
	}

	// Control 4: exact string comparison against the CONFIGURED issuer, which is
	// what RFC 9207 requires. No claim in the token selects this policy.
	if !v.issuerAccepted(raw.Issuer) {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", ErrUnusableIssuer)
	}

	// The audience must contain lever's client id. A token minted for another
	// client is not lever's to accept.
	if !containsString(raw.Audience, v.clientID) {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", errWrongAudience)
	}

	// An absent exp is not a permission to live forever.
	if raw.ExpiresAt == nil {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", errNoExpiry)
	}
	now := v.now()
	if now.After(time.Unix(*raw.ExpiresAt, 0)) {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", errExpired)
	}
	if raw.NotBefore != nil && now.Add(nbfLeeway).Before(time.Unix(*raw.NotBefore, 0)) {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", errNotYetValid)
	}

	// The subject is the key half of users.(oidc_issuer_label, oidc_subject), and
	// internal/auth rejects an empty one because an empty value dedupes in the
	// unique index rather than erroring.
	if strings.TrimSpace(raw.Subject) == "" {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", errNoSubject)
	}

	// Control 3: the nonce, in constant time. go-oidc's doc says it does not do
	// this, so it is lever's, and AGENTS.md requires the constant-time form for
	// anything compared against a credential.
	if !constantTimeEqual(raw.Nonce, expectedNonce) {
		return claims{}, fmt.Errorf("oidc: verify id token: %w", ErrNonceMismatch)
	}

	// The `email_verified` claim is normalised HERE, once, at the claim boundary —
	// never in SQL and never in a handler. A nil pointer means the provider made no
	// claim, which is the same answer as a false one to the only question the
	// delivery gate asks.
	verified := raw.EmailVerified != nil && bool(*raw.EmailVerified)

	return claims{
		Subject:       raw.Subject,
		Issuer:        raw.Issuer,
		Nonce:         raw.Nonce,
		Email:         raw.Email,
		EmailVerified: verified,
	}, nil
}

// issuerAccepted reports whether a token's `iss` is the configured issuer.
//
// The comparison is exact string equality. The one carve-out is go-oidc's
// documented Google scheme variance, and it is Google-only and scheme-only: a
// scheme-less issuer for any other provider is still a mismatch.
func (v *idTokenVerifier) issuerAccepted(got string) bool {
	if got == v.issuer {
		return true
	}
	return v.issuer == issuerGoogleAccounts && got == issuerGoogleAccountsNoScheme
}
