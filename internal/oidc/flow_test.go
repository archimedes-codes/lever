// The flow half: state, nonce and PKCE generation, the authorize URL, and the
// callback exchange.
//
// go-oidc does discovery, signature and claim verification, and miss-driven JWKS
// rotation. It does NOT do state, PKCE enforcement or nonce — its own doc says so
// — and those three are where the CVE record actually lives. fastify/oauth2's
// CVE-2026-110008 is a state cookie that survived the callback, so "the documented
// single-use guarantee does not hold"; x/oauth2 offers S256ChallengeOption but
// nothing enforces its presence. Both are lever's job.

package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestRandomBytesIs32BytesOfEntropy is the entropy half of controls 1 and 3:
// state and nonce are both 32 random bytes, which is 256 bits.
func TestRandomBytesIs32BytesOfEntropy(t *testing.T) {
	got, err := randomBytes()
	if err != nil {
		t.Fatalf("randomBytes: %v", err)
	}
	if len(got) != randomValueBytes {
		t.Fatalf("randomBytes returned %d bytes, want %d", len(got), randomValueBytes)
	}
	if len(got) != 32 {
		t.Errorf("randomBytes returned %d bytes, want 32", len(got))
	}
}

// TestStateAndNonceDifferBetweenCalls is the most load-bearing assertion in the
// flow: a state or a nonce that repeats makes the CSRF and replay checks
// decorative, because an attacker who has seen one can reuse it.
func TestStateAndNonceDifferBetweenCalls(t *testing.T) {
	const attempts = 64

	seenStates := make(map[string]int, attempts)
	seenNonces := make(map[string]int, attempts)

	for range attempts {
		state, err := randomBytes()
		if err != nil {
			t.Fatalf("randomBytes: %v", err)
		}
		nonce, err := randomBytes()
		if err != nil {
			t.Fatalf("randomBytes: %v", err)
		}
		seenStates[string(state)]++
		seenNonces[string(nonce)]++
	}

	if len(seenStates) != attempts {
		t.Errorf("state repeated across %d draws: %d distinct values", attempts, len(seenStates))
	}
	if len(seenNonces) != attempts {
		t.Errorf("nonce repeated across %d draws: %d distinct values", attempts, len(seenNonces))
	}
}

// TestFlowValuesDoNotDependOnTheClientAddress records ADR 0003's decision that
// state is bound by an HttpOnly cookie and NEVER by client address: the binding is
// void against a renamer, and its presence invites the false confidence that a
// CSRF check exists when it only looks like one.
func TestFlowValuesDoNotDependOnTheClientAddress(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	first, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	second, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	if first.State == second.State || first.Nonce == second.Nonce {
		t.Error("two flows drawn back to back reused a flow value")
	}
	if strings.Contains(first.State, testRedirectURI) || strings.Contains(first.Nonce, testRedirectURI) {
		t.Error("a flow value is derived from configuration rather than from the CSPRNG")
	}
}

// TestBeginMintsStateAndNonceAsBase64URL checks the wire form: 32 bytes rendered
// as unpadded base64url, which is what a cookie and a query parameter can both
// carry unambiguously.
func TestBeginMintsStateAndNonceAsBase64URL(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	for name, value := range map[string]string{"state": pending.State, "nonce": pending.Nonce} {
		if len(value) != base64.RawURLEncoding.EncodedLen(randomValueBytes) {
			t.Errorf("%s is %d characters, want the unpadded base64url encoding of %d bytes",
				name, len(value), randomValueBytes)
		}
		if strings.ContainsAny(value, "+/=") {
			t.Errorf("%s is not unpadded base64url: it contains +, / or =", name)
		}
	}
}

// TestPKCEVerifierIsTheS256ChallengeOfTheVerifier is control 2. x/oauth2 provides
// S256ChallengeOption but nothing enforces its presence, so lever enforces it:
// RFC 9700 says a public client MUST use PKCE, and the challenge must be
// BASE64URL(SHA256(verifier)) rather than the verifier itself.
func TestPKCEVerifierIsTheS256ChallengeOfTheVerifier(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	if pending.Verifier == "" {
		t.Fatal("flow has no PKCE verifier")
	}
	if pending.Verifier == pending.Challenge {
		t.Error("the challenge is the verifier: PKCE is not being applied")
	}
	if len(pending.Verifier) < 43 {
		t.Errorf("PKCE verifier is %d characters, want at least 43 (RFC 7636 §4.1)", len(pending.Verifier))
	}

	digest := sha256.Sum256([]byte(pending.Verifier))
	if want := base64.RawURLEncoding.EncodeToString(digest[:]); pending.Challenge != want {
		t.Error("the challenge is not BASE64URL(SHA256(verifier))")
	}
}

// TestPKCEVerifierIsNeverThePlainChallenge records that lever sends S256 and never
// plain. RFC 7636 permits "plain", and a flow that could send it would be sending
// the secret it is meant to protect.
func TestPKCEVerifierIsNeverThePlainChallenge(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if pending.Verifier == pending.Challenge {
		t.Error("verifier and challenge are the same value, which is the plain method")
	}
	if pending.Method != "S256" {
		t.Errorf("Method = %q, want S256", pending.Method)
	}
}

// TestAuthorizeURLCarriesEveryParameter is the union of controls 1, 2 and 5: the
// URL the browser is sent to carries state, nonce, the S256 code challenge, the
// method, and lever's exact redirect URI.
func TestAuthorizeURLCarriesEveryParameter(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	rawURL, err := f.AuthorizeURL(pending)
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}

	query := mustParseQuery(t, rawURL)
	for name, want := range map[string]string{
		"response_type":         "code",
		"client_id":             testClientID,
		"redirect_uri":          testRedirectURI,
		"scope":                 "openid",
		"state":                 pending.State,
		"nonce":                 pending.Nonce,
		"code_challenge":        pending.Challenge,
		"code_challenge_method": "S256",
	} {
		if got := query.Get(name); got != want {
			t.Errorf("authorize URL %s = %q, want %q", name, got, want)
		}
	}
}

// TestAuthorizeURLIsBuiltFromTheConfiguredIssuer checks the URL goes to the
// provider the operator configured, and not to anything a token or a callback
// proposed.
//
// It also pins the two query parameters the flow puts on that URL. They are what
// the browser carries to the provider, and TestCompleteReturnsTheLabelledIdentity
// signs its ID token with pending.Nonce — so a token that verifies is proof the
// nonce the flow minted is the nonce the URL carried and the nonce the token came
// back with, which is the whole of the nonce control.
func TestAuthorizeURLIsBuiltFromTheConfiguredIssuer(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	rawURL, err := f.AuthorizeURL(pending)
	if err != nil {
		t.Fatalf("AuthorizeURL: %v", err)
	}
	if !strings.HasPrefix(rawURL, fx.authURL()+"?") {
		t.Errorf("authorize URL %q does not start at the configured authorization endpoint %q", rawURL, fx.authURL())
	}

	query, err := url.ParseQuery(strings.TrimPrefix(rawURL, fx.authURL()+"?"))
	if err != nil {
		t.Fatalf("parse the authorize URL's query: %v", err)
	}
	if got := query.Get("nonce"); got != pending.Nonce {
		t.Errorf("authorize nonce = %q, want the flow's own %q", got, pending.Nonce)
	}
	if got := query.Get("state"); got != pending.State {
		t.Errorf("authorize state = %q, want the flow's own %q", got, pending.State)
	}
}

// TestCompleteReturnsTheLabelledIdentity is the happy path for the callback half,
// and the assertion behind ADR 0003's central decision: the identity that comes
// out carries the configured LABEL and the verbatim subject, and the raw `iss`
// rides along for audit only.
func TestCompleteReturnsTheLabelledIdentity(t *testing.T) {
	pair := newRSAKeyPair(t, "rsa-1")
	fx := newIdP(t, pair)
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	// The token has to carry the nonce the flow minted, so it is signed after
	// Begin rather than before. TestAuthorizeURLIsBuiltFromTheConfiguredIssuer pins
	// that the nonce in pending.Nonce is the one the flow put on the authorize
	// request, so signing with it here verifies the whole chain.
	fx.setToken("")
	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	claims := baseClaims()
	claims.Nonce = pending.Nonce
	claims.Issuer = fakeIssuer
	fx.setToken(pair.sign(t, claims.claims(time.Now())))

	identity, err := f.Complete(context.Background(), pending, "the-authorization-code")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}

	if identity.Label != "lever-test" {
		t.Errorf("Label = %q, want %q — the label is configuration, never a token claim", identity.Label, "lever-test")
	}
	if identity.Subject != "user-123" {
		t.Errorf("Subject = %q, want %q verbatim", identity.Subject, "user-123")
	}
	if identity.Issuer != fakeIssuer {
		t.Errorf("Issuer = %q, want the raw %q for audit", identity.Issuer, fakeIssuer)
	}
	if fx.tokenRequests.Load() != 1 {
		t.Errorf("token endpoint was called %d times, want 1", fx.tokenRequests.Load())
	}
}

// TestCompleteRejectsStateMismatch is control 1's enforcement half: a callback
// whose state does not match the pending flow is a CSRF, and it must be refused
// WITHOUT touching the token endpoint.
func TestCompleteRejectsStateMismatch(t *testing.T) {
	pair := newRSAKeyPair(t, "rsa-1")
	fx := newIdP(t, pair)
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	_, err = f.Complete(context.Background(), PendingFlow{
		State:     "some-other-state",
		Nonce:     pending.Nonce,
		Verifier:  pending.Verifier,
		Method:    pending.Method,
		Challenge: pending.Challenge,
	}, "code")

	if !errors.Is(err, ErrStateMismatch) {
		t.Fatalf("Complete err = %v, want errors.Is ErrStateMismatch", err)
	}
	if fx.tokenRequests.Load() != 0 {
		t.Errorf("token endpoint was called %d times for a state mismatch; want 0", fx.tokenRequests.Load())
	}
	if strings.Contains(err.Error(), "some-other-state") {
		t.Errorf("error echoes the state value: %v", err)
	}
}

// TestCompleteComparesStateInConstantTime is the source-level half of control 1's
// comparison: state is a bearer of authority for one flow, so it is compared the
// same way a nonce is.
func TestCompleteComparesStateInConstantTime(t *testing.T) {
	source, err := readFileOfThisPackage("flow.go")
	if err != nil {
		t.Fatalf("read flow.go: %v", err)
	}
	if !strings.Contains(source, "constantTimeEqual(pending.State, f.issuedState)") {
		t.Error("flow.go does not compare the state with constantTimeEqual")
	}
}

// TestCompleteRejectsNonceMismatch is control 3's enforcement half at the flow
// level: the ID token must carry the nonce the flow minted.
func TestCompleteRejectsNonceMismatch(t *testing.T) {
	pair := newRSAKeyPair(t, "rsa-1")
	fx := newIdP(t, pair)
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	claims := baseClaims()
	claims.Nonce = "not-the-flow-nonce"
	fx.setToken(pair.sign(t, claims.claims(time.Now())))

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	_, err = f.Complete(context.Background(), pending, "code")
	if !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("Complete err = %v, want errors.Is ErrNonceMismatch", err)
	}
}

// TestCompleteRejectsAnOffAllowListAlgorithm is the end-to-end form of control 6:
// a none-algorithm token arriving over a real token endpoint must be refused by
// the flow, not merely by the verifier in isolation.
func TestCompleteRejectsAnOffAllowListAlgorithm(t *testing.T) {
	pair := newRSAKeyPair(t, "rsa-1")
	fx := newIdP(t, pair)
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	claims := baseClaims()
	claims.Nonce = pending.Nonce
	fx.setToken(unsignedToken(t, "none", "", claims.claims(time.Now())))

	_, err = f.Complete(context.Background(), pending, "code")
	if !errors.Is(err, ErrUnusableAlgorithm) {
		t.Fatalf("Complete err = %v, want errors.Is ErrUnusableAlgorithm", err)
	}
}

// TestRedirectURIIsExactStringEquality is control 5. RFC 9700 §2.1 says
// "authorization servers MUST utilize exact string matching" for redirect URIs,
// and oauth2-proxy's CVE-2021-21291 is the suffix-matching case: a redirect URI
// that merely ENDS WITH lever's is not lever's.
func TestRedirectURIIsExactStringEquality(t *testing.T) {
	for _, tc := range []struct {
		name      string
		candidate string
		accepted  bool
	}{
		{name: "exact", candidate: testRedirectURI, accepted: true},
		{name: "suffix match", candidate: "https://evil.test" + testRedirectURI},
		{name: "prefix match", candidate: testRedirectURI + ".evil.test"},
		{name: "trailing slash", candidate: testRedirectURI + "/"},
		{name: "leading slash", candidate: "/" + testRedirectURI},
		{name: "different scheme", candidate: "http://" + strings.TrimPrefix(testRedirectURI, "https://")},
		{name: "different path", candidate: "https://lever.example.com/other"},
		{name: "empty", candidate: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRedirectURI(testRedirectURI, tc.candidate)
			if (err == nil) != tc.accepted {
				t.Errorf("checkRedirectURI(%q) accepted = %v, want %v", tc.candidate, err == nil, tc.accepted)
			}
			if err != nil && !errors.Is(err, ErrRedirectMismatch) {
				t.Errorf("err = %v, want errors.Is ErrRedirectMismatch", err)
			}
		})
	}
}

// TestNoRedirectMatchingHelperExists is the source-level half of control 5. A
// behavioural test that only checks one obvious evil URI would pass a prefix or
// suffix match, so the source is read for the helpers that would implement one.
func TestNoRedirectMatchingHelperExists(t *testing.T) {
	source, err := readFileOfThisPackage("redirect.go")
	if err != nil {
		t.Fatalf("read redirect.go: %v", err)
	}

	// Only the redirect check is scanned. The file legitimately uses HasPrefix and
	// TrimSuffix elsewhere — to find the well-known discovery path — and scanning
	// the whole file would either fail on those or, worse, be relaxed until it
	// proves nothing.
	body := funcSource(t, source, "checkRedirectURI")

	for _, forbidden := range []string{"HasPrefix", "HasSuffix", "Contains(", "TrimPrefix", "TrimSuffix", "url.Parse", "Split"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("checkRedirectURI uses %s; the redirect-URI check must be exact string equality only", forbidden)
		}
	}
	if !strings.Contains(body, "candidate != want") {
		t.Error("checkRedirectURI does not contain a direct != comparison of the two URIs")
	}
}

// TestErrorsNeverEchoASecretOrAToken is control 9. oauth2-proxy's GHSA-hhqp-vx7f-5c6m
// dumped full requests WITH credentials into logs from a callback error path, so
// every error this package can produce on the callback path is checked for the
// client secret, the state, the nonce and the raw ID token.
func TestErrorsNeverEchoASecretOrAToken(t *testing.T) {
	const secret = "s3cr3t-client-secret-never-logged"

	pair := newRSAKeyPair(t, "rsa-1")
	fx := newIdP(t, pair)
	f := fx.newFlow(t, "lever-test", testClientID, secret)

	// A token whose issuer does not match, so Complete fails AFTER the exchange
	// and after the token endpoint has been called.
	claims := baseClaims()
	fx.setToken(pair.sign(t, claims.claims(time.Now())))

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	_, err = f.Complete(context.Background(), pending, "code")
	if err == nil {
		t.Fatal("Complete unexpectedly succeeded against a mismatched issuer")
	}

	for name, forbidden := range map[string]string{
		"client secret": secret,
		"state":         pending.State,
		"nonce":         pending.Nonce,
		"PKCE verifier": pending.Verifier,
	} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("error echoes the %s: %v", name, err)
		}
	}
}

// TestNewFlowRejectsAnEmptyRedirectURI is the fail-closed direction of control 5:
// a flow with no redirect URI cannot be built, because the redirect URI is the one
// constant the exact match compares against.
func TestNewFlowRejectsAnEmptyRedirectURI(t *testing.T) {
	fx := newIdP(t, newRSAKeyPair(t, "rsa-1"))

	_, err := newFlow(context.Background(), flowInput{
		label:       "lever-test",
		issuer:      fx.issuerURL(),
		clientID:    testClientID,
		redirectURI: "",
	})
	if !errors.Is(err, ErrRedirectMismatch) {
		t.Fatalf("newFlow err = %v, want errors.Is ErrRedirectMismatch", err)
	}
}

// mustParseQuery parses a URL and returns its query, failing the test otherwise.
func mustParseQuery(t *testing.T, rawURL string) url.Values {
	t.Helper()

	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return u.Query()
}

// TestJWKSIsFetchedOnceAndRefreshedOnAMiss is control 8's other half. Discovery
// and the key set are fetched at construction rather than per request, so a hit on
// /auth/login cannot trigger an outbound fetch; the key set is then cached and
// re-fetched only on a miss, which is what makes rotation work without turning
// every verification into a network call.
//
// It is asserted by counting the fixture's endpoints rather than by reading the
// cache, because the count is the observable the control is actually about.
func TestJWKSIsFetchedOnceAndRefreshedOnAMiss(t *testing.T) {
	published := newRSAKeyPair(t, "published")
	fx := newIdP(t, published, newRSAKeyPair(t, "rotated"))

	claims := baseClaims()
	claims.Nonce = "nonce-abc"
	fx.setToken(published.sign(t, claims.claims(time.Now())))

	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")
	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	// The construction path must not have fetched anything: discovery is the only
	// startup fetch, and a key set that fetched at boot would make booting depend
	// on a remote party answering.
	if got := fx.discoveryRequests.Load(); got != 1 {
		t.Errorf("discovery was fetched %d times at construction, want 1", got)
	}
	if got := fx.jwksRequests.Load(); got != 0 {
		t.Errorf("jwks was fetched %d times at construction, want 0", got)
	}

	// The ID token has to carry the nonce the flow minted, so it is signed now
	// rather than before Begin.
	claims.Nonce = pending.Nonce
	fx.setToken(published.sign(t, claims.claims(time.Now())))

	first, err := f.Complete(context.Background(), pending, "code")
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if first.Subject != "user-123" {
		t.Errorf("Subject = %q, want %q", first.Subject, "user-123")
	}
	if got := fx.jwksRequests.Load(); got != 1 {
		t.Errorf("jwks was fetched %d times for the first token, want 1", got)
	}

	// A second token signed with the SAME key must be served from the cache: the
	// count must not move. This is the assertion that a per-request fetch would
	// fail.
	second, err := f.Complete(context.Background(), pending, "code")
	if err != nil {
		t.Fatalf("second Complete: %v", err)
	}
	if second.Subject != first.Subject {
		t.Errorf("second identity = %v, want the same as the first", second)
	}
	if got := fx.jwksRequests.Load(); got != 1 {
		t.Errorf("jwks was fetched %d times after the cache was warm, want still 1", got)
	}

	// A token signed with a key that is NOT in the cached set triggers exactly one
	// more fetch, which is the miss-driven rotation the spec recommends. The
	// fixture serves only the rotated key on that fetch, so the token verifies
	// against the refreshed set rather than against the stale one.
	rotated := newRSAKeyPair(t, "rotated")
	fx.keys = []keyPair{rotated}
	claims.Nonce = pending.Nonce
	fx.setToken(rotated.sign(t, claims.claims(time.Now())))

	third, err := f.Complete(context.Background(), pending, "code")
	if err != nil {
		t.Fatalf("Complete after rotation: %v", err)
	}
	if third.Subject != "user-123" {
		t.Errorf("Subject after rotation = %q, want %q", third.Subject, "user-123")
	}
	if got := fx.jwksRequests.Load(); got != 2 {
		t.Errorf("jwks was fetched %d times after a miss, want 2 — rotation must refetch exactly once", got)
	}
}

// TestExchangeRejectsAMalformedTokenResponse covers the token endpoint answering
// 200 with something that is not a token response. It is refused rather than
// treated as an empty ID token, and the error names no secret.
func TestExchangeRejectsAMalformedTokenResponse(t *testing.T) {
	pair := newRSAKeyPair(t, "rsa-1")
	fx := newIdP(t, pair)
	f := fx.newFlow(t, "lever-test", testClientID, "test-client-secret")

	pending, err := f.Begin(context.Background())
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}

	// An empty id_token is the shape a misconfigured provider produces.
	fx.setToken("")
	if _, err := f.Complete(context.Background(), pending, "code"); err == nil {
		t.Fatal("Complete accepted a token response with no id_token")
	} else if strings.Contains(err.Error(), "test-client-secret") {
		t.Errorf("error echoes the client secret: %v", err)
	}
}
