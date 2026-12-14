// The website's IdP stand-in: a discovery document, a JWKS endpoint and a token
// endpoint, with the state and nonce the flow minted read back out of the
// authorization request the fixture itself receives.
//
// WHY THE FLOW IS REAL. internal/web's tests must prove the properties ADR 0003
// cares about — state consumed once, failures indistinguishable, the redirect
// URI exact — against the REAL flow, verifier and constant-time comparison,
// because a fake that answers whatever the test wants proves nothing about them.
// So the fixture stands in for the IdP at the network edge only: the registry is
// built with oidc.New over this server (production discovery, no seam), the
// start route performs a real Begin, and the callback runs a real Complete
// against a real signature check.
//
// WHY NOT THE DISCOVERY SEAM. internal/oidc's discoveryFunc and providerMetadata
// are unexported, so no cross-package fake can type them; NewWithDiscovery is
// the seam for tests INSIDE internal/oidc. From here the only honest way to get
// a registry with real endpoints is a real (loopback) discovery document.
//
// THE FIXTURE READS THE FLOW'S OWN STATE OUT OF THE AIR. The authorize URL the
// start route builds carries state and nonce; the fixture's /authorize endpoint
// receives that URL and records them, so a test can present exactly the values
// the flow issued without this package holding any PendingFlow field it does not
// own.
//
// The JWS signing is stdlib-only (crypto/rsa, encoding/base64, encoding/json),
// mirroring internal/oidc/fixtures_test.go's own reasoning: no second JWS
// library, no testify, no gomock.
package web

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/oidc"
)

const (
	// fixtureClientID is the OAuth2 client id, and so the audience every
	// fixture ID token carries.
	fixtureClientID = "lever-client"
	// fixtureLabel is the registry label the provider is configured under.
	fixtureLabel = "test"
	// fixtureAuthCode is the code the token endpoint exchanges for a valid
	// identity; fixtureBadTokenCode is the same exchange with an ID token that
	// fails verification.
	fixtureAuthCode     = "lever-fixture-good-code"
	fixtureBadTokenCode = "lever-fixture-bad-token"
	// fixtureSubject is the `sub` the valid token carries.
	fixtureSubject = "subject-1"
	// fixtureKeyID is the kid every fixture token carries.
	fixtureKeyID = "lever-test-key"
	// oidcDiscoveryPath is the spec discovery path the registry fetches.
	oidcDiscoveryPath = "/.well-known/openid-configuration"
	// fixtureIssuerName is the display name the login page must render.
	fixtureProviderName = "Test Provider"
)

// fakeOIDP is the IdP stand-in: one RSA key, three endpoints, and the flow's
// own state and nonce recorded from the most recent /authorize hit.
type fakeOIDP struct {
	server *httptest.Server
	key    *rsa.PrivateKey

	mu sync.Mutex
	// lastAuth holds the state and nonce of the most recent /authorize hit.
	lastAuth struct{ state, nonce string }
	// tokenRequests counts token-endpoint hits.
	tokenRequests int
	// emailClaims are merged into the ID token's claim set when set. It exists
	// for the one callback test that needs the email claims to arrive, and a nil
	// map leaves the token exactly as it was — no address, no verification claim
	// — so every other test in this package is unaffected by the field existing.
	emailClaims map[string]any
}

// setIDTokenEmailClaims records the claims the fixture's ID token will carry
// besides the ones every token carries.
//
// It is a setter rather than a field a test writes directly because the fixture's
// server closure runs on another goroutine and its own mutex guards lastAuth; the
// same rule applies here.
func (fx *fakeOIDP) setIDTokenEmailClaims(claims map[string]any) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.emailClaims = claims
}

// fixtureNonce is the nonce the token endpoint signs the ID token with. It is
// a package-level variable because the fixture's server closure cannot reach
// the test's local registry value, and the nonce the flow issued is only known
// to the test that started the flow. Tests that complete a callback set it
// through fixtureSetNonce before the callback runs.
var fixtureNonce struct {
	mu    sync.Mutex
	value string
}

// fixtureSetNonce records the nonce the current test's flow issued.
func fixtureSetNonce(t *testing.T, nonce string) {
	t.Helper()
	fixtureNonce.mu.Lock()
	defer fixtureNonce.mu.Unlock()
	fixtureNonce.value = nonce
}

// fixtureNonceValue returns the recorded nonce.
func fixtureNonceValue() string {
	fixtureNonce.mu.Lock()
	defer fixtureNonce.mu.Unlock()
	return fixtureNonce.value
}

// idTokenEmailClaims reads back the claims the fixture's ID token will carry.
func (fx *fakeOIDP) idTokenEmailClaims() map[string]any {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.emailClaims
}

// newFakeOIDP starts the fixture IdP for one test and registers its shutdown.
func newFakeOIDP(t *testing.T) *fakeOIDP {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate fixture RSA key: %v", err)
	}
	fx := &fakeOIDP{key: key}

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case oidcDiscoveryPath:
			writeFixtureJSON(w, map[string]any{
				"issuer":                                server.URL,
				"authorization_endpoint":                server.URL + "/authorize",
				"token_endpoint":                        server.URL + "/token",
				"jwks_uri":                              server.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/authorize":
			// Record the flow's own state and nonce, so a test can present
			// exactly the values the flow issued.
			fx.mu.Lock()
			fx.lastAuth.state = r.URL.Query().Get("state")
			fx.lastAuth.nonce = r.URL.Query().Get("nonce")
			fx.mu.Unlock()
			writeFixtureJSON(w, map[string]any{"ok": true})
		case "/jwks":
			writeFixtureJSON(w, map[string]any{"keys": []any{fixtureJWK(fx.key)}})
		case "/token":
			fx.mu.Lock()
			fx.tokenRequests++
			fx.mu.Unlock()
			// The request's own context bounds the endpoint's work: the fixture's
			// discovery fetch inside serveToken is cancelled with the request
			// rather than outliving it against a closed server.
			fx.serveToken(r.Context(), t, w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	fx.server = server
	return fx
}

// serveToken answers the token endpoint: a valid signed ID token for the good
// code, an empty-signature token for the bad-token code. The `iss` claim is the
// ISSUER the flow was configured with — the fixture reads it off the discovery
// document it serves, so the signed token always matches whatever issuer the
// test configured, which is the loopback URL fixtureRegistry uses.
//
// ctx bounds the work the endpoint performs; the caller passes the token
// endpoint request's own context (r.Context()), so the fixture's discovery fetch
// dies with the request instead of outliving it.
func (fx *fakeOIDP) serveToken(ctx context.Context, t *testing.T, w http.ResponseWriter, r *http.Request) {
	switch r.FormValue("code") {
	case fixtureAuthCode:
		// The nonce comes from the test's recorded flow nonce, not from the
		// /authorize hit: the fixture's server closure cannot see the flow's
		// issued values, and the ID token must carry the nonce the flow minted
		// or the real verifier refuses it — which is the point of the check.
		token := fx.signIDToken(t, fixtureSubject, fixtureNonceValue(), fx.issuerFor(ctx, t), fx.idTokenEmailClaims())
		writeFixtureJSON(w, map[string]any{
			"token_type":   "Bearer",
			"access_token": "access-token-never-logged",
			"id_token":     token,
			"expires_in":   3600,
		})
	case fixtureBadTokenCode:
		// A three-segment token whose signature segment is empty: the shape an
		// attacker would send to probe the verifier. The real verifier refuses
		// it, and the refusal must be indistinguishable from every other
		// callback failure.
		writeFixtureJSON(w, map[string]any{
			"token_type": "Bearer",
			"id_token":   strings.Join([]string{"aGVhZGVy", "Y2xhaW1z", ""}, "."),
		})
	default:
		http.Error(w, "unknown code", http.StatusBadRequest)
	}
}

// issuerFor reads the issuer back out of the fixture's own discovery document,
// so the signed token's `iss` always equals the configured issuer.
//
// ctx bounds the loopback fetch this performs; it is the request's own context,
// so a test that times out or fails cancels the fetch instead of leaving it
// running against a server the test has already closed.
func (fx *fakeOIDP) issuerFor(ctx context.Context, t *testing.T) string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fx.server.URL+oidcDiscoveryPath, nil)
	if err != nil {
		t.Fatalf("build discovery request: %v", err)
	}
	resp, err := fx.server.Client().Do(req)
	if err != nil {
		t.Fatalf("fetch fixture discovery: %v", err)
	}
	defer resp.Body.Close()
	var document struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&document); err != nil {
		t.Fatalf("decode fixture discovery: %v", err)
	}
	return document.Issuer
}

// lastNonce is gone, and the reason is worth recording because the field it read is
// still here.
//
// The fixture's /authorize endpoint records the state and nonce the flow put on the
// request (lastAuth, above), and this accessor was the only reader. Nothing can
// assert on it without tautology: every test that completes a callback reads the
// nonce out of the pre-login cookie with pendingNonceFrom and hands it to
// fixtureSetNonce, so the cookie value and the authorize parameter are the SAME
// string by construction — comparing them proves that a string equals itself. The
// one place the recorded value would have been non-redundant is the IdP's own
// signature check, and that check needs the flow to have FETCHED the authorize
// endpoint, which no flow does: AuthorizeURL builds a URL and returns it, and the
// browser is the party that goes there.
//
// So the recorded state and nonce stay as the record of what the flow sent — the
// fixture's own doc names them — and the accessor that pinned nothing is deleted.

// signIDToken mints a valid RS256 ID token for the subject and nonce.
// extraClaims are merged LAST, so a test can add a claim the fixture does not
// model and cannot accidentally overwrite one it does. An empty map adds nothing
// and the token is byte-for-byte what it was before the parameter existed.
func (fx *fakeOIDP) signIDToken(t *testing.T, subject, nonce, issuer string, extraClaims map[string]any) string {
	t.Helper()

	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": fixtureKeyID}
	claims := map[string]any{
		"iss":   issuer,
		"sub":   subject,
		"aud":   fixtureClientID,
		"nonce": nonce,
		"iat":   time.Now().Unix(),
		"exp":   time.Now().Add(time.Hour).Unix(),
	}
	for name, value := range extraClaims {
		claims[name] = value
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal JWS header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal JWS claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, fx.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign fixture JWS: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// fixtureJWK renders the public half of the fixture key as a JWK, with the
// numeric members produced by encoding/json rather than by hand.
func fixtureJWK(key *rsa.PrivateKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"kid": fixtureKeyID,
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

// writeFixtureJSON writes v as the response body.
func writeFixtureJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, "fixture write failed", http.StatusInternalServerError)
	}
}

// fixtureRegistry builds a REAL registry (production discovery path) over the
// fixture IdP. This is the same constructor cmd/lever will call, over a
// loopback server instead of a real provider. The provider is configured against
// the fixture's OWN issuer, which is a loopback URL: the registry only compares
// issuer strings, so a loopback issuer is as valid as a real one and keeps every
// fetch on localhost.
//
// fixtureRegistryWithClaims is the same, with the claims the fixture's ID token
// carries set first. It returns the IdP as well as the registry because the
// setter has to run BEFORE the first token request and a test cannot reach the
// IdP through the registry.
func fixtureRegistry(t *testing.T) *oidc.Registry {
	t.Helper()
	fx, registry := fixtureRegistryWithClaims(t, nil)
	_ = fx // the registry is all a default-claims test needs
	return registry
}

// fixtureRegistryWithClaims builds the registry and hands back the IdP so a test
// can set the ID token's extra claims before it drives a callback.
func fixtureRegistryWithClaims(t *testing.T, claims map[string]any) (*fakeOIDP, *oidc.Registry) {
	t.Helper()
	fx := newFakeOIDP(t)
	fx.setIDTokenEmailClaims(claims)
	registry, err := oidc.New(t.Context(), []oidc.ProviderConfig{{
		Label:    fixtureLabel,
		Name:     fixtureProviderName,
		Issuer:   fx.server.URL,
		ClientID: fixtureClientID,
	}}, nil)
	if err != nil {
		t.Fatalf("oidc.New: %v", err)
	}
	return fx, registry
}

// parseSetCookies reads the response's Set-Cookie headers.
func parseSetCookies(t *testing.T, rec *httptest.ResponseRecorder) []*http.Cookie {
	t.Helper()
	cookies := rec.Result().Cookies()
	if cookies == nil {
		cookies = []*http.Cookie{}
	}
	return cookies
}

// mustProtection builds the CSRF protection for a test.
func mustProtection(t *testing.T) *CrossOriginProtection {
	t.Helper()
	protection, err := NewCrossOriginProtection("http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("NewCrossOriginProtection: %v", err)
	}
	return protection
}

// responseKey renders the recorder's status and body as one comparable string,
// so two failure responses can be compared byte for byte.
func responseKey(rec *httptest.ResponseRecorder) string {
	return fmt.Sprintf("%d:%s", rec.Code, rec.Body.String())
}

// pendingStateFrom reads the state the start route issued, out of the pre-login
// cookie it set: the handler's own parser reads the cookie back, and the test
// reads the state out of the same value, so the two can never disagree about
// the cookie's shape.
func pendingStateFrom(t *testing.T, cookies []*http.Cookie) string {
	t.Helper()
	state, _, err := pendingFrom(t, cookies)
	if err != nil {
		t.Fatalf("read pre-login cookie: %v", err)
	}
	return state
}

// pendingNonceFrom reads the nonce the start route issued, for the fixture's
// token endpoint: the ID token must carry the nonce the flow minted, or the
// real verifier refuses it — which is the point of the check.
func pendingNonceFrom(t *testing.T, cookies []*http.Cookie) string {
	t.Helper()
	_, nonce, err := pendingFrom(t, cookies)
	if err != nil {
		t.Fatalf("read pre-login cookie: %v", err)
	}
	return nonce
}

// pendingFrom parses the pre-login cookie out of a start response.
func pendingFrom(t *testing.T, cookies []*http.Cookie) (string, string, error) {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name != preLoginCookieName {
			continue
		}
		flow, _, nonce, err := parsePendingFlow(cookie.Value)
		if err != nil {
			return "", "", err
		}
		return flow.State, nonce, nil
	}
	return "", "", errors.New("no pre-login cookie was set")
}
