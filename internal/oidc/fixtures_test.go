// Shared fixtures for the internal/oidc tests: a throwaway OpenID Provider and
// the RSA/ECDSA key pairs its ID tokens are signed with.
//
// WHY A REAL KEY SET AND AN httptest SERVER. The algorithm allow-list and the
// signature check are the two controls where a test that fakes the exchange
// proves nothing: a fake that "returns an error for alg=none" would pass while
// the production path accepted it. So these tests sign real JWS with real keys
// and serve the matching JWKS over HTTP.
//
// Stdlib only: crypto/rsa, crypto/ecdsa, crypto/sha256, encoding/base64,
// encoding/json, net/http/httptest. No testify, no gomock, no testcontainers, and
// no go-oidc test helper — oidctest is behind a build tag in the module, and the
// alternative would drag a second JWS library into the test tree.
//
// This file holds no test functions; it is the fixture every test file in the
// package builds on.

package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testRedirectURI is the callback URL every test flow registers. A plain string
// on purpose: the redirect-URI control is exact string equality, so the tests
// compare against the same literal the production code compares against.
const testRedirectURI = "https://lever.example.com/auth/callback"

// fakeIssuer is the issuer the fixture IdP advertises, and so the value a flow is
// built against. It is deliberately NOT a reachable URL: nothing here may dial
// out, and a reserved top-level domain makes an accidental egress loud.
const fakeIssuer = "https://idp.test"

// testClientID is the OAuth2 client id every fixture flow uses, and therefore the
// audience every fixture ID token must carry.
const testClientID = "lever-client"

// keyPair is one signing key plus the JWK the fixture IdP publishes for it.
//
// The JWK's numeric members are produced from the stdlib key by encoding/json
// rather than by hand, so the fixture cannot drift from what a real provider
// serves for the same key and the test tree needs no second JWK library.
type keyPair struct {
	// kid is the key id every token signed with this pair carries in its JWS
	// header, so the fixture JWKS matches the token.
	kid string
	// alg is the JWS algorithm this pair signs with, and the JWK's "alg".
	alg string
	// kty is the JWK key type: "RSA" or "EC".
	kty string
	// private is the signer. It is never published and never logged.
	private crypto.Signer
	// public is the published half as a stdlib key.
	public crypto.PublicKey
	// jwk holds the key-type-specific JWK members (n/e for RSA, crv/x/y for EC).
	jwk map[string]any
}

// newRSAKeyPair generates a 2048-bit RSA pair that signs with RS256.
func newRSAKeyPair(t *testing.T, kid string) keyPair {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return keyPair{
		kid:     kid,
		alg:     "RS256",
		kty:     "RSA",
		private: key,
		public:  &key.PublicKey,
		jwk: map[string]any{
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		},
	}
}

// newECDSAKeyPair generates a P-256 pair that signs with ES256. ES256 is on
// lever's allow-list, so the allow-list tests need a second key family rather
// than a second RSA key.
func newECDSAKeyPair(t *testing.T, kid string) keyPair {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	return keyPair{
		kid:     kid,
		alg:     "ES256",
		kty:     "EC",
		private: key,
		public:  &key.PublicKey,
		jwk: map[string]any{
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(fixedWidthBigInt(key.X, ecdsaKeyBytes(&key.PublicKey))),
			"y":   base64.RawURLEncoding.EncodeToString(fixedWidthBigInt(key.Y, ecdsaKeyBytes(&key.PublicKey))),
		},
	}
}

// derToJWTRaw converts a DER ECDSA signature into the fixed-width r‖s form
// RFC 7518 §3.4 specifies.
//
// It is a real parser rather than a heuristic split, because the two integer
// lengths vary with the values: a naive len/2 split of a 71-byte DER signature
// reads across the ASN.1 header and produces a signature that verifies against
// nothing.
func derToJWTRaw(der []byte, width int) ([]byte, error) {
	if len(der) < 8 || der[0] != 0x30 || der[1] != byte(len(der)-2) {
		return nil, fmt.Errorf("not a DER ECDSA signature (%d bytes)", len(der))
	}
	cursor := 2

	readInteger := func() (*big.Int, error) {
		if cursor >= len(der) || der[cursor] != 0x02 {
			return nil, errors.New("missing DER INTEGER")
		}
		cursor++
		length := int(der[cursor])
		cursor++
		if cursor+length > len(der) {
			return nil, errors.New("truncated DER INTEGER")
		}
		value := new(big.Int).SetBytes(der[cursor : cursor+length])
		cursor += length
		return value, nil
	}

	r, err := readInteger()
	if err != nil {
		return nil, err
	}
	sValue, err := readInteger()
	if err != nil {
		return nil, err
	}

	out := make([]byte, 2*width)
	copy(out[:width], fixedWidthBigInt(r, width))
	copy(out[width:], fixedWidthBigInt(sValue, width))
	return out, nil
}

// fixedWidth left-pads a big.Int to n bytes. A JWK's x and y and a JWS
// signature's r and s are all fixed-width, and big.Int.Bytes drops the leading
// zero bytes a small value would otherwise need.
func fixedWidthBigInt(v *big.Int, n int) []byte {
	raw := v.Bytes()
	if len(raw) >= n {
		return raw
	}
	padded := make([]byte, n)
	copy(padded[n-len(raw):], raw)
	return padded
}

// sign mints a compact JWS over claims with this pair's key.
//
// The JOSE header is marshalled SEPARATELY from the payload and the signature is
// computed over those two encoded segments, which is what RFC 7515 requires.
// Marshalling one combined struct would let the header field order the signer
// emits differ from the order a verifier reconstructs, and every test would fail
// for a reason unrelated to the control under test.
func (kp keyPair) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	return kp.signWithHeader(t, map[string]any{"alg": kp.alg, "typ": "JWT", "kid": kp.kid}, claims)
}

// signWithHeader mints a compact JWS with an explicit protected header, which is
// how the adversarial tokens are built.
func (kp keyPair) signWithHeader(t *testing.T, header, claims map[string]any) string {
	t.Helper()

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

	// The JWS spec signs the SHA-256 of the signing input (RFC 7518 §3.3 and
	// §3.5), and both families are handed the raw signing input plus
	// crypto.SHA256: ecdsa.Sign insists on a real hash, and handing RSA a
	// pre-computed digest with crypto.Hash(0) makes it expect a DER digestInfo
	// wrapper instead, which is not what a JWS is.
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := kp.private.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("sign JWS: %v", err)
	}

	// RSA's signature is already the fixed-width big-endian value JWS wants.
	// ECDSA's is not: crypto.Sign returns DER, and RFC 7518 §3.4 wants r and s as
	// two fixed-width coordinates concatenated. Feeding the DER bytes to a JWS
	// verifier is the classic ES256 interop bug, and this fixture would otherwise
	// reproduce it.
	if kp.alg == "ES256" {
		sig, err = derToJWTRaw(sig, ecdsaKeyBytes(kp.private.Public().(*ecdsa.PublicKey)))
		if err != nil {
			t.Fatalf("convert ECDSA signature: %v", err)
		}
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// unsignedToken builds a three-segment compact JWS whose protected header claims
// alg=alg and whose signature segment is `signature` bytes. It exists for the two
// tokens no real key can produce: a "none" token that asks for no verification at
// all, and an HS256 token whose secret appears nowhere in lever's configuration.
func unsignedToken(t *testing.T, alg, signature string, claims map[string]any) string {
	t.Helper()

	headerJSON, err := json.Marshal(map[string]any{"alg": alg, "typ": "JWT"})
	if err != nil {
		t.Fatalf("marshal forged JWS header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal forged JWS claims: %v", err)
	}

	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON) + "." + signature
}

// claimsFixture is the ID-token claim set the fixture IdP mints. A zero-valued
// field is left OUT of the token, so a test that wants an absent claim simply
// does not set it.
type claimsFixture struct {
	Issuer      string
	Subject     string
	Audience    []string
	Nonce       string
	ExpiresIn   time.Duration
	NotBefore   *time.Duration
	ExtraClaims map[string]any
}

// claims renders the claim set as of now.
func (c claimsFixture) claims(now time.Time) map[string]any {
	out := map[string]any{}
	if c.Issuer != "" {
		out["iss"] = c.Issuer
	}
	if c.Subject != "" {
		out["sub"] = c.Subject
	}
	switch len(c.Audience) {
	case 0:
	case 1:
		out["aud"] = c.Audience[0]
	default:
		out["aud"] = c.Audience
	}
	if c.Nonce != "" {
		out["nonce"] = c.Nonce
	}
	out["iat"] = now.Unix()
	if c.ExpiresIn != 0 {
		out["exp"] = now.Add(c.ExpiresIn).Unix()
	}
	if c.NotBefore != nil {
		out["nbf"] = now.Add(*c.NotBefore).Unix()
	}
	for name, value := range c.ExtraClaims {
		out[name] = value
	}
	return out
}

// idp is a throwaway OpenID Provider: a discovery document, a JWKS endpoint, and
// a token endpoint that hands out one canned ID token per call.
type idp struct {
	server *httptest.Server
	// keys are the pairs published at /jwks.
	keys []keyPair
	// token is the compact JWS the token endpoint returns.
	token string

	// discoveryRequests counts hits on the discovery document. A non-zero count
	// after a request-path call means a request triggered an outbound fetch,
	// which is control 8.
	discoveryRequests atomic.Int64
	// jwksRequests counts hits on the JWKS endpoint.
	jwksRequests atomic.Int64
	// tokenRequests counts hits on the token endpoint.
	tokenRequests atomic.Int64
}

// newIdP starts the fixture IdP over the given key pairs and registers its
// shutdown with the test.
func newIdP(t *testing.T, keys ...keyPair) *idp {
	t.Helper()

	fx := &idp{keys: keys}
	var server *httptest.Server

	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fx.discoveryRequests.Add(1)
			writeJSON(w, map[string]any{
				"issuer":                                fakeIssuer,
				"authorization_endpoint":                server.URL + "/authorize",
				"token_endpoint":                        server.URL + "/token",
				"jwks_uri":                              server.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
				"response_types_supported":              []string{"code"},
				"subject_types_supported":               []string{"public"},
				"code_challenge_methods_supported":      []string{"S256", "plain"},
			})
		case "/jwks":
			fx.jwksRequests.Add(1)
			renderJWKS(t, w, fx.keysFor(r.URL.Query().Get("hint")))
		case "/token":
			fx.tokenRequests.Add(1)
			writeJSON(w, map[string]any{
				"token_type":   "Bearer",
				"access_token": "access-token-never-logged",
				"id_token":     fx.token,
				"expires_in":   3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	fx.server = server
	return fx
}

// keysFor picks which pairs the JWKS endpoint serves. The empty hint serves
// every pair the fixture was built with; a hint selects the pairs whose kid
// carries it, which is how a test publishes a rotated key without disturbing the
// one already cached.
func (fx *idp) keysFor(hint string) []keyPair {
	if hint == "" {
		return fx.keys
	}
	matching := make([]keyPair, 0, 1)
	for _, key := range fx.keys {
		if key.kid == hint {
			matching = append(matching, key)
		}
	}
	return matching
}

// renderJWKS serves the pairs' public halves. The numeric JWK members come from
// encoding/json on the stdlib key, so the fixture serves what a real provider
// would serve for the same key.
func renderJWKS(t *testing.T, w http.ResponseWriter, keys []keyPair) {
	t.Helper()

	encoded := make([]json.RawMessage, 0, len(keys))
	for _, key := range keys {
		body := map[string]any{
			"kty": key.kty,
			"use": "sig",
			"kid": key.kid,
			"alg": key.alg,
		}
		for name, value := range key.jwk {
			body[name] = value
		}
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal JWK: %v", err)
		}
		encoded = append(encoded, raw)
	}
	writeJSON(w, map[string]any{"keys": encoded})
}

// issuerURL is the issuer string the fixture advertises.
func (fx *idp) issuerURL() string { return fakeIssuer }

// authURL is the fixture authorization endpoint. The fixture never serves it: a
// flow's authorize URL is a string the flow builds, and no test needs the IdP to
// answer one.
//
// Its unused twin, tokenURL, is gone rather than wired up: nothing can assert on it
// without tautology, because the value IS the URL the fixture's own handler is
// mounted at ("case \"/token\"" in newIdP). authURL earns its place because a flow
// builds that URL and a test compares the built string against it; the token
// endpoint is never built by anything under test.
func (fx *idp) authURL() string { return fx.server.URL + "/authorize" }

// setToken sets the ID token the token endpoint returns.
func (fx *idp) setToken(token string) { fx.token = token }

// readFileOfThisPackage reads one of the package's own production files, so a
// test can assert on the SOURCE of a control rather than only on its behaviour.
//
// Two controls need this and cannot get it any other way: a constant-time compare
// and `==` are indistinguishable from the outside, and a prefix or suffix match on
// a redirect URI would pass a behavioural test that only tried one obvious evil
// URI. Reading the file is the honest way to assert those two.
func readFileOfThisPackage(name string) (string, error) {
	raw, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// funcSource returns the body of one named function from a file's source, so a
// test can assert on one control's implementation rather than on a whole file.
//
// It scans for the declaration and reads to the next top-level declaration, which
// is enough for the two source-level assertions this package makes and is honest
// about being a text scan rather than a parse.
func funcSource(t *testing.T, source, name string) string {
	t.Helper()

	declaration := "func " + name + "("
	start := strings.Index(source, declaration)
	if start < 0 {
		t.Fatalf("no function %q in the source", name)
	}
	rest := source[start+len(declaration):]

	// The next top-level declaration ends this one. A line starting in column zero
	// is the boundary, because gofmt guarantees it.
	end := strings.Index(rest, "\nfunc ")
	if end < 0 {
		end = strings.Index(rest, "\nvar ")
	}
	if end < 0 {
		end = strings.Index(rest, "\ntype ")
	}
	if end < 0 {
		end = len(rest)
	}
	return rest[:end]
}

// newFlow builds a flow against the fixture IdP, standing discovery and the HTTP
// client up over the fixture's own server. Every test that needs a flow builds it
// here rather than by hand, so the fixture is the only place the wiring lives.
func (fx *idp) newFlow(t *testing.T, label, clientID, secret string) *flow {
	t.Helper()

	f, err := newFlow(context.Background(), flowInput{
		label:        label,
		issuer:       fx.issuerURL(),
		clientID:     clientID,
		clientSecret: secret,
		redirectURI:  testRedirectURI,
		discovery:    fx.discover,
		httpClient:   fx.server.Client(),
	})
	if err != nil {
		t.Fatalf("newFlow: %v", err)
	}
	return f
}

// discover is the discoveryFunc that reads the fixture's discovery document.
func (fx *idp) discover(ctx context.Context, issuer string) (*providerMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fx.server.URL+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := fx.server.Client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBytes))
	if err != nil {
		return nil, err
	}
	var document struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		JWKSURI               string   `json:"jwks_uri"`
		Algorithms            []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, err
	}
	if document.Issuer != issuer {
		return nil, fmt.Errorf("fixture discovery issuer %q does not match %q", document.Issuer, issuer)
	}
	return &providerMetadata{
		Issuer:                document.Issuer,
		AuthorizationEndpoint: document.AuthorizationEndpoint,
		TokenEndpoint:         document.TokenEndpoint,
		JWKSURI:               document.JWKSURI,
		Algorithms:            document.Algorithms,
	}, nil
}

// writeJSON writes v as the response body.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// A fixture that cannot write its own response has nothing useful to
		// return; failing the request loudly beats a silently empty body that
		// every assertion downstream would misread.
		http.Error(w, "fixture write failed", http.StatusInternalServerError)
	}
}
