// The JWKS key set: fetching a provider's published signing keys, decoding them,
// and caching them so a rotation costs one request rather than one per token.
//
// It is a file of its own because it is a different subject from verify.go's: that
// file is the POLICY that decides whether a token is acceptable, and this file is
// the key distribution underneath it. The two meet once, in
// idTokenVerifier.Verify, and the split is what keeps verify.go readable in one
// pass — the policy file had crossed AGENTS.md's 600-line tripwire the moment the
// key set landed in it.
//
// One thing here is load-bearing for the allow-list rather than incidental to it:
// decodeJWK applies the same algorithm allow-list to a published KEY that Verify
// applies to a token, so a key that declares HS256 can never be reached by a token
// that asks for it.

package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
)

// remoteKeySet is the JWKS-backed key set: it caches the published keys and
// re-fetches ONCE on a miss, which is the shape the OIDC spec recommends for key
// rotation.
//
// The cache is the point. Without it every verification would fetch the key set
// over the network, which turns a login into two outbound calls and gives a remote
// party a reason to be consulted on every request. The miss-driven refetch is what
// makes rotation work: a token signed with a key not in the cache triggers exactly
// one more fetch, and the next token with that key is served from the cache.
//
// The mutex is real rather than defensive. A registry is built once at startup and
// read from every request goroutine, and the login page lists it while a callback
// verifies against it, so two goroutines can reach the cache at once.
type remoteKeySet struct {
	// uri is the jwks_uri from discovery.
	uri string
	// client is the HTTP client the fetch goes through.
	client *http.Client

	// mu guards cached. It is a plain mutex rather than an atomic because the
	// critical section is a slice read plus, on a miss, one network fetch.
	mu     sync.Mutex
	cached []jwk
}

// jwk is one published key, decoded once at fetch time.
type jwk struct {
	// kid is the key id, "" when the document omitted it.
	kid string
	// alg is the algorithm the key declares, used only to pick the verify path.
	alg string
	// public is the decoded public key.
	public crypto.PublicKey
}

// newRemoteKeySet builds a key set over a jwks_uri.
//
// It does NOT fetch. The first fetch happens on the first verification, which is
// the miss-driven shape the spec recommends; the startup work lever does is the
// discovery fetch, which is what proves the provider exists and where its keys
// live. A key set that could not be fetched therefore fails at the first login
// rather than at boot, and that is the trade: booting must not depend on a remote
// party answering, and a login that cannot verify a token is a loud failure anyway.
func newRemoteKeySet(uri string, client *http.Client) *remoteKeySet {
	return &remoteKeySet{uri: uri, client: client}
}

// VerifySignature checks the token against the cached keys, fetching once on a
// miss so a rotated key is picked up.
func (r *remoteKeySet) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	r.mu.Lock()
	cached := r.cached
	r.mu.Unlock()

	if len(cached) > 0 {
		if payload, err := verifyWithKeys(token, cached); err == nil {
			return payload, nil
		}
	}

	// A miss — or a cache that has never been filled — triggers exactly one
	// fetch. The result is published for the next caller, so rotation costs one
	// request rather than one request per token.
	keys, err := fetchJWKS(ctx, r.uri, r.client)
	if err != nil {
		return nil, err
	}

	r.mu.Lock()
	r.cached = keys
	r.mu.Unlock()

	return verifyWithKeys(token, keys)
}

// verifyWithKeys checks the token's signature against the given keys.
func verifyWithKeys(token string, keys []jwk) ([]byte, error) {
	kid, err := jwsKeyID(token)
	if err != nil {
		return nil, err
	}
	payload, err := payloadOfCompactJWS(token)
	if err != nil {
		return nil, err
	}

	for _, key := range keys {
		if kid != "" && key.kid != kid {
			continue
		}
		if keyMatches(key, token) {
			return payload, nil
		}
	}
	return nil, fmt.Errorf("oidc: %w", errNoKeyVerifies)
}

// keyMatches reports whether the key verifies the token's signature.
func keyMatches(key jwk, token string) bool {
	switch pub := key.public.(type) {
	case *rsa.PublicKey:
		return verifyRSASignature(token, pub)
	case *ecdsa.PublicKey:
		return verifyECDSASignature(token, pub)
	default:
		return false
	}
}

// maxJWKSBytes bounds the key set read. It is a remote party, and an unbounded
// read is a memory exhaust.
const maxJWKSBytes = 1 << 20

// fetchJWKS fetches and decodes a JSON Web Key Set.
// fetchJWKS fetches and decodes a JSON Web Key Set.
func fetchJWKS(ctx context.Context, uri string, client *http.Client) ([]jwk, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: build jwks request: %w", err)
	}
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: fetch jwks: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJWKSBytes))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, fmt.Errorf("oidc: read jwks: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: fetch jwks: %s", resp.Status)
	}

	var document struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, fmt.Errorf("oidc: decode jwks: %w", err)
	}

	keys := make([]jwk, 0, len(document.Keys))
	for _, raw := range document.Keys {
		decoded, err := decodeJWK(raw)
		if err != nil {
			// A key lever cannot use is skipped rather than failing the whole set,
			// which is what go-oidc does for the same reason: a provider may
			// publish keys for algorithms it also supports.
			continue
		}
		keys = append(keys, decoded)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("oidc: jwks at %s published no usable key", uri)
	}
	return keys, nil
}

// decodeJWK decodes one published key. Only RSA and EC public keys are accepted,
// and only the two algorithms on the allow-list.
func decodeJWK(raw map[string]any) (jwk, error) {
	kid, _ := raw["kid"].(string)
	alg, _ := raw["alg"].(string)
	kty, _ := raw["kty"].(string)

	// The allow-list is applied to the KEY as well as to the token. A key that
	// declares HS256 is not a key lever will ever verify with, and skipping it
	// here means it can never be reached by a token that asks for it.
	if !allowedAlgorithms[alg] {
		return jwk{}, fmt.Errorf("oidc: jwk declares alg %q, which is not allowed", alg)
	}

	switch kty {
	case "RSA":
		n, ok := raw["n"].(string)
		e, okE := raw["e"].(string)
		if !ok || !okE {
			return jwk{}, errors.New("oidc: rsa jwk is missing n or e")
		}
		modulus, err := base64.RawURLEncoding.DecodeString(n)
		if err != nil {
			return jwk{}, fmt.Errorf("oidc: decode jwk modulus: %w", err)
		}
		exponent, err := base64.RawURLEncoding.DecodeString(e)
		if err != nil {
			return jwk{}, fmt.Errorf("oidc: decode jwk exponent: %w", err)
		}
		return jwk{kid: kid, alg: alg, public: &rsa.PublicKey{
			N: new(big.Int).SetBytes(modulus),
			E: int(new(big.Int).SetBytes(exponent).Int64()),
		}}, nil

	case "EC":
		crv, _ := raw["crv"].(string)
		if crv != "P-256" {
			return jwk{}, fmt.Errorf("oidc: ec jwk on curve %q, want P-256", crv)
		}
		x, err := base64.RawURLEncoding.DecodeString(mustString(raw["x"]))
		if err != nil {
			return jwk{}, fmt.Errorf("oidc: decode jwk x: %w", err)
		}
		y, err := base64.RawURLEncoding.DecodeString(mustString(raw["y"]))
		if err != nil {
			return jwk{}, fmt.Errorf("oidc: decode jwk y: %w", err)
		}
		return jwk{kid: kid, alg: alg, public: &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}}, nil

	default:
		return jwk{}, fmt.Errorf("oidc: jwk key type %q is not supported", kty)
	}
}

// mustString renders any JSON value as a string, or returns "".
func mustString(v any) string {
	s, _ := v.(string)
	return s
}
