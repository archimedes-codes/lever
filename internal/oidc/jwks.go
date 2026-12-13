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
		public, err := decodeECJWK(mustString(raw["x"]), mustString(raw["y"]))
		if err != nil {
			return jwk{}, err
		}
		return jwk{kid: kid, alg: alg, public: public}, nil

	default:
		return jwk{}, fmt.Errorf("oidc: jwk key type %q is not supported", kty)
	}
}

// mustString renders any JSON value as a string, or returns "".
func mustString(v any) string {
	s, _ := v.(string)
	return s
}

// p256CoordinateBytes is the width of one P-256 coordinate, and so the width
// RFC 7515 §3.1.1's "x" and "y" members hold.
const p256CoordinateBytes = 32

// decodeECJWK builds a P-256 verification key from a JWK's base64url `x` and `y`.
//
// The key is assembled from an ENCODING, not from the coordinates. The JWK's two
// members are concatenated into the SEC 1 §2.3.3 uncompressed point (0x04 ‖ x ‖ y,
// exactly the 65-byte form crypto/x509's SubjectPublicKeyInfo wraps) and handed to
// ecdsa.ParseUncompressedPublicKey, which returns a *ecdsa.PublicKey whose X, Y
// and Curve are the stdlib's own — and which refuses a point that is not on the
// curve or is the point at infinity.
//
// That refusal is the reason for the change. The previous form — assigning X and
// Y from new(big.Int).SetBytes over whatever bytes the document carried — accepted
// a published point that is not on P-256, which Go deprecated precisely because
// "modifying the raw coordinates can produce invalid keys". Such a key cannot
// verify a token anyway, but it reached the verifier from a remote party's document
// unvalidated, and the supported path is what says so at decode time. decodeJWK's
// caller skips an unusable key, so a bad point now produces the shape every
// unusable key already had — and this is a parse path fed by a network response, so
// a malformed member is REFUSED rather than acted on.
//
// The one behaviour this adds on purpose is coordinate normalisation: a provider
// may publish a coordinate with its leading zero byte absent, which is a legal
// RFC 7515 JWK because base64url carries no length, and which the strict point
// parser rejects as a short encoding. Left-padded to the curve's width it is the
// same integer the old code produced, so the supported path now accepts the key
// with the SAME value it verified against before.
func decodeECJWK(xB64, yB64 string) (*ecdsa.PublicKey, error) {
	x, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode jwk x: %w", err)
	}
	y, err := base64.RawURLEncoding.DecodeString(yB64)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode jwk y: %w", err)
	}
	// A coordinate wider than the curve is not a point on it, and the point
	// below is assembled at a fixed width: refusing here is what keeps a
	// document's own length from deciding how this package slices.
	if len(x) > p256CoordinateBytes || len(y) > p256CoordinateBytes {
		return nil, fmt.Errorf("oidc: jwk ec coordinate is wider than P-256 (%d and %d bytes, want at most %d)",
			len(x), len(y), p256CoordinateBytes)
	}

	point := make([]byte, 0, 1+2*p256CoordinateBytes)
	point = append(point, 4)
	point = append(point, padCoordinate(x)...)
	point = append(point, padCoordinate(y)...)

	// The point encoding's own error is rendered with %s and the "oidc: " prefix
	// is kept, so what the caller logs reads as this package's fact about this
	// document rather than as a bare stdlib message. It is deliberately NOT
	// %w-wrapped, and not by oversight: nothing in this package branches on a
	// point that is not on the curve. decodeJWK's caller skips an unusable key
	// rather than classifying why, so there is no errors.Is to preserve and
	// wrapping would only widen the match surface of an error no caller inspects.
	// The sentinels a caller DOES branch on — ErrUnusableAlgorithm,
	// ErrUnusableIssuer, ErrNotConfigured — are %w-wrapped everywhere else in
	// this package.
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, fmt.Errorf("oidc: jwk ec public key: %s", err) //nolint:errorlint // reported, not matched: no caller branches on an off-curve point
	}
	return public, nil
}

// padCoordinate left-pads one JWK coordinate to the curve's width, returning it
// untouched when it is already that width. decodeECJWK has already refused a
// coordinate WIDER than the curve, so this never has to invent bytes.
//
// It is length normalisation and nothing else: the value is the integer the bytes
// spell, leading zeros are not part of it, and the point the padded bytes describe
// is the same point.
func padCoordinate(coordinate []byte) []byte {
	if len(coordinate) == p256CoordinateBytes {
		return coordinate
	}
	padded := make([]byte, p256CoordinateBytes)
	copy(padded[p256CoordinateBytes-len(coordinate):], coordinate)
	return padded
}
