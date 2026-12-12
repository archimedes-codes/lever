// Provider discovery: fetching the metadata document that says where a provider's
// authorization endpoint, token endpoint and signing keys live.
//
// It is a file of its own rather than a section of verify.go because it is a
// different subject: verify.go is the policy that decides whether a token is
// acceptable, and this is the network fetch that finds out where to ask. The two
// meet once, in newIDTokenVerifier.
//
// Discovery runs at CONSTRUCTION, never per request, so a hit on /auth/login
// cannot trigger an outbound fetch.
//
// The production fetch is go-oidc's NewProvider, reached through
// discoverProviderViaLibrary in discovery_library.go, which is the one place this
// package imports the library. discoverProvider below is lever's own fetch: it is
// no longer on the production path, and it stays for two reasons — it is the
// reference implementation the library-behaviour tests compare the library
// against (the spec path, the trailing-slash tolerance, the withheld error body),
// and it is the shape a future deployment with discovery at an off-spec path
// would need. maxDiscoveryBytes and discoveryPath are shared by both.

package oidc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxDiscoveryBytes bounds the discovery document read. It is a remote party, and
// an unbounded read is a memory exhaust.
const maxDiscoveryBytes = 1 << 20

// discoveryPath is the spec path the metadata document is fetched from.
const discoveryPath = "/.well-known/openid-configuration"

// providerMetadata is the part of the discovery document lever uses.
//
// The endpoint fields are required; Algorithms is recorded but never trusted,
// because the algorithm allow-list in verify.go is what runs and a provider that
// advertises HS256 must not be able to widen it.
type providerMetadata struct {
	// Issuer is the `iss` the discovery document advertises. It must equal the
	// configured issuer exactly, which is checked here rather than downstream.
	Issuer string
	// AuthorizationEndpoint is where the browser is sent.
	AuthorizationEndpoint string
	// TokenEndpoint is where the code is exchanged.
	TokenEndpoint string
	// JWKSURI is where the signing keys are fetched.
	JWKSURI string
	// Algorithms is what the provider advertises it signs ID tokens with.
	Algorithms []string
}

// discoverProvider fetches and checks a provider's discovery document.
//
// A trailing slash on the configured issuer is tolerated, because trailing-slash
// drift is one of the ways discovery URLs diverge and refusing it would fail a
// deployment over a character. Everything else about the issuer is exact: the
// document's own `iss` must equal the configured value, because a discovery
// document from somewhere else is not this provider's whatever its endpoints say.
func discoverProvider(ctx context.Context, issuer string) (*providerMetadata, error) {
	wellKnown := strings.TrimSuffix(issuer, "/") + discoveryPath

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, fmt.Errorf("oidc: build discovery request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: fetch discovery document: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDiscoveryBytes))
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBytes))
	if err != nil {
		return nil, fmt.Errorf("oidc: read discovery document: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		// The body is withheld. A discovery error page can echo the request, and
		// an error message is a log line.
		return nil, fmt.Errorf("oidc: fetch discovery document: %s", resp.Status)
	}

	var document struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		JWKSURI               string   `json:"jwks_uri"`
		Algorithms            []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, fmt.Errorf("oidc: decode discovery document: %w", err)
	}

	if document.Issuer != issuer {
		return nil, fmt.Errorf("oidc: discovery document issuer %q does not match the configured issuer: %w",
			document.Issuer, ErrUnusableIssuer)
	}
	if document.AuthorizationEndpoint == "" || document.TokenEndpoint == "" || document.JWKSURI == "" {
		return nil, fmt.Errorf("oidc: discovery document for %s is missing an endpoint", issuer)
	}

	return &providerMetadata{
		Issuer:                document.Issuer,
		AuthorizationEndpoint: document.AuthorizationEndpoint,
		TokenEndpoint:         document.TokenEndpoint,
		JWKSURI:               document.JWKSURI,
		Algorithms:            document.Algorithms,
	}, nil
}
