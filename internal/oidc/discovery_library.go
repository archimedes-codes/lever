// The discovery seam, wired through go-oidc: the one place the library is
// imported, and the one behaviour change this commit makes — discovery now runs
// through the library's NewProvider rather than lever's own fetch.
//
// WHY THIS IS THE ONLY DELEGATION. The task offered two shapes: (A) delegate
// discovery + JWKS + ID-token verification, (B) delegate discovery only. The
// facts in the library decided it, and they are pinned by tests in this file and
// in discovery_lib_test.go:
//
//   - go-oidc's discovery compares the document's `iss` to the configured
//     issuer exactly and refuses a mismatch with a typed error
//     (*oidclib.IssuerMismatchError), which is control 4's discovery half and is
//     what a library is genuinely good at.
//   - Its error paths read the response body WITHOUT a bound and EMBED the body
//     in the error they return (oidc.go and jwks.go both do "status: %s", body).
//     lever's control 9 is "errors carry no secret and no token", and a provider
//     error page is a remote party's text heading for lever's logs. The wrapper
//     therefore converts every library discovery error into a lever error that
//     names the label and nothing else. The library's gap is asserted in
//     TestLibraryDiscoveryErrorCarriesTheProviderBody so the record names it.
//   - It does NOT check that the endpoints it hands back are non-empty, so the
//     wrapper re-checks what lever's discovery already refused.
//   - It compares `iss` VERBATIM against the configured string, so a trailing
//     slash on the configured issuer is refused even though lever's own fetch
//     tolerates it. The wrapper passes the trimmed issuer, which is the same
//     string lever's own discovery fetches on.
//
// The JWKS and ID-token-verification side is NOT delegated, and the reason is
// control 6: the allow-list must run BEFORE any key lookup, the counting-key-set
// proof in verify_test.go requires the key lookup to be lever's seam, and
// go-oidc's own RemoteKeySet.VerifySignature doc says the caller "MUST NOT call
// this method directly" because it skips the alg check. Delegating verification
// would make that proof impossible. jws.go and jwks.go stay lever's.

package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	oidclib "github.com/coreos/go-oidc/v3/oidc"
)

// discoverProviderViaLibrary fetches a provider's discovery document through
// go-oidc and maps it onto lever's providerMetadata.
//
// This is the production discovery seam. It keeps lever's controls that the
// library does not have — the bounded read is the library's, but the error the
// wrapper returns is lever's — and it refuses exactly what lever's own discovery
// refused: a document whose `iss` is not the configured issuer (the library
// checks this with a typed error), and a document with empty endpoints (the
// library does not check this).
//
// Every error it returns names the label or the issuer and nothing else. The
// library's errors embed the provider's response body, and an error message is a
// log line, so they are converted rather than wrapped.
func discoverProviderViaLibrary(ctx context.Context, label, issuer string, client *http.Client) (*providerMetadata, error) {
	// The library strips the trailing slash from the FETCH URL but compares the
	// document's `iss` to the configured string verbatim, so the trailing-slash
	// tolerance lever's own discovery has is reproduced here by passing the
	// trimmed issuer — the same string the fetch then uses.
	trimmed := strings.TrimSuffix(issuer, "/")

	ctx = oidclib.ClientContext(ctx, client)
	provider, err := oidclib.NewProvider(ctx, trimmed)
	if err != nil {
		var mismatch *oidclib.IssuerMismatchError
		if errors.As(err, &mismatch) {
			// The typed case: the document is not this provider's. The message
			// names the two issuers, which are configuration and a public
			// advertisement respectively — never a secret.
			return nil, fmt.Errorf("oidc: discovery document issuer %q does not match the configured issuer: %w",
				mismatch.Discovered, ErrUnusableIssuer)
		}
		// Everything else — a transport failure, a non-200, a body the library
		// could not parse — is converted. The library's error may embed the
		// provider's response body, and an error message is a log line.
		return nil, fmt.Errorf("oidc: discover %s: %w", label, errDiscoveryFailed)
	}

	endpoint := provider.Endpoint()
	if endpoint.AuthURL == "" || endpoint.TokenURL == "" {
		// The library does not check this; lever's own discovery did, and the
		// check stays. A flow built on empty endpoints would fail at the first
		// authorization with an error that names nothing.
		return nil, fmt.Errorf("oidc: discovery document for %s is missing an endpoint", issuer)
	}

	var advertised struct {
		JWKSURI    string   `json:"jwks_uri"`
		Algorithms []string `json:"id_token_signing_alg_values_supported"`
	}
	// The library exposes the issuer, the auth and token endpoints and the
	// algorithm list it filtered, but not jwks_uri; Claims reads the raw
	// document the library already holds, so no second fetch happens.
	if err := provider.Claims(&advertised); err != nil {
		return nil, fmt.Errorf("oidc: read discovery claims for %s: %w", label, err)
	}
	if advertised.JWKSURI == "" {
		return nil, fmt.Errorf("oidc: discovery document for %s is missing an endpoint", issuer)
	}

	return &providerMetadata{
		Issuer:                trimmed,
		AuthorizationEndpoint: endpoint.AuthURL,
		TokenEndpoint:         endpoint.TokenURL,
		JWKSURI:               advertised.JWKSURI,
		Algorithms:            advertised.Algorithms,
	}, nil
}

// errDiscoveryFailed means the discovery fetch or its parse failed. It carries
// no provider body and no secret: the library's own error does, and the wrapper
// converts rather than wraps it.
var errDiscoveryFailed = errors.New("oidc: discovery failed")
