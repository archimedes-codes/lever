// The discovery seam pinned to the library: what go-oidc's NewProvider checks,
// what it refuses, and — the honest negative — what it does NOT bound, and what
// an error from it can carry.
//
// These are the tests that decide the delegation shape. Shape A (delegate
// discovery, JWKS and ID-token verification to go-oidc behind a lever-owned
// wrapper) is only defensible if the wrapper's controls survive delegation, so
// the tests below pin the facts the decision turns on:
//
//  1. go-oidc's discovery compares the document's `iss` to the CONFIGURED issuer
//     exactly and refuses a mismatch with a typed error — but it reads the body
//     WITHOUT a bound and EMBEDS the body in its error, so a wrapper that lets
//     that error through hands a remote party's error page to lever's logs.
//  2. go-oidc's discovery does not check that the endpoints it hands back are
//     non-empty, so a wrapper that delegates discovery must re-check what lever
//     already checks.
//
// The JWKS/verification side is NOT delegated: the counting-key-set proof in
// verify_test.go requires the key lookup to be lever's seam, and go-oidc's own
// RemoteKeySet.VerifySignature doc says the caller "MUST NOT call this method
// directly". The allow-list before any key lookup is therefore lever's, and
// stays lever's, unchanged.

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	oidclib "github.com/coreos/go-oidc/v3/oidc"
)

// libraryProvider runs go-oidc's discovery against the given server and returns
// its error, if any.
func libraryProvider(ctx context.Context, server *httptest.Server, issuer string) (*oidclib.Provider, error) {
	ctx = oidclib.ClientContext(ctx, server.Client())
	return oidclib.NewProvider(ctx, issuer)
}

// TestLibraryDiscoveryRejectsAnIssuerMismatchWithATypedError pins the first half
// of the delegation story: go-oidc compares the document's `iss` to the
// configured issuer exactly, and refuses a mismatch with a TYPED error the
// wrapper can branch on with errors.As rather than by string.
func TestLibraryDiscoveryRejectsAnIssuerMismatchWithATypedError(t *testing.T) {
	// A document whose iss is NOT the configured issuer.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 "https://evil.test",
			"authorization_endpoint": "https://idp.test/authorize",
			"token_endpoint":         "https://idp.test/token",
			"jwks_uri":               "https://idp.test/jwks",
		})
	}))
	t.Cleanup(server.Close)

	_, err := libraryProvider(context.Background(), server, server.URL)
	if err == nil {
		t.Fatal("go-oidc accepted a discovery document whose iss is not the configured issuer")
	}
	var mismatch *oidclib.IssuerMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("err = %T %v, want a wrapped *oidclib.IssuerMismatchError", err, err)
	}
}

// TestLibraryDiscoveryAcceptsADocumentWithNoEndpoints pins fact 2, the gap the
// wrapper must close: go-oidc hands back a provider whose endpoints are empty,
// so a wrapper that delegates discovery must re-check what lever's own discovery
// already refuses. A flow built on empty endpoints would fail at the first
// authorization with an error that names nothing.
func TestLibraryDiscoveryAcceptsADocumentWithNoEndpoints(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"issuer": server.URL})
	}))
	t.Cleanup(server.Close)

	provider, err := libraryProvider(context.Background(), server, server.URL)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	endpoint := provider.Endpoint()
	if endpoint.AuthURL != "" || endpoint.TokenURL != "" {
		// The library grew the check lever needs. The wrapper's re-check stays
		// (belt and braces), but the decision record should stop citing this.
		t.Skip("go-oidc now refuses a document with empty endpoints")
	}
}

// TestLibraryDiscoveryErrorCarriesTheProviderBody pins the second half of the
// story, and it is the reason the wrapper must not return go-oidc's discovery
// errors verbatim: go-oidc reads the response body unbounded and embeds it in
// the error, so a hostile or broken provider's error page would land in lever's
// logs through the wrapper. lever's own discovery bounds the read and withholds
// the body; this test asserts the library's gap is real so the record can name
// it, and asserts lever's own discovery does not share it.
func TestLibraryDiscoveryErrorCarriesTheProviderBody(t *testing.T) {
	const bodyMarker = "provider-error-page-that-must-not-reach-levers-logs"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, bodyMarker, http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	_, err := libraryProvider(context.Background(), server, server.URL)
	if err == nil {
		t.Fatal("go-oidc accepted a 500 discovery response")
	}
	if !strings.Contains(err.Error(), bodyMarker) {
		// The library stopped echoing the body. That is good news for the
		// library; the wrapper's withholding discipline stays regardless.
		t.Skip("go-oidc no longer embeds the response body in its discovery error")
	}

	// lever's own discovery is the shape that withholds: same server, same
	// status, no body in the error.
	if _, ownErr := discoverProvider(context.Background(), server.URL); ownErr == nil {
		t.Fatal("discoverProvider accepted a 500 discovery response")
	} else if strings.Contains(ownErr.Error(), bodyMarker) {
		t.Errorf("lever's own discovery echoes the provider body: %v", ownErr)
	}
}

// TestLibraryDiscoveryUsesTheSpecWellKnownPath pins that the wrapper and the
// library agree on where the document lives, so a deployment cannot have one
// half fetch one provider's document and the other half another's.
func TestLibraryDiscoveryUsesTheSpecWellKnownPath(t *testing.T) {
	var sawPath string
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path
		writeJSON(w, map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"jwks_uri":               server.URL + "/jwks",
		})
	}))
	t.Cleanup(server.Close)

	if _, err := libraryProvider(context.Background(), server, server.URL); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	if sawPath != discoveryPath {
		t.Errorf("go-oidc fetched %q, lever's discovery path is %q", sawPath, discoveryPath)
	}
}

// TestLibraryDiscoveryRejectsATrailingSlashIssuer pins a real divergence the
// wrapper must handle: go-oidc strips the trailing slash from the FETCH URL but
// compares the document's `iss` to the configured string VERBATIM, so a
// configured issuer with a trailing slash is refused by the library even though
// lever's own discovery tolerates it (it compares the document's iss against the
// trimmed value). The wrapper must therefore pass the library the configured
// issuer with the trailing slash stripped, which is what lever's own discovery
// fetches on — otherwise a deployment whose issuer carries a trailing slash
// boots on lever's discovery and fails the library's.
func TestLibraryDiscoveryRejectsATrailingSlashIssuer(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"jwks_uri":               server.URL + "/jwks",
		})
	}))
	t.Cleanup(server.Close)

	// Verbatim: the library refuses it. This is the fact the wrapper relies on.
	if _, err := libraryProvider(context.Background(), server, server.URL+"/"); err == nil {
		t.Skip("go-oidc now tolerates a trailing slash on the configured issuer")
	}

	// Trimmed, as lever's own discovery fetches on: it works.
	provider, err := libraryProvider(context.Background(), server, strings.TrimSuffix(server.URL, "/"))
	if err != nil {
		t.Fatalf("NewProvider with the trimmed issuer: %v", err)
	}
	if provider.Endpoint().TokenURL == "" {
		t.Error("provider built from the trimmed issuer has no token endpoint")
	}
}

// TestLibraryDiscoveryClientComesFromTheContext pins that the wrapper can point
// go-oidc's discovery at its own HTTP client — the fixture's, in tests — through
// the context rather than through http.DefaultClient.
func TestLibraryDiscoveryClientComesFromTheContext(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"jwks_uri":               server.URL + "/jwks",
		})
	}))
	t.Cleanup(server.Close)

	// A context carrying the fixture's client: the fetch must succeed even
	// though the issuer is a loopback URL http.DefaultClient could also reach.
	ctx := oidclib.ClientContext(context.Background(), server.Client())
	provider, err := oidclib.NewProvider(ctx, server.URL)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	if provider.Endpoint().AuthURL == "" {
		t.Error("provider has no authorization endpoint")
	}
}

// TestProviderMetadataJSONRoundTrips pins the document's shape, and the mapping
// lever's own discovery performs on it, so the two halves cannot drift into reading
// different fields of the same document.
//
// The mapping is exercised by CALLING discoverProvider rather than by rebuilding a
// providerMetadata field by field: a hand-built copy of the mapping is a copy of
// the code under test, and it asserts nothing about the code. It also asserts every
// field, not only jwks_uri — a test that checked one field left the other four free
// to be read from a differently-named JSON key without failing anything.
func TestProviderMetadataJSONRoundTrips(t *testing.T) {
	raw := `{"issuer":"https://idp.test","authorization_endpoint":"https://idp.test/a","token_endpoint":"https://idp.test/t","jwks_uri":"https://idp.test/j","id_token_signing_alg_values_supported":["RS256"]}`

	// The document's own shape, read the way a reader of the spec would.
	var document struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		JWKSURI               string   `json:"jwks_uri"`
		Algorithms            []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal([]byte(raw), &document); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	if document.JWKSURI != "https://idp.test/j" || len(document.Algorithms) != 1 {
		t.Fatalf("document shape drifted: %+v", document)
	}

	// lever's own discovery, pointed at a server that serves that document. The
	// issuer in the document must equal the configured one, so the server's URL is
	// what the flow would be configured with.
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.ReplaceAll(raw, "https://idp.test", server.URL)))
	}))
	t.Cleanup(server.Close)

	metadata, err := discoverProvider(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("discoverProvider: %v", err)
	}

	// The served document is the literal above with its issuer rewritten to the
	// loopback URL, because discoverProvider refuses a document whose `iss` is not
	// the configured issuer — so the expected values are the literal's paths under
	// that URL, not the literal's own hosts. Every field the document carries is one
	// lever's mapping reads, and each arrives as the value the document held.
	if metadata.Issuer != server.URL {
		t.Errorf("metadata Issuer = %q, want %q", metadata.Issuer, server.URL)
	}
	if want := server.URL + "/a"; metadata.AuthorizationEndpoint != want {
		t.Errorf("metadata AuthorizationEndpoint = %q, want %q", metadata.AuthorizationEndpoint, want)
	}
	if want := server.URL + "/t"; metadata.TokenEndpoint != want {
		t.Errorf("metadata TokenEndpoint = %q, want %q", metadata.TokenEndpoint, want)
	}
	if want := server.URL + "/j"; metadata.JWKSURI != want {
		t.Errorf("metadata JWKSURI = %q, want %q", metadata.JWKSURI, want)
	}
	if !containsString(metadata.Algorithms, "RS256") || len(metadata.Algorithms) != 1 {
		t.Errorf("metadata Algorithms = %v, want exactly [RS256]", metadata.Algorithms)
	}
}

// TestDiscoverProviderViaLibraryWiresTheFlow pins that the production flow is
// built through the LIBRARY's discovery: with no discovery seam supplied, newFlow
// must reach go-oidc's NewProvider — the fixture's server standing in for a real
// issuer — and must come back with the endpoints the library parsed. This is the
// assertion that the delegation is real and not a comment.
func TestDiscoverProviderViaLibraryAcceptsAdvertisedTrailingSlashIssuer(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                server.URL + "/",
			"authorization_endpoint":                server.URL + "/authorize",
			"token_endpoint":                        server.URL + "/token",
			"jwks_uri":                              server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	t.Cleanup(server.Close)

	metadata, err := discoverProviderViaLibrary(context.Background(), "authentik", server.URL+"/", server.Client())
	if err != nil {
		t.Fatalf("discoverProviderViaLibrary: %v", err)
	}
	if metadata.Issuer != server.URL+"/" {
		t.Errorf("metadata issuer = %q, want advertised issuer with trailing slash", metadata.Issuer)
	}
}

func TestDiscoverProviderViaLibraryWiresTheFlow(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case discoveryPath:
			writeJSON(w, map[string]any{
				"issuer":                 server.URL,
				"authorization_endpoint": server.URL + "/authorize",
				"token_endpoint":         server.URL + "/token",
				"jwks_uri":               server.URL + "/jwks",
			})
		case "/jwks":
			writeJSON(w, map[string]any{"keys": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	f, err := newFlow(context.Background(), flowInput{
		label:       "lever-test",
		issuer:      server.URL,
		clientID:    testClientID,
		redirectURI: testRedirectURI,
		httpClient:  server.Client(),
		// discovery is deliberately NOT set: the production default is the
		// library-backed wrapper, and this test proves it.
	})
	if err != nil {
		t.Fatalf("newFlow with the library discovery default: %v", err)
	}
	if f.authURL != server.URL+"/authorize" {
		t.Errorf("authURL = %q, want the library-parsed %q", f.authURL, server.URL+"/authorize")
	}
	if f.tokenURL != server.URL+"/token" {
		t.Errorf("tokenURL = %q, want the library-parsed %q", f.tokenURL, server.URL+"/token")
	}
}

// TestDiscoverProviderViaLibraryRefusesAnIssuerMismatch is the wrapper's typed
// branch: the library's *oidclib.IssuerMismatchError becomes lever's
// ErrUnusableIssuer, and the error names the two issuers — configuration and a
// public advertisement — and nothing else.
func TestDiscoverProviderViaLibraryRefusesAnIssuerMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 "https://evil.test",
			"authorization_endpoint": "https://idp.test/authorize",
			"token_endpoint":         "https://idp.test/token",
			"jwks_uri":               "https://idp.test/jwks",
		})
	}))
	t.Cleanup(server.Close)

	_, err := discoverProviderViaLibrary(context.Background(), "lever-test", server.URL, server.Client())
	if err == nil {
		t.Fatal("the wrapper accepted a discovery document from another issuer")
	}
	if !errors.Is(err, ErrUnusableIssuer) {
		t.Errorf("err = %v, want errors.Is ErrUnusableIssuer", err)
	}
	if strings.Contains(err.Error(), "evil.test") == false {
		t.Errorf("error does not name the discovered issuer: %v", err)
	}
}

// TestDiscoverProviderViaLibraryNeverEchoesTheProviderBody is control 9 at the
// discovery seam: the library embeds the provider's response body in its error,
// and the wrapper converts rather than wraps, so a hostile provider's error page
// never reaches lever's logs.
func TestDiscoverProviderViaLibraryNeverEchoesTheProviderBody(t *testing.T) {
	const bodyMarker = "provider-error-page-that-must-not-reach-levers-logs"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, bodyMarker, http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	_, err := discoverProviderViaLibrary(context.Background(), "lever-test", server.URL, server.Client())
	if err == nil {
		t.Fatal("the wrapper accepted a 500 discovery response")
	}
	if strings.Contains(err.Error(), bodyMarker) {
		t.Errorf("the wrapper echoes the provider body: %v", err)
	}
	if !errors.Is(err, errDiscoveryFailed) {
		t.Errorf("err = %v, want errors.Is errDiscoveryFailed", err)
	}
}

// TestDiscoverProviderViaLibraryRefusesADocumentWithNoEndpoints is the wrapper's
// re-check of the gap the library has: empty endpoints are refused even though
// the library hands them back.
func TestDiscoverProviderViaLibraryRefusesADocumentWithNoEndpoints(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"issuer": server.URL})
	}))
	t.Cleanup(server.Close)

	_, err := discoverProviderViaLibrary(context.Background(), "lever-test", server.URL, server.Client())
	if err == nil {
		t.Fatal("the wrapper accepted a discovery document with no endpoints")
	}
	if !strings.Contains(err.Error(), "missing an endpoint") {
		t.Errorf("err = %v, want the missing-endpoint refusal", err)
	}
}

// TestDiscoverProviderViaLibraryRefusesADocumentWithNoJWKSURI covers the last
// endpoint lever needs and the library does not expose at all: jwks_uri is read
// from the raw claims, and its absence is refused.
func TestDiscoverProviderViaLibraryRefusesADocumentWithNoJWKSURI(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
		})
	}))
	t.Cleanup(server.Close)

	_, err := discoverProviderViaLibrary(context.Background(), "lever-test", server.URL, server.Client())
	if err == nil {
		t.Fatal("the wrapper accepted a discovery document with no jwks_uri")
	}
	if !strings.Contains(err.Error(), "missing an endpoint") {
		t.Errorf("err = %v, want the missing-endpoint refusal", err)
	}
}

// TestLibraryDiscoveryRejectsAnOffAllowListAdvertisedByTheProvider pins that the
// library's own algorithm filter is NOT lever's allow-list: a provider that
// advertises HS256 gets a provider whose algorithm list the library still passes
// through, because the library filters only against ITS supported set, which is
// wider than lever's two. lever's allow-list runs on the token in verify.go
// before any key lookup, and this test records that the library cannot be relied
// on to do it.
func TestLibraryDiscoveryRejectsAnOffAllowListAdvertisedByTheProvider(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 server.URL,
			"authorization_endpoint": server.URL + "/authorize",
			"token_endpoint":         server.URL + "/token",
			"jwks_uri":               server.URL + "/jwks",
			// A provider advertising HS256. go-oidc's supportedAlgorithms does
			// NOT include HS256, so the library filters it out — but a provider
			// advertising, say, PS256 WOULD pass the library's filter and reach
			// lever's verifier, where lever's allow-list must refuse it.
			"id_token_signing_alg_values_supported": []string{"RS256", "PS256", "HS256"},
		})
	}))
	t.Cleanup(server.Close)

	provider, err := libraryProvider(context.Background(), server, server.URL)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	// The library filtered HS256 out of the list it passes to its own verifier
	// (its supportedAlgorithms set excludes it), but Claims returns the RAW
	// document, where HS256 is still advertised. Two conclusions for the wrapper:
	// it must never read the algorithm list off Claims as if it were filtered,
	// and it must never treat the provider's advertised list as lever's
	// allow-list — PS256 survives the library's filter and lever refuses it.
	var advertised struct {
		Algorithms []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := provider.Claims(&advertised); err != nil {
		t.Fatalf("Claims: %v", err)
	}
	if !containsString(advertised.Algorithms, "HS256") {
		t.Error("Claims no longer returns the raw advertised algorithms; re-check what the wrapper may read from it")
	}
	// And lever's own allow-list refuses every name the provider advertised.
	for _, alg := range []string{"PS256", "HS256", "ES384", "RS512", "EdDSA", "none"} {
		if allowedAlgorithms[alg] {
			t.Errorf("lever's allow-list admits %q; it is two wide on purpose", alg)
		}
	}
}
