// The OIDC front door's tests, first half: the login page and the per-provider
// start. Split out of oidc_handlers_test.go under AGENTS.md's file-size rule —
// 600-800 lines is the breakpoint, and the file crossed it in the commit that
// created it.
//
// This file covers the two routes a browser reaches BEFORE the flow exists: the
// page that lists the configured providers, and the start route that hands the
// browser to the provider. oidc_callback_test.go covers completing the flow, and
// oidc_nil_flows_test.go covers the deployment with no adapter at all.
//
// Every provider interaction goes through the fixture IdP in fixture_test.go,
// over a REAL registry built with oidc.New — so the flow, the state comparison,
// the constant-time state check and the signature verification are the shipped
// ones, and the properties asserted here (state consumed once, failures
// indistinguishable, the redirect URI exact) are properties of the production
// path rather than of a fake written to answer that way.
package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/oidc"
)

func decodeQueryValue(t *testing.T, rawURL, name string) string {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return parsed.Query().Get(name)
}

// TestLoginWithNoProvidersIs503AndRendersNoLoginForm is the first acceptance
// criterion: with nothing configured, the front door answers 503 with a fixed
// message and NEVER a login page that half-works.
func TestLoginWithNoProvidersIs503AndRendersNoLoginForm(t *testing.T) {
	registry, err := oidc.New(t.Context(), nil, nil)
	if err != nil {
		t.Fatalf("oidc.New(nil): %v", err)
	}
	router := NewRouter(WebsiteConfig{Registry: registry})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginPath, nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s with no providers = %d, want 503 (body %q)", loginPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "<form") || strings.Contains(body, "Sign in with") {
		t.Errorf("the un-configured deployment rendered a login form:\n%s", body)
	}
	if !strings.Contains(body, "sign-in is unavailable") {
		t.Errorf("body does not carry the fixed unavailable message:\n%s", body)
	}
}

// TestLoginPageListsConfiguredProviders is the happy path of the login page:
// one button per configured provider, labelled with the display name and
// linking the provider's start route.
func TestLoginPageListsConfiguredProviders(t *testing.T) {
	router := NewRouter(WebsiteConfig{Registry: fixtureRegistry(t)})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginPath, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", loginPath, rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != htmlContentType {
		t.Errorf("Content-Type = %q, want %q", ct, htmlContentType)
	}
	body := rec.Body.String()
	if !strings.Contains(body, fixtureProviderName) {
		t.Errorf("the login page does not show the provider's display name:\n%s", body)
	}
	if !strings.Contains(body, loginPath+"/"+fixtureLabel) {
		t.Errorf("the login page does not link the provider's start route:\n%s", body)
	}
}

// TestStartRedirectsToTheProviderWithTheExactRedirectURI is the per-provider
// start: a 302 at the provider's authorize URL, carrying state, the S256
// challenge, and lever's exact callback URL — and the pre-login cookie set with
// the short, HttpOnly, Lax attribute set.
func TestLoginPageUsesConfiguredPublicBaseURL(t *testing.T) {
	router := NewRouter(WebsiteConfig{
		Registry: fixtureRegistry(t),
		BaseURL:  "https://lever.example.com",
	})
	req := httptest.NewRequest(http.MethodGet, loginPath, nil)
	req.Host = "internal.lever:8080"
	req.Header.Set("X-Forwarded-Proto", "http")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", loginPath, rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `href="https://lever.example.com/"`) ||
		!strings.Contains(body, `href="https://lever.example.com/auth/login/`+fixtureLabel+`"`) {
		t.Errorf("login page does not use configured public base URL:\n%s", body)
	}
	if strings.Contains(body, "internal.lever") || strings.Contains(body, `href="http://lever.example.com`) {
		t.Errorf("login page used request host or plaintext scheme:\n%s", body)
	}
}

// TestLoginPageDropsQueryAndFragmentFromConfiguredBaseURL pins the configured
// URL's path-prefix behavior without allowing query or fragment components to
// swallow the provider route. These components are not valid in a base URL used
// to build absolute page links, and the callback URL already removes them.
func TestLoginPageDropsQueryAndFragmentFromConfiguredBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name    string
		baseURL string
		want    string
	}{
		{
			name:    "query",
			baseURL: "https://lever.example.com/lever/?source=setup",
			want:    "https://lever.example.com/lever",
		},
		{
			name:    "fragment",
			baseURL: "https://lever.example.com/lever/#login",
			want:    "https://lever.example.com/lever",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := NewRouter(WebsiteConfig{
				Registry: fixtureRegistry(t),
				BaseURL:  tc.baseURL,
			})
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginPath, nil))

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", loginPath, rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, `href="`+tc.want+`/auth/login/`+fixtureLabel+`"`) {
				t.Errorf("login page did not preserve only the configured path prefix:\n%s", body)
			}
			if strings.Contains(body, "source=setup") || strings.Contains(body, "#login") {
				t.Errorf("login page retained a query or fragment in an absolute link:\n%s", body)
			}
		})
	}
}

func TestDefaultRedirectURIIsTheMountedCallbackRoute(t *testing.T) {
	const want = loginPath + "/callback"
	if oidc.DefaultRedirectURI != want {
		t.Errorf("DefaultRedirectURI = %q, want the mounted callback route %q", oidc.DefaultRedirectURI, want)
	}

	router := NewRouter(WebsiteConfig{Registry: fixtureRegistry(t)})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, oidc.DefaultRedirectURI+"?code=x&state=y", nil))
	if rec.Code == http.StatusNotFound {
		t.Fatalf("GET %s answers 404: the advertised callback is not mounted", oidc.DefaultRedirectURI)
	}
}

func TestStartRedirectsToTheProviderWithTheExactRedirectURI(t *testing.T) {
	router := NewRouter(WebsiteConfig{Registry: fixtureRegistry(t)})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginPath+"/"+fixtureLabel, nil))

	if rec.Code != http.StatusFound {
		t.Fatalf("GET %s/%s = %d, want 302 (body %q)", loginPath, fixtureLabel, rec.Code, rec.Body.String())
	}
	location := rec.Header().Get("Location")
	if !strings.HasPrefix(location, "http://127.0.0.1") || !strings.Contains(location, "/authorize") {
		t.Fatalf("Location = %q, want the fixture's authorize URL", location)
	}
	// The exact redirect URI: the one constant, decoded out of the query —
	// url.Values.Encode percent-encodes the slashes, so the comparison is on
	// the DECODED value, which is what the provider will compare.
	decoded := decodeQueryValue(t, location, "redirect_uri")
	if decoded != oidc.DefaultRedirectURI {
		t.Errorf("redirect_uri = %q, want exactly %q", decoded, oidc.DefaultRedirectURI)
	}
	if !strings.Contains(location, "code_challenge_method=S256") {
		t.Errorf("Location does not carry the PKCE challenge method:\n%s", location)
	}

	// The pre-login cookie: HttpOnly, SameSite=Lax, and SHORT — a login attempt
	// that is never completed must not leave a credential lying about for a
	// session's lifetime.
	startCookies := parseSetCookies(t, rec)
	var preLogin *http.Cookie
	for _, cookie := range startCookies {
		if cookie.Name == preLoginCookieName {
			preLogin = cookie
		}
	}
	if preLogin == nil {
		t.Fatal("no pre-login cookie was set")
	}
	if !preLogin.HttpOnly {
		t.Error("the pre-login cookie is not HttpOnly")
	}
	if preLogin.SameSite != http.SameSiteLaxMode {
		t.Errorf("pre-login SameSite = %v, want Lax", preLogin.SameSite)
	}
	if preLogin.MaxAge <= 0 || preLogin.MaxAge > 600 {
		t.Errorf("pre-login MaxAge = %d, want a short positive window", preLogin.MaxAge)
	}
}

// TestUnknownProviderLabelIsTheSame503AsNoProviders: from the caller's side an
// unknown label and an un-configured deployment are the same fact — there is no
// provider by that name — and the registry's ErrNotConfigured sentinel says so.
func TestUnknownProviderLabelIsTheSame503AsNoProviders(t *testing.T) {
	router := NewRouter(WebsiteConfig{Registry: fixtureRegistry(t)})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginPath+"/no-such-provider", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s/no-such-provider = %d, want 503", loginPath, rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "sign-in is unavailable") {
		t.Errorf("body does not carry the fixed unavailable message:\n%s", rec.Body.String())
	}
}
