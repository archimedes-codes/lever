// The cross-origin (CSRF) defence's tests, kept in their own file because
// AGENTS.md splits a test file the way it splits a production file: the
// middleware and the cookie are one subject, and a browser-facing CSRF defence
// mounted on the state-changing routes is another.
//
// Two layers live here. TestCrossOriginProtection* drives http.CrossOriginProtection
// directly, with crafted requests and no router. TestCrossOriginMiddleware* and
// TestNewCrossOriginProtection* drive this package's own CrossOriginMiddleware
// wrapper and its constructor — moved here from middleware_test.go when that file
// was split, because the wrapper's subject is the same defence: the taxonomy it
// answers with, which routes it judges, and the origins it refuses to build with.
//
// The routes the protection is mounted on (POST /devices/revoke and POST /mint)
// are exercised through the REAL NewRouter by handlers_devices_test.go and
// handlers_mint_test.go, and this file proves the defence's own behaviour at the
// unit level. This package builds no routes of its own beyond NewRouter's table.
package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestCrossOriginProtectionRejectsACrossSitePOST is the stdlib protection
// exercised directly, because the task asks for it to be tested rather than
// merely exposed: a cross-site POST is rejected, a same-site POST is allowed,
// and the safe methods are always allowed.
func TestCrossOriginProtectionRejectsACrossSitePOST(t *testing.T) {
	cases := []struct {
		name   string
		method string
		setup  func(*http.Request)
		allow  bool
	}{
		{
			name:   "a cross-site POST with Sec-Fetch-Site: cross-site is rejected",
			method: http.MethodPost,
			setup: func(r *http.Request) {
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			},
			allow: false,
		},
		{
			name:   "a cross-site POST with a foreign Origin is rejected",
			method: http.MethodPost,
			setup: func(r *http.Request) {
				r.Header.Set("Origin", "https://evil.example")
			},
			allow: false,
		},
		{
			name:   "a same-site POST is allowed",
			method: http.MethodPost,
			setup: func(r *http.Request) {
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				r.Header.Set("Origin", "https://lever.example.com")
			},
			allow: true,
		},
		{
			name:   "a GET is always allowed",
			method: http.MethodGet,
			setup: func(r *http.Request) {
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			},
			allow: true,
		},
		{
			name:   "a HEAD is always allowed",
			method: http.MethodHead,
			setup: func(r *http.Request) {
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			},
			allow: true,
		},
		{
			name:   "an OPTIONS is always allowed",
			method: http.MethodOptions,
			setup: func(r *http.Request) {
				r.Header.Set("Sec-Fetch-Site", "cross-site")
			},
			allow: true,
		},
		{
			// The caveat the stdlib states about itself, and the reason this is a
			// defence for browsers rather than an authentication control: a
			// non-browser client sends neither header and is always admitted.
			name:   "a request with neither header is allowed",
			method: http.MethodPost,
			allow:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			protection, err := NewCrossOriginProtection("https://lever.example.com")
			if err != nil {
				t.Fatalf("NewCrossOriginProtection() returned an unexpected error: %v", err)
			}
			req := httptest.NewRequest(tc.method, "/account/pairing", nil)
			req.Host = "lever.example.com"
			if tc.setup != nil {
				tc.setup(req)
			}

			checkErr := protection.Check(req)
			if tc.allow && checkErr != nil {
				t.Errorf("Check() = %v, want it allowed", checkErr)
			}
			if !tc.allow && checkErr == nil {
				t.Error("Check() = nil, want the request rejected")
			}
		})
	}
}

// TestCrossOriginProtectionHandlerAnswers403 is the mounted form: the later card
// hands this to chi on its state-changing routes and gets a 403 for free.
func TestCrossOriginProtectionHandlerAnswers403(t *testing.T) {
	protection, err := NewCrossOriginProtection("https://lever.example.com")
	if err != nil {
		t.Fatalf("NewCrossOriginProtection() returned an unexpected error: %v", err)
	}
	handler := protection.Handler(http.HandlerFunc(okHandler))

	crossSite := httptest.NewRequest(http.MethodPost, "/account/pairing", nil)
	crossSite.Host = "lever.example.com"
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, crossSite)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site POST status = %d, want 403", rec.Code)
	}

	sameSite := httptest.NewRequest(http.MethodPost, "/account/pairing", nil)
	sameSite.Host = "lever.example.com"
	sameSite.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, sameSite)
	if rec.Code != http.StatusOK {
		t.Errorf("same-site POST status = %d, want 200", rec.Code)
	}
}

// TestCrossOriginMiddlewareAnswers503WhenUnconstructed is the taxonomy applied
// to the CSRF defence: a route wired to a protection that was never built must
// not silently pass everything through.
func TestCrossOriginMiddlewareAnswers503WhenUnconstructed(t *testing.T) {
	handler := CrossOriginMiddleware(nil)(http.HandlerFunc(okHandler))

	req := httptest.NewRequest(http.MethodPost, "/account/pairing", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503: a defence that was never constructed is not a pass-through", rec.Code)
	}
}

// TestCrossOriginMiddlewareMountsOnStateChangingRoutesOnly is the property the
// later card depends on: the safe methods pass and the unsafe ones are judged.
func TestCrossOriginMiddlewareMountsOnStateChangingRoutesOnly(t *testing.T) {
	protection, err := NewCrossOriginProtection("https://lever.example.com")
	if err != nil {
		t.Fatalf("NewCrossOriginProtection() returned an unexpected error: %v", err)
	}
	handler := CrossOriginMiddleware(protection)(http.HandlerFunc(okHandler))

	crossSitePost := httptest.NewRequest(http.MethodPost, "/account/pairing", nil)
	crossSitePost.Host = "lever.example.com"
	crossSitePost.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, crossSitePost)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site POST status = %d, want 403", rec.Code)
	}

	crossSiteGet := httptest.NewRequest(http.MethodGet, "/account", nil)
	crossSiteGet.Host = "lever.example.com"
	crossSiteGet.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, crossSiteGet)
	if rec.Code != http.StatusOK {
		t.Errorf("cross-site GET status = %d, want 200: safe methods are always allowed", rec.Code)
	}
}

// TestNewCrossOriginProtectionReportsAnUnusableOrigin is the wiring-bug half: a
// base URL with no origin contributes nothing rather than an origin the stdlib
// would reject, and a malformed extra origin is reported rather than swallowed.
func TestNewCrossOriginProtectionReportsAnUnusableOrigin(t *testing.T) {
	if _, err := NewCrossOriginProtection(""); err != nil {
		t.Errorf("NewCrossOriginProtection(\"\") returned %v, want nil: an empty base URL contributes no origin", err)
	}
	if _, err := NewCrossOriginProtection("https://lever.example.com"); err != nil {
		t.Errorf("NewCrossOriginProtection returned %v, want nil", err)
	}
	if _, err := NewCrossOriginProtection("https://lever.example.com", "not a url at all"); err == nil {
		t.Error("NewCrossOriginProtection accepted a malformed origin, want an error the composition root can fail on")
	}
}
