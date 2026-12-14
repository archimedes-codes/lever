// The response contract for HTML: one template tree per page, the Content-Type
// every PAGE in this package writes, and the security headers every rendered page
// carries.
//
// These tests drive the REAL exported surface — renderPage through a router built
// by NewRouter — so a contract change that quietly drops a header or a charset
// fails here rather than in a browser.
//
// THE CONTENT-TYPE CLAIM IN THIS FILE IS NARROWED, AND IT IS NARROWED HERE BECAUSE
// NOTHING ELSE WOULD FAIL WHEN IT WENT FALSE. Every PAGE answers text/html;
// charset=utf-8. Total sync added exactly two non-HTML responses and neither is a
// page: the same-origin .js asset (application/javascript; charset=utf-8) and the
// download of the caller's own ciphertext (application/jsonl; charset=utf-8).
// handlers_sync_test.go pins both, and middleware.go's htmlContentType doc names
// them too — a reader who concludes the package regressed from this file alone
// would be reading a stale sentence.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestEveryTemplateParses is the first contract: every embedded page parses
// over its own base tree. A template that does not parse is a panic at boot,
// so the failure has to be a test failure with the page name in it.
//
// THE ZERO pageData IS THE OTHER HALF OF WHAT THIS TEST PROVES, and sync.html is
// the page that makes it load-bearing rather than a formality. It renders
// pageData{} — a zero value, so Sync is a NIL *SyncManifest — and a template that
// dereferenced .Sync outside an {{if .Sync}} guard would panic here instead of in
// a browser. Every other page renders plain values, where a field the handler did
// not fill is an empty string or a nil slice and renders as nothing.
func TestEveryTemplateParses(t *testing.T) {
	// THE FIVE PAGES, not the base: base.html is the layout every page is parsed
	// over, and parsing it alone leaves its {{template "content"}} undefined —
	// which is the layout mechanism working, not a bug.
	//
	// (This comment said "the four PAGES" while naming three: it was one short
	// from the day the settings page landed, and the list below is now the four.
	// It went one short again when sync.html landed, which is the standing
	// argument for deriving this list from the embed rather than typing it out.)
	pages := []string{"login.html", "devices.html", "mint.html", "settings.html", "sync.html"}
	for _, page := range pages {
		t.Run(page, func(t *testing.T) {
			rendered, err := renderPage(page, pageData{})
			if err != nil {
				t.Fatalf("renderPage(%q): %v", page, err)
			}
			if !strings.Contains(rendered, "<!doctype html>") {
				t.Errorf("rendered %q carries no doctype", page)
			}
		})
	}
}

// TestRenderedPageCarriesTheHTMLContentType pins the Content-Type every PAGE in
// this package answers with: text/html; charset=utf-8.
//
// IT NO LONGER CLAIMS TO BE THE ONLY ONE, and the claim was narrowed rather than
// deleted because it is still true of every page. The two exceptions are the
// same-origin .js asset and the ciphertext download, both non-HTML and neither a
// page; handlers_sync_test.go's TestExportSetsContentDispositionAndJSONLines
// ContentType and TestTheStaticAssetIsServedAndNothingElseIs are the pins that
// name them.
func TestRenderedPageCarriesTheHTMLContentType(t *testing.T) {
	rec := httptest.NewRecorder()
	if err := renderPageResponse(rec, "devices.html", pageData{}); err != nil {
		t.Fatalf("renderPageResponse: %v", err)
	}
	if got := rec.Header().Get("Content-Type"); got != htmlContentType {
		t.Errorf("Content-Type = %q, want %q", got, htmlContentType)
	}
}

// fakeDeviceTime returns a fixed timestamp for the fixtures.
func fakeDeviceTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

// TestSecurityHeadersArePresentAndXSSProtectionIsAbsent pins the header set.
//
// X-XSS-Protection is asserted ABSENT as well as the four present: the header
// is deprecated and counter-indicated — Chrome removed the XSS auditor in v78
// and MDN marks it deprecated — so a future edit that "helpfully" adds it
// fails here rather than in a browser's deprecation console.
func TestSecurityHeadersArePresentAndXSSProtectionIsAbsent(t *testing.T) {
	protection, err := NewCrossOriginProtection("http://127.0.0.1:1")
	if err != nil {
		t.Fatalf("NewCrossOriginProtection: %v", err)
	}
	router := NewRouter(WebsiteConfig{
		Sessions:   NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour, Env: "dev"}),
		Registry:   fixtureRegistry(t),
		Devices:    newFakeDeviceLister("user-1"),
		Minter:     newFakeMinter("lever_pair_code"),
		Protection: protection,
	})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, homePath, nil))

	for _, header := range []struct {
		name, want string
	}{
		{"X-Content-Type-Options", "nosniff"},
		{"Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"},
		{"Referrer-Policy", "no-referrer"},
		{"X-Frame-Options", "DENY"},
	} {
		if got := rec.Header().Get(header.name); got != header.want {
			t.Errorf("%s = %q, want %q", header.name, got, header.want)
		}
	}
	if got := rec.Header().Get("X-XSS-Protection"); got != "" {
		t.Errorf("X-XSS-Protection = %q; the header is deprecated and must not be emitted", got)
	}
}

// TestSecurityHeadersApplyToErrorPagesToo: the middleware wraps the whole
// router, so a 404 carries the same header set as a rendered page. That is the
// point of a router-level middleware rather than a per-render helper.
func TestSecurityHeadersApplyToErrorPagesToo(t *testing.T) {
	router := NewRouter(WebsiteConfig{
		Sessions: NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour, Env: "dev"}),
		Registry: fixtureRegistry(t),
	})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/definitely-not-a-page", nil))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /definitely-not-a-page = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("404 X-Content-Type-Options = %q, want nosniff", got)
	}
}

// TestSameNamedBlockDoesNotOverwriteAcrossPages is the one-template-tree-per-page
// rule, asserted behaviourally.
//
// base.html defines a shared "content" block with different bodies in
// devices.html and mint.html. html/template has no layout system: parsing every
// page into ONE tree would let the second definition silently overwrite the
// first, and devices.html would render mint's body. Parsing each page over its
// own base tree is what makes the collision impossible, and this test is how a
// future edit that "helpfully" merges the trees fails.
func TestSameNamedBlockDoesNotOverwriteAcrossPages(t *testing.T) {
	devices, err := renderPage("devices.html", pageData{Human: Human{ID: "user-1"}})
	if err != nil {
		t.Fatalf("renderPage(devices.html): %v", err)
	}
	mint, err := renderPage("mint.html", pageData{Human: Human{ID: "user-1"}})
	if err != nil {
		t.Fatalf("renderPage(mint.html): %v", err)
	}

	if !strings.Contains(devices, "<h1>your devices</h1>") {
		t.Errorf("devices.html does not render its own content block:\n%s", devices)
	}
	if strings.Contains(devices, "<h1>mint a pairing code</h1>") {
		t.Errorf("devices.html rendered mint.html's body; the trees are shared")
	}
	if !strings.Contains(mint, "<h1>mint a pairing code</h1>") {
		t.Errorf("mint.html does not render its own content block:\n%s", mint)
	}
	if strings.Contains(mint, "<h1>your devices</h1>") {
		t.Errorf("mint.html rendered devices.html's body; the trees are shared")
	}
}

// TestRenderedPageEscapesDeviceNames is the injection half of the render
// contract: a device name is human-supplied text, so it must be escaped by
// html/template rather than concatenated into the page.
func TestRenderedPageEscapesDeviceNames(t *testing.T) {
	name := "<script>alert(1)</script>"
	rendered, err := renderPage("devices.html", pageData{
		Human:   Human{ID: "user-1"},
		Devices: []Device{{ID: "d1", Name: name, CreatedAt: fakeDeviceTime()}},
	})
	if err != nil {
		t.Fatalf("renderPage: %v", err)
	}
	if strings.Contains(rendered, "<script>") {
		t.Errorf("rendered page contains a raw <script> tag; the name was not escaped:\n%s", rendered)
	}
	if !strings.Contains(rendered, "&lt;script&gt;") {
		t.Errorf("rendered page does not carry the escaped name:\n%s", rendered)
	}
}
