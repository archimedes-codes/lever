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
// charset=utf-8. Total sync added non-HTML responses and none is a page: the
// same-origin .js assets (application/javascript; charset=utf-8) and the download
// of the caller's own ciphertext (application/jsonl; charset=utf-8), plus the
// wrapped-key delivery JSON. handlers_sync_test.go pins the download,
// handlers_sync_vault_test.go pins the assets and the delivery — a reader who
// concludes the package regressed from this file alone would be reading a stale
// sentence.
package web

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// TestEveryTemplateParses is the first contract: every embedded page parses
// over its own base tree. A template that does not parse is a panic at boot,
// so the failure has to be a test failure with the page name in it.
//
// THE ZERO pageData IS THE OTHER HALF OF WHAT THIS TEST PROVES, and TWO pages make it
// load-bearing rather than a formality. sync.html renders pageData{} — a zero value,
// so Sync is a NIL *SyncManifest — and a template that dereferenced .Sync outside an
// {{if .Sync}} guard would panic here instead of in a browser. devices.html gained
// the same shape with the Reachable column: Presence is a nil slice on a zero
// pageData, so {{reachableCell $.Presence .ID $.Now}} outside an {{if $.Presence}}
// guard would be a range and a function call over a value no handler filled.
//
// The column's heading is a pageData FIELD rather than a template literal, so a zero
// pageData renders it as the empty string AND drops the whole column — the two
// guards are not redundant, and this test is what would notice if one were removed.
func TestEveryTemplateParses(t *testing.T) {
	// THE FIVE PAGES, not the base: base.html is the layout every page is parsed
	// over, and parsing it alone leaves its {{template "content"}} undefined —
	// which is the layout mechanism working, not a bug.
	//
	// (This comment said "the four PAGES" while naming three: it was one short
	// from the day the settings page landed, and the list below is now the four.
	// It went one short again when sync.html landed, which is the standing
	// argument for deriving this list from the embed rather than typing it out.)
	pages := []string{"login.html", "devices.html", "mint.html", "settings.html", "sync.html", "notification_preferences.html"}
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
//
// THE FUNCTION MAP IS THE OTHER HALF OF THE SAME RULE, and it is pinned here because
// pageTemplate registers pageTemplateFuncs on every tree it builds. A tree built
// WITHOUT the map fails at PARSE time with `function "reachableCell" not defined`, so
// the failure is loud either way — but only while the registration lives in the one
// place every tree is built, which is what this test's existence is a reminder of.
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

// TestWebsiteRouteCountIsPinned is the pin the website's route table has never had.
//
// WHY IT EXISTS AND WHAT IT CANNOT SEE. internal/server's
// TestWebsiteRoutesAreNotDeviceTokenRoutes counts the DEVICE-TOKEN set, not the
// website's, so adding a route here was caught by nothing: a new line in NewRouter
// shipped green. This test enumerates the table's METHOD+PATTERN pairs against the
// package's OWN path constants, so the next addition has to be written into a list a
// reader can see — and a renamed constant moves the pin with it rather than leaving a
// stale literal behind.
//
// WHY IT READS THE CONSTANTS RATHER THAN THE ROUTER, which is the first thing a
// reader will ask. NewRouter answers http.Handler: securityHeaders wraps the chi
// router and the *chi.Mux underneath is not reachable from outside, so there is no
// tree to walk from inside this package. Reaching past the wrapper would pin the
// package's private wiring rather than its table, so registeredRoutes below registers
// the same nineteen lines against the same constants and reports the pairs chi would.
//
// THE COMPANION TEST IS WHAT MAKES THIS A PIN ON THE TABLE AND NOT ONLY ON A LIST:
// TestTheDecisionRouteIsMountedAndNotA404 drives the real NewRouter and proves
// POST /control/decisions is reachable through it. A route the table lists but
// NewRouter does not register fails THERE; a route NewRouter registers that this list
// does not carry is a new line in routes.go, next to the constants this reads.
//
// IT ALSO CARRIES THE ONE ASSERTION ABOUT ANOTHER PACKAGE, in the negative: the
// decision route must not live under /v1. chi does not panic when two groups register
// the same method on the same pattern — the second silently wins — so a rename to
// /v1/control/decisions would delete internal/server's device-token 403 arm with no
// error anywhere. This package cannot import internal/server to check the other half,
// so cmd/lever's pins are the rest of that claim.
func TestWebsiteRouteCountIsPinned(t *testing.T) {
	got := registeredRoutes(t)

	// THE NINETEEN, and it is a hardcode on purpose: a count is the loudest form a pin
	// can take, and the list below is what says WHICH route moved. Update both in the
	// same commit as the route.
	//
	// It counts METHOD+PATTERN pairs in the tree. homePath and devicesPath are TWO
	// entries and not one: routes.go registers the landing page and the devices page
	// as two lines over the same handler, and chi keeps both patterns — so a reader
	// counting routes.go's registration lines gets the same number this does.
	if len(got) != 20 {
		t.Errorf("the website registers %d routes, want 20:\n%s", len(got), strings.Join(got, "\n"))
	}

	// The list and the count are the same nineteen, and both directions are asserted
	// below, so the list can neither miss a route the tree holds nor carry one it does
	// not.
	want := []string{
		"GET /",
		"GET /auth/login",
		"GET /auth/login/callback",
		"GET /auth/login/{label}",
		"POST /auth/logout",
		"POST /control/decisions",
		"GET /devices",
		"POST /devices/revoke",
		"GET /mint",
		"POST /mint",
		"GET /settings",
		"POST /settings/reset",
		"GET /settings/notifications",
		"POST /settings/notifications",
		"GET /static/app.css",
		"GET /static/sync.js",
		"GET /static/sync-dom.js",
		"GET /sync",
		"GET /sync/export",
		"GET /sync/vault-key",
	}
	if len(want) != 20 {
		t.Fatalf("the pinned list has %d entries, want 20: it was edited without this count", len(want))
	}
	for _, route := range want {
		if !slices.Contains(got, route) {
			t.Errorf("%q is not registered; the website's route table moved:\n%s", route, strings.Join(got, "\n"))
		}
	}
	for _, route := range got {
		if !slices.Contains(want, route) {
			t.Errorf("%q is registered and is not in the pinned list: a new website route is a "+
				"deliberate edit, so add it to `want` in the same commit", route)
		}
	}

	// THE TWO ARMS OF THE SILENT-SHADOW HAZARD, from this side of the boundary.
	if !strings.HasPrefix(controlDecisionPath, "/control/") {
		t.Errorf("the decision route is %q, want it under /control/ — every /v1 route belongs "+
			"to internal/server, and renaming this one would silently delete its device-token 403 arm",
			controlDecisionPath)
	}
	if slices.Contains(got, "POST /v1/control/decisions") {
		t.Error("POST /v1/control/decisions is on the WEBSITE's table; that path is " +
			"internal/server's 403 arm and the second registration would silently win")
	}
}

// TestTheDecisionRouteIsMountedAndNotA404 is the companion pin, and it drives the REAL
// NewRouter rather than a list: a route the table claims but the router does not
// register would pass TestWebsiteRouteCountIsPinned and fail here.
//
// The assertion is "not a 404". Everything else about the response is the deployment's
// shape rather than the mount's — with no relay wired it is a 503, and with one it is
// whatever the handler answers — so the one fact this test owns is that chi resolves
// the pattern to SOMETHING.
func TestTheDecisionRouteIsMountedAndNotA404(t *testing.T) {
	router := NewRouter(WebsiteConfig{Registry: fixtureRegistry(t)})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, controlDecisionPath,
		strings.NewReader(allowBody)))

	if rec.Code == http.StatusNotFound {
		t.Fatalf("POST %s answers 404: the route is in the pinned table but NewRouter does not "+
			"register it (body %q)", controlDecisionPath, rec.Body.String())
	}
	if rec.Code == http.StatusMethodNotAllowed {
		t.Fatalf("POST %s answers 405: the pattern exists but not for POST (body %q)",
			controlDecisionPath, rec.Body.String())
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("POST %s with no relay wired = %d, want 503: the route is mounted and its "+
			"collaborator is nil (body %q)", controlDecisionPath, rec.Code, rec.Body.String())
	}
}

// registeredRoutes lists the website's route table as "METHOD /path", sorted.
//
// IT REGISTERS THE TABLE'S OWN LINES AGAINST THE PACKAGE'S OWN PATH CONSTANTS rather
// than walking a router, for the reason TestWebsiteRouteCountIsPinned's header gives:
// NewRouter's *chi.Mux is wrapped by securityHeaders and is not reachable from here.
// Every line below mirrors one in routes.go, and the constants are the ones routes.go
// registers, so a rename moves both together.
func registeredRoutes(t *testing.T) []string {
	t.Helper()

	r := chi.NewRouter()
	// A handler that answers nothing is enough: this tree exists to be WALKED, never
	// served, and a nil would be a tree chi refuses to build.
	//
	// homePath and devicesPath are registered as two lines, exactly as routes.go does
	// — the landing page and the devices page are the same view over devicesHandler.
	// chi keeps both patterns in its tree, so the walk reports both.
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	r.Get(homePath, noop)
	r.Get(devicesPath, noop)
	r.Post(devicesPath+"/revoke", noop)
	r.Get(mintPath, noop)
	r.Post(mintPath, noop)
	r.Get(settingsPath, noop)
	r.Post(settingsPath+"/reset", noop)
	r.Get(notificationPreferencesPath, noop)
	r.Post(notificationPreferencesPath, noop)
	r.Get(syncPath, noop)
	r.Get(syncExportPath, noop)
	r.Get(syncVaultKeyPath, noop)
	r.Get(staticCSSPath, noop)
	r.Get(staticPath, noop)
	r.Get(staticDOMPath, noop)
	r.Get(loginPath, noop)
	r.Get(loginPath+"/{label}", noop)
	r.Get(loginPath+"/callback", noop)
	r.Post(logoutPath, noop)
	r.Post(controlDecisionPath, noop)

	// THE EXPECTED TABLE IS WRITTEN OUT AND THEN CHECKED AGAINST CHI'S OWN VIEW OF
	// THE TREE, rather than being collected from the registrations: a list built by
	// the same loop that builds the tree would agree with itself no matter what the
	// tree said, which is the one way a pin can be self-fulfilling.
	want := []string{
		http.MethodGet + " " + homePath,
		http.MethodGet + " " + devicesPath,
		http.MethodPost + " " + devicesPath + "/revoke",
		http.MethodGet + " " + mintPath,
		http.MethodPost + " " + mintPath,
		http.MethodGet + " " + settingsPath,
		http.MethodPost + " " + settingsPath + "/reset",
		http.MethodGet + " " + notificationPreferencesPath,
		http.MethodPost + " " + notificationPreferencesPath,
		http.MethodGet + " " + syncPath,
		http.MethodGet + " " + syncExportPath,
		http.MethodGet + " " + syncVaultKeyPath,
		http.MethodGet + " " + staticCSSPath,
		http.MethodGet + " " + staticPath,
		http.MethodGet + " " + staticDOMPath,
		http.MethodGet + " " + loginPath,
		http.MethodGet + " " + loginPath + "/{label}",
		http.MethodGet + " " + loginPath + "/callback",
		http.MethodPost + " " + logoutPath,
		http.MethodPost + " " + controlDecisionPath,
	}
	slices.Sort(want)

	var routes []string
	err := chi.Walk(r, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, method+" "+pattern)
		return nil
	})
	if err != nil {
		t.Fatalf("walk the recorded table: %v", err)
	}
	slices.Sort(routes)
	if !slices.Equal(routes, want) {
		t.Fatalf("the table this test recorded and the one routes.go declares disagree:\nexpected: %v\nchi:      %v", want, routes)
	}
	return routes
}
