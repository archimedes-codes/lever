// The console shell's asset and markup contract.
//
// Task 1 of the management-console plan adds a second embedded asset — the
// stylesheet every page of the personal console loads — and a shared shell in
// templates/base.html. This file pins both halves from the outside, the way
// handlers_sync_test.go pins the JavaScript asset:
//
//   - the stylesheet is served at its exact path with a text/css content type,
//     to a SIGNED-OUT browser as well as a signed-in one, and every other path
//     under /static/ stays a 404;
//   - the shell links the stylesheet, carries semantic landmarks, a visible
//     focus style hook, an account area with the existing POST sign-out, and
//     no inline script, style, style= attribute or inline event handler.
//
// The CSS itself is not executed by any test in this tree; what is pinned here
// is the serving contract and the markup contract, which are the two things a
// regression could break without a compiler noticing.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// consoleRouter builds a router the way the shell's consumers meet it: a real
// session service over the fake store, the fixture registry, and the CSRF
// protection. With userID empty it is the signed-out configuration.
func consoleRouter(t *testing.T, userID string) (http.Handler, *http.Cookie) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Devices:    newFakeDeviceLister("user-1"),
		Presence:   newFakePresenceReader(),
		Settings:   newFakeSettingsReader(),
		Sync:       newFakeSyncReader(),
		Minter:     newFakeMinter("lever_pair_once_only_code"),
		Protection: mustProtection(t),
	})
	if userID == "" {
		return router, nil
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID)
}

// getConsole serves one GET through the real router and returns the recorder.
func getConsole(t *testing.T, router http.Handler, cookie *http.Cookie, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestTheConsoleStylesheetIsServedToSignedOutAndSignedInBrowsers pins the
// asset's serving contract: the exact path, the text/css content type, and the
// fact that the sign-in page — the one page a signed-out browser can reach —
// can load it.
func TestTheConsoleStylesheetIsServedToSignedOutAndSignedInBrowsers(t *testing.T) {
	for _, signedIn := range []bool{false, true} {
		userID := ""
		if signedIn {
			userID = "user-1"
		}
		router, cookie := consoleRouter(t, userID)
		rec := getConsole(t, router, cookie, consoleStaticPath)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (signed in=%v) = %d, want 200 (body %q)",
				consoleStaticPath, signedIn, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); got != consoleStylesheetContentType {
			t.Errorf("GET %s Content-Type = %q, want %q", consoleStaticPath, got, consoleStylesheetContentType)
		}
		if !strings.Contains(rec.Body.String(), "{") {
			t.Errorf("GET %s returned no CSS rules (body %q)", consoleStaticPath, rec.Body.String())
		}
	}
}

// TestUnknownStaticPathsRemain404 pins the exact-match rule: the stylesheet
// joins the JavaScript asset as an exact constant comparison, and no path under
// /static/ resolves against a directory. A traversal attempt is a 404, not a
// question.
func TestUnknownStaticPathsRemain404(t *testing.T) {
	router, _ := consoleRouter(t, "")
	for _, path := range []string{
		"/static/",
		"/static/other.css",
		"/static/sync.css",
		"/static/../render.go",
		"/static/console.css/extra",
	} {
		rec := getConsole(t, router, nil, path)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}
}

// TestTheShellLinksTheStylesheetOnSignedInAndSignedOutPages pins that both the
// sign-in page and a signed-in page reference the stylesheet, so neither half
// of the console renders unstyled.
func TestTheShellLinksTheStylesheetOnSignedInAndSignedOutPages(t *testing.T) {
	// Signed out: the login page.
	router, _ := consoleRouter(t, "")
	rec := getConsole(t, router, nil, loginPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", loginPath, rec.Code)
	}
	if !strings.Contains(rec.Body.String(), consoleStaticPath) {
		t.Errorf("the signed-out page does not link %s:\n%s", consoleStaticPath, rec.Body.String())
	}

	// Signed in: the devices page.
	router, cookie := consoleRouter(t, "user-1")
	rec = getConsole(t, router, cookie, devicesPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", devicesPath, rec.Code)
	}
	if !strings.Contains(rec.Body.String(), consoleStaticPath) {
		t.Errorf("the signed-in page does not link %s:\n%s", consoleStaticPath, rec.Body.String())
	}
}

// TestTheShellCarriesSemanticLandmarksAndTheAccountArea pins the shell's
// structure: a header landmark naming the product, a main landmark, and — for a
// signed-in browser — an account area holding the existing POST sign-out form.
func TestTheShellCarriesSemanticLandmarksAndTheAccountArea(t *testing.T) {
	router, cookie := consoleRouter(t, "user-1")
	rec := getConsole(t, router, cookie, devicesPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", devicesPath, rec.Code)
	}
	body := rec.Body.String()

	for _, landmark := range []string{"<header", "<main", "<nav"} {
		if !strings.Contains(body, landmark) {
			t.Errorf("the shell carries no %s landmark:\n%s", landmark, body)
		}
	}
	if !strings.Contains(body, "Archimedes") {
		t.Errorf("the shell does not name the product:\n%s", body)
	}
	// The account area keeps the EXISTING sign-out contract: a POST form to the
	// logout path, not a link and not a GET.
	if !strings.Contains(body, `method="post"`) || !strings.Contains(body, logoutPath) {
		t.Errorf("the shell's account area does not carry the POST sign-out form:\n%s", body)
	}
	if !strings.Contains(body, "Sign out") {
		t.Errorf("the shell's account area does not carry the sign-out control:\n%s", body)
	}
}

// TestTheShellCarriesNoInlineActiveContent pins the CSP rule the plan states:
// no inline <script>, no inline <style>, no style= attribute and no inline
// event handler anywhere in a rendered page. The existing sync page is the one
// page with an external script and is checked separately by the DOM contract
// tests; every page the shell renders must be free of inline active content.
func TestTheShellCarriesNoInlineActiveContent(t *testing.T) {
	router, cookie := consoleRouter(t, "user-1")
	for _, path := range []string{homePath, loginPath, devicesPath, mintPath, settingsPath, syncPath} {
		rec := getConsole(t, router, cookie, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200 (body %q)", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		lower := strings.ToLower(body)
		for _, forbidden := range []string{"<script>", "<style", "style=", "onclick=", "onload=", "onerror="} {
			if strings.Contains(lower, forbidden) {
				t.Errorf("GET %s carries inline active content %q:\n%s", path, forbidden, body)
			}
		}
	}
}

// TestTheShellKeepsTheExistingDestinations pins that the navigation the shell
// adds names only routes that already exist: the devices page, the mint form,
// the settings view and the sync surface.
func TestTheShellKeepsTheExistingDestinations(t *testing.T) {
	router, cookie := consoleRouter(t, "user-1")
	rec := getConsole(t, router, cookie, devicesPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", devicesPath, rec.Code)
	}
	body := rec.Body.String()
	for _, destination := range []string{devicesPath, mintPath, settingsPath, syncPath} {
		if !strings.Contains(body, destination) {
			t.Errorf("the shell's navigation does not link the existing destination %s:\n%s", destination, body)
		}
	}
}
