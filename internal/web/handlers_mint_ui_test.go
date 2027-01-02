// The mint page's presentation tests.
//
// Task 3 of the management-console plan improves the pairing presentation
// without changing pairing scope, completion claims or secret rendering.
// These tests pin the new copy and the security invariants.
//
// UNVERIFIED: the committed desktop SyncSection.tsx pairing card could not be
// read from this repository (object 010a43f7 is not present), so the exact
// desktop copy is unverified. The web copy below is original.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// getMint serves GET /mint and returns the recorder.
func getMint(t *testing.T, router http.Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, mintPath, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// postMint serves POST /mint with the given device name.
func postMint(t *testing.T, router http.Handler, cookie *http.Cookie, deviceName string) *httptest.ResponseRecorder {
	t.Helper()
	form := strings.NewReader("device_name=" + deviceName)
	req := httptest.NewRequest(http.MethodPost, mintPath, form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestMintPageCarriesGuidedConnectCopy pins the guided connect copy on the
// form page: device-name guidance and a generic expiry/retry explanation.
func TestMintPageCarriesGuidedConnectCopy(t *testing.T) {
	minter := newFakeMinter("lever_pair_once_only_code")
	router, cookie, _ := mintRouter(t, minter, "user-1")
	rec := getMint(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /mint = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	lower := strings.ToLower(body)
	if !strings.Contains(lower, "device name") {
		t.Errorf("the mint form does not guide the device name:\n%s", body)
	}
	if !strings.Contains(lower, "expire") && !strings.Contains(lower, "expires") {
		t.Errorf("the mint form does not explain expiry generically:\n%s", body)
	}
}

// TestMintedCodePageCarriesSingleCodeDisplay pins that the code is rendered
// exactly once, in a <code> element, with no clipboard JavaScript.
func TestMintedCodePageCarriesSingleCodeDisplay(t *testing.T) {
	minter := newFakeMinter("lever_pair_once_only_code")
	router, cookie, _ := mintRouter(t, minter, "user-1")
	rec := postMint(t, router, cookie, "work-laptop")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /mint = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Count(body, "lever_pair_once_only_code") != 1 {
		t.Errorf("the code is not rendered exactly once:\n%s", body)
	}
	if !strings.Contains(body, "<code>lever_pair_once_only_code</code>") {
		t.Errorf("the code is not in a <code> element:\n%s", body)
	}
	if strings.Contains(body, "clipboard") {
		t.Errorf("the page carries clipboard JavaScript:\n%s", body)
	}
}

// TestMintPageCarriesRevokeConfirmation pins that the devices page offers a
// safe revoke confirmation using pure HTML.
func TestMintPageCarriesRevokeConfirmation(t *testing.T) {
	lister := newFakeDeviceLister("user-1",
		Device{ID: "d-1", Name: "work-laptop", CreatedAt: deviceTime()},
	)
	router, cookie := devicesRouter(t, lister, nil, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /devices = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "<details>") && !strings.Contains(body, "<summary>") {
		t.Errorf("the devices page carries no pure-HTML revoke confirmation:\n%s", body)
	}
}

// TestMintPageKeepsHeadings pins that the existing h1 copy is preserved.
func TestMintPageKeepsHeadings(t *testing.T) {
	minter := newFakeMinter("lever_pair_once_only_code")
	router, cookie, _ := mintRouter(t, minter, "user-1")
	rec := getMint(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /mint = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<h1>mint a pairing code</h1>") {
		t.Errorf("the mint page h1 changed:\n%s", rec.Body.String())
	}

	lister := newFakeDeviceLister("user-1")
	router, cookie = devicesRouter(t, lister, nil, "user-1")
	req := httptest.NewRequest(http.MethodGet, devicesPath, nil)
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /devices = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<h1>your devices</h1>") {
		t.Errorf("the devices page h1 changed:\n%s", rec.Body.String())
	}
}
