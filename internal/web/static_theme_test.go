package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestThemeStylesheetIsServed pins the shared visual asset's public route and
// response contract. The sign-in page is public, so this asset must be public too.
func TestThemeStylesheetIsServed(t *testing.T) {
	router := NewRouter(WebsiteConfig{})
	req := httptest.NewRequest(http.MethodGet, "/static/app.css", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /static/app.css = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "text/css; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/css; charset=utf-8", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Errorf("Cache-Control = %q, want public, max-age=300", got)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"--md-sys-color-primary: #6750a4;",
		"--md-sys-color-surface: #fef7ff;",
		"--md-sys-color-secondary-container: #e8def8;",
		"--md-sys-color-primary: #d0bcff;",
		"--md-sys-color-surface: #181620;",
		"--md-sys-color-surface-container: #211f2b;",
		"--md-sys-color-surface-container-lowest: #111017;",
		"--md-sys-color-secondary-container: #4a4458;",
		"--md-sys-shape-corner-large-increased: 20px;",
		"--md-sys-shape-corner-extra-extra-large: 48px;",
		"cubic-bezier(0.42, 1.67, 0.21, 0.9)",
		"cubic-bezier(0.31, 0.94, 0.34, 1)",
		"@media (prefers-color-scheme: dark)",
		"@media (prefers-reduced-motion: reduce)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("stylesheet does not carry %q", want)
		}
	}
	if strings.Contains(body, "radial-gradient(") {
		t.Errorf("stylesheet should use Archimedes clean tonal surfaces, not radial-gradient background blobs")
	}
}

// TestSignedInNavigationRailHighlightsActivePage pins the Archimedes-style
// navigation rail across every signed-in view and confirms it stays off public
// unauthenticated pages.
func TestSignedInNavigationRailHighlightsActivePage(t *testing.T) {
	base := "https://lever.example.com"
	cases := []struct {
		page     string
		wantHref string
	}{
		{page: "devices.html", wantHref: base + "/devices"},
		{page: "mint.html", wantHref: base + "/mint"},
		{page: "sync.html", wantHref: base + "/sync"},
		{page: "settings.html", wantHref: base + "/settings"},
		{page: "notification_preferences.html", wantHref: base + "/settings/notifications"},
	}

	for _, tc := range cases {
		t.Run(tc.page, func(t *testing.T) {
			rendered, err := renderPage(tc.page, pageData{
				Human:   Human{ID: "user-1"},
				BaseURL: base,
			})
			if err != nil {
				t.Fatalf("renderPage(%q): %v", tc.page, err)
			}
			for _, dest := range cases {
				if !strings.Contains(rendered, `href="`+dest.wantHref+`"`) {
					t.Errorf("%q navigation rail missing destination %q", tc.page, dest.wantHref)
				}
			}
			wantActive := `href="` + tc.wantHref + `" aria-current="page"`
			if !strings.Contains(rendered, wantActive) {
				t.Errorf("%q does not mark %q active with aria-current=\"page\":\n%s", tc.page, tc.wantHref, rendered)
			}
			if got := strings.Count(rendered, `aria-current="page"`); got != 1 {
				t.Errorf("%q marks %d nav items active, want exactly 1", tc.page, got)
			}
		})
	}

	login, err := renderPage("login.html", pageData{BaseURL: base})
	if err != nil {
		t.Fatalf("renderPage(login.html): %v", err)
	}
	if strings.Contains(login, `class="nav-rail"`) {
		t.Errorf("login.html must not render the signed-in navigation rail:\n%s", login)
	}
}

// TestFixedMessagePagesUseThemeStylesheet pins the fixed-message shell too: the
// login page's public asset route must also style session and deployment errors.
func TestFixedMessagePagesUseThemeStylesheet(t *testing.T) {
	rec := httptest.NewRecorder()
	respondHTML(rec, http.StatusServiceUnavailable, "temporarily unavailable")
	body := rec.Body.String()
	if !strings.Contains(body, `href="/static/app.css"`) {
		t.Errorf("fixed message page does not load the shared theme: %s", body)
	}
	if !strings.Contains(body, `class="message-card card-accent"`) || !strings.Contains(body, "temporarily unavailable") {
		t.Errorf("fixed message page does not preserve its message in the themed shell: %s", body)
	}
}

// TestEveryTemplateLinksThemeStylesheet pins the shared shell: every page uses
// the same external stylesheet, with no inline CSS or remote font dependency.
func TestEveryTemplateLinksThemeStylesheet(t *testing.T) {
	pages := []string{"login.html", "devices.html", "mint.html", "settings.html", "sync.html", "notification_preferences.html"}
	for _, page := range pages {
		t.Run(page, func(t *testing.T) {
			rendered, err := renderPage(page, pageData{BaseURL: "https://lever.example.com"})
			if err != nil {
				t.Fatalf("renderPage(%q): %v", page, err)
			}
			want := `<link rel="stylesheet" href="https://lever.example.com/static/app.css">`
			if !strings.Contains(rendered, want) {
				t.Errorf("rendered %q does not carry %s:\n%s", page, want, rendered)
			}
			if strings.Contains(rendered, "<style") {
				t.Errorf("rendered %q carries inline CSS; use the shared external asset", page)
			}
		})
	}
}

// TestDataTablesCarryResponsiveTableHooks pins the presentation hooks used by
// the compact CSS layout without changing the table cells' existing test contract.
func TestDataTablesCarryResponsiveTableHooks(t *testing.T) {
	devices, err := renderPage("devices.html", pageData{
		Devices:  []Device{{ID: "d-1", Name: "laptop"}},
		Presence: []Presence{{DeviceID: "d-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(devices, `class="data-table devices-table" data-presence="true"`) {
		t.Errorf("devices table lacks its responsive hooks:\n%s", devices)
	}

	records, err := renderPage("sync.html", pageData{Sync: &SyncManifest{
		Records: []SyncRecordSummary{{RecordID: "rec-1"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(records, `class="data-table records-table"`) {
		t.Errorf("records table lacks its responsive hook:\n%s", records)
	}
}

// TestSyncStatusNodeExistsInEveryManifestState pins the browser asset's status
// seam. The unlock form is conditional, but status reporting is not.
func TestSyncStatusNodeExistsInEveryManifestState(t *testing.T) {
	for _, tc := range []struct {
		name     string
		manifest *SyncManifest
	}{
		{name: "no records", manifest: &SyncManifest{}},
		{name: "records without vault key", manifest: &SyncManifest{Records: []SyncRecordSummary{{RecordID: "rec-1"}}}},
		{name: "records with vault key", manifest: &SyncManifest{
			Records: []SyncRecordSummary{{RecordID: "rec-1"}}, HasVaultKey: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rendered, err := renderPage("sync.html", pageData{Sync: tc.manifest})
			if err != nil {
				t.Fatalf("renderPage: %v", err)
			}
			if got := strings.Count(rendered, `id="sync-status"`); got != 1 {
				t.Errorf("sync-status occurs %d times, want exactly one:\n%s", got, rendered)
			}
		})
	}
}
