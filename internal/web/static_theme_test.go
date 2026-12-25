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
		"--md-sys-color-primary",
		"@media (prefers-color-scheme: dark)",
		"@media (prefers-reduced-motion: reduce)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("stylesheet does not carry %q", want)
		}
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
