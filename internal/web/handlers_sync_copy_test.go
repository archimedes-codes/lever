// The sync page's copy tests for Task 4.
//
// The page must explain, in plain language, what a download contains and why
// current records are not backup history. No plaintext, wrapped key or
// historical success is exposed.
package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// getSync serves GET /sync and returns the recorder.
func getSync(t *testing.T, router http.Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, syncPath, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestSyncPageExplainsDownloadContainsCiphertext pins that the page tells the
// user what the export file holds.
func TestSyncPageExplainsDownloadContainsCiphertext(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	rec := getSync(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sync = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	lower := strings.ToLower(body)
	if !strings.Contains(lower, "ciphertext") {
		t.Errorf("the page does not say the download is ciphertext:\n%s", body)
	}
}

// TestSyncPageExplainsNotBackupHistory pins that the page distinguishes
// current records from historical backups.
func TestSyncPageExplainsNotBackupHistory(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	rec := getSync(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sync = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	lower := strings.ToLower(body)
	if !strings.Contains(lower, "backup") {
		t.Errorf("the page does not mention backups:\n%s", body)
	}
}

// TestSyncPageExplainsTimeZoneAndKeyState pins the plain-language notes for
// timestamps and the in-tab key lifecycle.
func TestSyncPageExplainsTimeZoneAndKeyState(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	reader.setVaultKey(SyncManifest{HasVaultKey: true, KDFParams: `{"iterations":600000}`, KDFVersion: 1, KDFSalt: "cw=="})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	rec := getSync(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sync = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Times are shown in UTC",
		"The key stays in this tab until you select Lock or reload the page",
		"signing out does not clear it",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the sync page does not carry %q:\n%s", want, body)
		}
	}
}

// TestSyncPageExplainsTruncationAndExportLimit pins the two existing bounds:
// the manifest displays at most 5,000 rows and one export accepts 500 ids.
func TestSyncPageExplainsTruncationAndExportLimit(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	reader.setTruncated(true)
	router, cookie, _ := syncRouter(t, reader, "user-1")
	rec := getSync(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sync = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"showing the first 1 of more", "at most 5,000 records", "at most 500 records"} {
		if !strings.Contains(body, want) {
			t.Errorf("the sync page does not carry %q:\n%s", want, body)
		}
	}
}

// TestSyncPageKeepsExistingDOMIds pins that the sync.js DOM contract is
// unchanged.
func TestSyncPageKeepsExistingDOMIds(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 100, UpdatedAt: syncTime()})
	reader.setVaultKey(SyncManifest{
		HasVaultKey: true,
		KDFParams:   `{"iterations":600000}`,
		KDFSalt:     "cw==",
	})
	router, cookie, _ := syncRouter(t, reader, "user-1")
	rec := getSync(t, router, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sync = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, id := range []string{
		"sync-kdf-params", "sync-kdf-version", "sync-kdf-salt",
		"sync-password", "sync-unlock", "sync-lock", "sync-open", "sync-status",
	} {
		if !strings.Contains(body, `id="`+id+`"`) {
			t.Errorf("the page lost DOM id %q:\n%s", id, body)
		}
	}
}
