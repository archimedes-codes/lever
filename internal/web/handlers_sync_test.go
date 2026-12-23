// The total-sync browser surface's RECORD tests: the metadata table carries metadata and no
// payload. The export/download tests and their export-only helpers are in
// handlers_sync_export_test.go.
//
// THE VAULT-KEY AND ASSET TESTS ARE IN handlers_sync_vault_test.go — what the page renders about
// the derivation inputs and the unlock control, what the served asset looks like, and the rule
// that static/sync.js never hardcodes an iteration count. They came out of this file when it
// crossed AGENTS.md's 600-line breakpoint, and they went to the file named for their subject
// rather than staying here as a fourth subject in a pile.
//
// THE SHAPE ASSERTIONS ARE THE ONES THAT MATTER HERE, and they are assertions rather than
// comments for a reason. Everything else in this file checks a value;
// TestBrowseNeverCarriesARecordPayload checks that a TYPE has no field a payload could live in —
// the same argument settings_view.go makes about SettingsStatus — and unlike a value check it
// cannot be defeated by a fixture that happens to hold the right value.
//
// THE MANIFEST'S CAP IS ANOTHER SUBJECT AND ITS TEST IS IN handlers_sync_manifest_test.go.
// "the rows are metadata", "the download is ciphertext" and "the read is capped and the page says
// so" are separate subjects, and AGENTS.md's answer to a file that grows past its breakpoint is
// the split in the same commit that grows it. The cuts are PURE MOVES: tests, helpers and the
// fake's truncation field and setter went together and nothing else changed.
//
// The fake is deliberately a Map keyed by owner, the shape fakeDeviceLister and
// fakeSettingsReader already use, because several acceptance criteria are about the ARGUMENT the
// handler passes down: the manifest is read for the caller's id and the export is scoped to the
// caller's id, and neither is observable except through the fake.
package web

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// syncTime returns the fixed timestamp the fixtures read at.
func syncTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

// The export/download tests and their export-only helpers live in
// handlers_sync_export_test.go. This file keeps the shared fake, router and browse-table
// assertions. exportURL lives with the export tests and remains package-visible to the
// unauthenticated, nil-reader and log-hygiene tests that also build export requests.

// fakeSyncReader is an in-memory SyncReader keyed by owner, recording the id every call was made
// with. Its manifest half CANNOT hold a payload — a web.SyncManifest's Records field is
// []SyncRecordSummary, four scalar fields, no ciphertext — which is the first half of
// TestBrowseNeverCarriesARecordPayload's proof rather than an omission; the blobs live behind the
// SECOND method, which browse never calls.
type fakeSyncReader struct {
	mu          sync.Mutex
	records     map[string][]SyncRecordSummary // owner user id -> metadata rows
	blobs       map[string][]SealedRecord      // owner user id -> sealed rows
	manifests   []string                       // the user ids SyncManifestFor was asked about
	sealReads   []sealedReadCall               // the (userID, recordIDs) pairs SealedRecords was asked about
	manifestErr error
	sealErr     error

	// vault is the derivation inputs SyncManifestFor answers, and it is a POINTER
	// so "no wrapped key" is representable: a nil pointer means the human never
	// enrolled, which is the case that hides the unlock control. A zero-value
	// SyncManifest cannot say that, because an empty KDFParams and a missing row
	// would look alike.
	vault *SyncManifest

	// wrapped is what WrappedVaultKeyFor answers, keyed by owner: the base64
	// wrapped key and whether a row exists. It is a SEPARATE map from vault on
	// purpose — the manifest's derivation inputs and the delivery route's key
	// are two reads of one row, and the fake must be able to answer them
	// independently, the way the store's ReadVaultKey and ReadWrappedVaultKey
	// are two statements. A nil entry means "no row", which is the miss the
	// delivery route reports as has_vault_key false with an empty wrapped_key.
	wrapped map[string]wrappedVaultKey
	// wrappedReads records every user id WrappedVaultKeyFor was asked about, so
	// a test can assert the delivery was scoped to the caller.
	wrappedReads []string
	// wrappedErr is the error WrappedVaultKeyFor answers, for the read-failure
	// arm. It is a field rather than a per-owner value because the failure is a
	// property of the store, not of one human.
	wrappedErr error

	// truncated is what the store's manifest read reported as "the table holds
	// more than this read may return". It is a FIELD RATHER THAN a derived value
	// because deriving it from len(records) would be the exact inference the flag
	// exists to replace: a count against a cap cannot tell "exactly at the cap"
	// from "past it".
	truncated bool
}

// sealedReadCall is one SealedRecords request as the fake recorded it.
type sealedReadCall struct {
	userID    string
	recordIDs []string
}

// wrappedVaultKey is one entry of fakeSyncReader's wrapped map: the base64
// wrapped key the delivery route answers with, and whether the row exists.
type wrappedVaultKey struct {
	key   string
	found bool
}

// newFakeSyncReader builds an empty fake: no owner has synced.
func newFakeSyncReader() *fakeSyncReader {
	return &fakeSyncReader{
		records: map[string][]SyncRecordSummary{},
		blobs:   map[string][]SealedRecord{},
		wrapped: map[string]wrappedVaultKey{},
	}
}

// setManifest seeds one owner's metadata rows, which CANNOT hold a payload — SyncRecordSummary is
// four scalar fields — the shape half of TestBrowseNeverCarriesARecordPayload.
func (f *fakeSyncReader) setManifest(userID string, rows ...SyncRecordSummary) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[userID] = rows
}

// setBlobs seeds one owner's sealed rows.
func (f *fakeSyncReader) setBlobs(userID string, rows ...SealedRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blobs[userID] = rows
}

// setVaultKey seeds the derivation inputs the page renders into its hidden nodes:
// the params, the KDF generation and the salt, which is three inputs rather than
// two because docs/api-v1.md section 9 has a client read `kdf_version` BEFORE
// `kdf_params` to know whether it can derive from this row at all. A nil manifest
// leaves the fake answering "no wrapped key", which is the state that hides the
// unlock control.
func (f *fakeSyncReader) setVaultKey(manifest SyncManifest) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vault = &manifest
}

// setWrappedKey seeds the wrapped key the delivery route answers for one owner:
// the base64 text and whether the row exists. A owner with no entry answers the
// miss — "" and false — which is the state a human who never enrolled arrives
// in. The key is base64 TEXT, not raw bytes, because
// web.SyncReader.WrappedVaultKeyFor's wrappedKey is a string by contract: the
// adapter base64's the store's bytes, and the fake must answer in the seam's
// own encoding rather than in the store's.
func (f *fakeSyncReader) setWrappedKey(userID, key string, found bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wrapped[userID] = wrappedVaultKey{key: key, found: found}
}

// setTruncated seeds the flag the store's manifest read returns for "the table
// holds more rows than the read may carry", which is what the page's truncation
// sentence is rendered from.
func (f *fakeSyncReader) setTruncated(truncated bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.truncated = truncated
}

// SyncManifestFor returns the owner's metadata; a user with no rows gets an empty slice and no
// error, which is the contract web.SyncReader documents and the reason the page has an empty
// state rather than a 500.
func (f *fakeSyncReader) SyncManifestFor(_ context.Context, userID string) (SyncManifest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.manifests = append(f.manifests, userID)
	if f.manifestErr != nil {
		return SyncManifest{}, f.manifestErr
	}
	rows := f.records[userID]
	manifest := SyncManifest{Records: rows, Truncated: f.truncated}
	if f.vault != nil {
		// The vault-key fields ride on the SAME manifest rather than on a second
		// call: web.SyncManifest carries them, and a browser needs the rows and
		// the derivation inputs from one render.
		manifest.HasVaultKey = f.vault.HasVaultKey
		manifest.KDFParams = f.vault.KDFParams
		manifest.KDFVersion = f.vault.KDFVersion
		manifest.KDFSalt = f.vault.KDFSalt
	}
	return manifest, nil
}

// SealedRecords returns the owner's blobs for the requested ids, recording the pair so a test
// can assert the export was scoped to the caller.
func (f *fakeSyncReader) SealedRecords(_ context.Context, userID string, recordIDs []string) ([]SealedRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sealReads = append(f.sealReads, sealedReadCall{userID: userID, recordIDs: append([]string{}, recordIDs...)})
	if f.sealErr != nil {
		return nil, f.sealErr
	}
	wanted := map[string]bool{}
	for _, id := range recordIDs {
		wanted[id] = true
	}
	out := []SealedRecord{}
	for _, row := range f.blobs[userID] {
		if wanted[row.RecordID] {
			out = append(out, row)
		}
	}
	return out, nil
}

// WrappedVaultKeyFor returns the owner's wrapped key and whether the row
// exists, recording the id every call was made with so a test can assert the
// delivery was scoped to the caller. A owner with no entry gets the miss — ""
// and false and no error — which is the contract web.SyncReader documents and
// the reason the route reports has_vault_key false rather than a 500. A store
// failure is wrappedErr, and the handler answers its fixed 500 for it.
func (f *fakeSyncReader) WrappedVaultKeyFor(_ context.Context, userID string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wrappedReads = append(f.wrappedReads, userID)
	if f.wrappedErr != nil {
		return "", false, f.wrappedErr
	}
	entry := f.wrapped[userID]
	return entry.key, entry.found, nil
}

// syncRouter builds a router with a signed-in session for userID and a sync reader, logging
// through a buffer the test can inspect. An empty userID means "no session".
func syncRouter(t *testing.T, reader SyncReader, userID string) (http.Handler, *http.Cookie, *logBuffer) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	logBuf := newLogBuffer()
	router := NewRouter(WebsiteConfig{
		Registry: fixtureRegistry(t),
		Sessions: sessionsSvc,
		Sync:     reader,
		// Protection is mounted so the router is built the way production builds it, even
		// though no route here is a POST: without it this would not be the router a browser
		// meets.
		Protection: mustProtection(t),
		Logger:     logBuf.Logger(),
	})
	if userID == "" {
		return router, nil, logBuf
	}
	sessionID := fakeSessionIDFor(t, sessions, userID)
	return router, sessionCookieHeader(t, sessionID), logBuf
}

// TestNilSyncReaderIs503 is the taxonomy's 503 case — the handler is real and the
// collaborator is nil. It is the FIRST statement on all three routes, before any parameter is
// read, so the export answers 503 rather than 400 even with no record ids at all.
func TestNilSyncReaderIs503(t *testing.T) {
	router, cookie, _ := syncRouter(t, nil, "user-1")
	for _, path := range []string{syncPath, exportURL(), exportURL("rec-1")} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s with a nil reader = %d, want 503 (body %q)", path, rec.Code, rec.Body.String())
		}
	}
}

// TestUnauthenticatedRequestCannotBrowse: the page and the export both sit behind
// RequireHumanSession, so a browser with no session is sent to login — the middleware's
// 401-with-Location contract, not the handler's — and neither a metadata row nor a sealed blob is
// in the response.
func TestUnauthenticatedRequestCannotBrowse(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-secret", Version: 4, Size: 2300, UpdatedAt: syncTime()})
	reader.setBlobs("user-1", SealedRecord{RecordID: "rec-secret", Nonce: "bm9uY2U=", Payload: "YmxvYg=="})
	router, _, _ := syncRouter(t, reader, "")
	for _, path := range []string{syncPath, exportURL("rec-secret")} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s unauthenticated = %d, want 401", path, rec.Code)
		}
		if got := rec.Header().Get("Location"); got != loginPath {
			t.Errorf("GET %s Location = %q, want the login path", path, got)
		}
		if strings.Contains(rec.Body.String(), "rec-secret") {
			t.Errorf("the unauthenticated response carried a record id:\n%s", rec.Body.String())
		}
	}
	if len(reader.manifests) != 0 || len(reader.sealReads) != 0 {
		t.Errorf("the unauthenticated requests reached the reader: manifests %v, reads %v", reader.manifests, reader.sealReads)
	}
}

// TestBrowseNeverCarriesARecordPayload is a SHAPE assertion rather than a value one, and that is
// the point: web.SyncManifest has no field a sealed blob could live in, so the seam the browse
// route calls cannot return one whatever an implementation does. The rendered page is the
// behavioural half of the same claim.
func TestBrowseNeverCarriesARecordPayload(t *testing.T) {
	const payloadSentinel = "SEALEDBLOBSENTINEL-MUST-NOT-REACH-A-BROWSE-PAGE"
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 7, Size: 2304, UpdatedAt: syncTime()})
	// The blob exists in the fake, so if the browse route reached for it the page would show
	// it. It does not: the route calls only SyncManifestFor.
	reader.setBlobs("user-1", SealedRecord{
		RecordID: "rec-1",
		Nonce:    base64.StdEncoding.EncodeToString([]byte("0123456789AB")),
		Payload:  payloadSentinel,
	})
	router, cookie, logBuf := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, syncPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, payloadSentinel) {
		t.Errorf("the browse page carried a sealed payload:\n%s", body)
	}
	if strings.Contains(logBuf.String(), payloadSentinel) {
		t.Errorf("the browse log line carried a sealed payload:\n%s", logBuf.String())
	}
	// The metadata IS there, so the absence above is not a page that rendered nothing.
	if !strings.Contains(body, "rec-1") {
		t.Errorf("the browse page does not show the caller's record id:\n%s", body)
	}
	if !strings.Contains(body, "2304") {
		t.Errorf("the browse page does not show the caller's sealed size:\n%s", body)
	}
	if len(reader.sealReads) != 0 {
		t.Errorf("the browse route read sealed records: %+v", reader.sealReads)
	}
}

// TestBrowseRendersTheEmptyStateAndTheManifestIsScopedToTheCaller: a human with no records sees
// prose rather than a table of empty cells, and the manifest is read for the CALLER's id — the
// scoping rule the devices page and the settings view state, and the only place an owner is
// decided.
func TestBrowseRendersTheEmptyStateAndTheManifestIsScopedToTheCaller(t *testing.T) {
	reader := newFakeSyncReader()
	router, cookie, _ := syncRouter(t, reader, "user-1")
	req := httptest.NewRequest(http.MethodGet, syncPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no records = %d, want 200 (body %q)", syncPath, rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "You have not synced any records yet.") {
		t.Errorf("the empty state's prose is missing:\n%s", body)
	}
	if strings.Contains(body, "<table") {
		t.Errorf("the empty state is rendered as a table rather than prose:\n%s", body)
	}
	if len(reader.manifests) != 1 || reader.manifests[0] != "user-1" {
		t.Errorf("manifest reads = %v, want exactly one for the caller's id", reader.manifests)
	}
}
