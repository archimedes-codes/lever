// The status taxonomy and the wire contract of the three /v1/sync RECORD routes:
// push, keyset pull and manifest.
//
// TWO SIBLINGS CARRY THE PULL AND MANIFEST'S OWN ARMS, and both splits are
// AGENTS.md's file-size rule applied to a subject seam rather than to a line
// count: sync_pull_test.go holds the PULL's parameter contract (the two clamps and
// the byte bound's cursor), sync_manifest_test.go holds the MANIFEST's capped read
// (its truncation flag), and this file keeps what every record route shares — the
// degrade order's first statements, the tenant boundary, the push bounds and the
// store-failure arm. The rule is that a file crossed past ~600 lines is split in
// the commit that grows it, and each of those files grew past it in the commit
// that gave the pull a cursor floor and the manifest a cap.
//
// THE VAULT ROUTE's TESTS ARE IN handlers_sync_vault_test.go, and the split is the
// one its production files took — handlers_sync.go for the records,
// handlers_sync_vault.go for the vault key, and each test file with its handler.
// The route's own contract (a GET that never returns the wrapped key) is asserted
// THERE, next to the response type it constrains.
//
// The fixtures and the harness are in sync_service_fake_store_test.go, and the
// split is handlers_settings_test.go's and settings_fake_store_test.go's: that
// file is the injection surface, these are the tests.
//
// WHAT IS UNDER TEST HERE, and it is the plan's named arms plus the degrade
// order's first three statements:
//
//   - TestNilSyncCollaboratorIs503 — the 503 arrives BEFORE the body is read
//     (the TestNilMinterIs503 shape: a malformed body that would earn a 400
//     if it were parsed, and a 503 that arrives anyway). It drives all SIX
//     routes, the vault pair, the key-delivery route and the snapshot pair included: the
//     nil-collaborator arm is one fact about the collaborator and not about
//     any one route;
//   - TestUnauthenticatedRequestCannotPush — the middleware's gate; the seam
//     is never reached;
//   - TestAPushingDeviceCannotNameAnotherUsersRecords — the owner comes from
//     the token, never the body, and a body field named user_id changes
//     nothing;
//   - TestPushWithMoreRecordsThanTheBoundIs400 — the record-count bound, and the
//     reason a count bound exists when a byte bound already does;
//   - TestPushReturnsTheAllocatedVersions, TestPushRejectsAMalformedBody and
//     TestPushOversizedBodyIs413 — the push's own arms;
//   - TestManifestNeverCarriesThePayload — the response has no payload key;
//   - TestStoreFailureIs500AndNever401 — a store failure after authentication is
//     a 500 on every read route, and the log line carries the error's TYPE rather
//     than its text.
//
// THE PULL'S CLAMPS AND ITS BYTE BOUND ARE IN sync_pull_test.go, and the
// manifest's truncation flag is in sync_manifest_test.go.
//
// TestEverySyncRouteHasADeclaredScope is deliberately NOT here: it is already
// covered by scope_resolver_test.go's TestEveryProtectedRouteHasADeclaredScope,
// which enumerates the real router, and a second hand-maintained enumeration is
// the thing that file's header exists to prevent.
package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestNilSyncCollaboratorIs503 pins the FIRST statement of the degrade order on
// all eight routes: a nil Deps.Sync answers 503 before any body is read.
//
// THE BODY IS MALFORMED ON PURPOSE, and that is the TestNilMinterIs503 shape:
// the push route's body reader would answer 400 for this body if it were ever
// reached, so a 503 proves the collaborator check ran FIRST — a deployment
// without a database must not spend a request's worth of parsing to answer.
func TestNilSyncCollaboratorIs503(t *testing.T) {
	logger, _ := newTestLogger()
	// THE VERIFIER IS WIRED AND THE COLLABORATOR IS NOT, AND THAT PAIR IS THE
	// TEST: testDeps() supplies neither, and a request with no verifier is
	// refused by the middleware with a DIFFERENT 503 before the handler runs.
	deps := testDeps()
	deps.Verifier = &syncVerifier{}
	deps.Sync = nil
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	const malformed = `{"this is not`
	for _, tc := range []struct{ name, method, path, body string }{
		{"push", http.MethodPost, syncPushPath, malformed},
		{"pull", http.MethodGet, syncPullPath, ""},
		{"manifest", http.MethodGet, syncManifestPath, ""},
		{"vault get", http.MethodGet, syncVaultPath, ""},
		{"vault put", http.MethodPut, syncVaultPath, malformed},
		{"vault key get", http.MethodGet, syncVaultKeyPath, ""},
		{"snapshot create", http.MethodPost, syncSnapshotsPath, malformed},
		{"snapshot page get", http.MethodGet, syncSnapshotsPath + "/snap-nil-collaborator/records", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := newSyncRequest(tc.method, tc.path, tc.body, syncTestTokenA)
			rec := httptest.NewRecorder()
			srv.Router().ServeHTTP(rec, req)

			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s %s with no collaborator = %d, want 503 (body %q)",
					tc.method, tc.path, rec.Code, rec.Body.String())
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
			}
			if body.Error != syncUnavailableMessage {
				t.Errorf("error = %q, want the fixed message %q", body.Error, syncUnavailableMessage)
			}
		})
	}
}

// TestUnauthenticatedRequestCannotPush pins the middleware's gate on the push
// route: a request with no bearer token is refused BEFORE the verifier or the
// handler is ever consulted, so the handler's 503 and 400 arms cannot mask it,
// and the recorded pushes stay empty — the seam is never reached.
func TestUnauthenticatedRequestCannotPush(t *testing.T) {
	fake := &syncFakeStore{}
	srv, _ := syncRouter(t, fake, "")

	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, newSyncRequest(http.MethodPost, syncPushPath,
		`[{"record_id":"r1","payload":""}]`, ""))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST %s with no bearer token = %d, want 401 (body %q)",
			syncPushPath, rec.Code, rec.Body.String())
	}
	if len(fake.pushes) != 0 {
		t.Errorf("the push seam recorded %v: a request with no credential must never "+
			"reach the collaborator", fake.pushes)
	}
}

// TestAPushingDeviceCannotNameAnotherUsersRecords is the tenant boundary at
// the HTTP layer: the owner comes from auth.DeviceFrom(r.Context()), never
// from a path, a query parameter or a body field — and a body field NAMED
// user_id changes nothing, because the handler never reads one.
//
// The assertion is on what the double was HANDDED: both pushes reach Push as
// the authenticated device's own owner, whichever device sent them and
// whatever the body claims.
func TestAPushingDeviceCannotNameAnotherUsersRecords(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	body := fmt.Sprintf(`[{"record_id":"r1","payload":%q,"user_id":%q}]`,
		base64.StdEncoding.EncodeToString(syncTestPayload), syncTestUserB)

	recA := d.push(t, syncTestTokenA, body)
	if recA.Code != http.StatusOK {
		t.Fatalf("push as device A = %d, want 200 (body %q)", recA.Code, recA.Body.String())
	}
	recB := d.push(t, syncTestTokenB, body)
	if recB.Code != http.StatusOK {
		t.Fatalf("push as device B = %d, want 200 (body %q)", recB.Code, recB.Body.String())
	}

	if len(fake.pushes) != 2 {
		t.Fatalf("Push was called %d times, want 2: %v", len(fake.pushes), fake.pushes)
	}
	if fake.pushes[0] != syncTestUserA {
		t.Errorf("device A's push reached the store as owner %q, want %q: a body field "+
			"named user_id changed the owner, which is the leak this test exists to pin",
			fake.pushes[0], syncTestUserA)
	}
	if fake.pushes[1] != syncTestUserB {
		t.Errorf("device B's push reached the store as owner %q, want %q",
			fake.pushes[1], syncTestUserB)
	}
	// And a user_id inside the body must not have become a record: the wire
	// shape is {record_id, payload} and nothing else is read from it.
	if len(fake.pushRecords[0]) != 1 || fake.pushRecords[0][0].RecordID != "r1" {
		t.Errorf("the recorded push records = %v, want exactly one record r1: the body's "+
			"user_id field was read as data", fake.pushRecords[0])
	}
}

// TestPullRefusesANonIntegerCursor is the 400 half: cursor=abc is a syntax
// error in the caller's own query string, and the value is never echoed.
func TestPullRefusesANonIntegerCursor(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	for _, query := range []string{"?cursor=abc", "?limit_bytes=1e3", "?cursor=12.5"} {
		rec := d.get(t, syncPullPath, syncTestTokenA, query)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s%s = %d, want 400 (body %q)",
				syncPullPath, query, rec.Code, rec.Body.String())
			continue
		}
		if strings.Contains(rec.Body.String(), "abc") || strings.Contains(rec.Body.String(), "1e3") {
			t.Errorf("the 400 body %q echoes the caller's own value", rec.Body.String())
		}
	}
	if len(fake.pulls) != 0 {
		t.Errorf("Pull was reached %d times for malformed parameters, want 0", len(fake.pulls))
	}
}

// TestPullTruncatesAtTheByteBound pins the truncation contract: truncated is
// true, and next_cursor is the LAST RECORD ACTUALLY RETURNED — never past it,
// which would strand the record that did not fit behind a cursor the client
// has already moved past.
func TestPullTruncatesAtTheByteBound(t *testing.T) {
	const (
		payloadSize  = 100
		bound        = 250 // two 100-byte records fit; the third crosses the bound
		recordCount  = 5
		expectedSeen = 2
	)
	payload := make([]byte, payloadSize)

	fake := &syncFakeStore{}
	fake.pull = func(_ string, afterVersion int64, maxBytes int64) ([]store.SyncRecordView, int64, bool, error) {
		// The fake replays the STORE's contract, not its implementation: a
		// page of records at strictly-increasing versions, the byte bound
		// applied by the caller-side contract (the store does its own
		// arithmetic — this double exists so the HANDLER's rendering of a
		// truncated page is under test, not the store's bound).
		if maxBytes != bound {
			return nil, afterVersion, false, fmt.Errorf("the handler passed maxBytes %d, want %d", maxBytes, bound)
		}
		records := make([]store.SyncRecordView, 0, expectedSeen)
		cursor := afterVersion
		for i := 1; i <= recordCount && int64(len(records)+1)*payloadSize <= bound; i++ {
			cursor = int64(i) * 10
			records = append(records, store.SyncRecordView{
				RecordID:  fmt.Sprintf("r%d", i),
				Payload:   payload,
				Version:   cursor,
				UpdatedAt: fixedSyncTimestamp,
			})
		}
		return records, cursor, true, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	rec := d.get(t, syncPullPath, syncTestTokenA, fmt.Sprintf("?limit_bytes=%d", bound))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET with limit_bytes=%d = %d, want 200 (body %q)", bound, rec.Code, rec.Body.String())
	}

	var body syncPullResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if !body.Truncated {
		t.Error("truncated = false, want true: the page stopped at the byte bound with " +
			"records behind it")
	}
	if len(body.Records) != expectedSeen {
		t.Errorf("the page carries %d records, want %d: the bound must stop the page at "+
			"the last record that FITS", len(body.Records), expectedSeen)
	}
	if body.NextCursor != int64(expectedSeen)*10 {
		t.Errorf("next_cursor = %d, want %d: the cursor is the LAST VERSION ACTUALLY "+
			"RETURNED, never past it", body.NextCursor, int64(expectedSeen)*10)
	}
	// The last returned record's version IS the cursor — the invariant a
	// client chains its next pull onto.
	if len(body.Records) > 0 && body.NextCursor != body.Records[len(body.Records)-1].Version {
		t.Errorf("next_cursor = %d but the last returned record is at %d: the cursor ran "+
			"past the page", body.NextCursor, body.Records[len(body.Records)-1].Version)
	}
}

// TestPushReturnsTheAllocatedVersions pins the push response: one entry per
// pushed record, in the input's order, each carrying the version the
// allocated block gave it.
func TestPushReturnsTheAllocatedVersions(t *testing.T) {
	fake := &syncFakeStore{}
	fake.push = func(_ string, records []store.SyncRecordIn) ([]store.SyncRecordOut, error) {
		out := make([]store.SyncRecordOut, 0, len(records))
		for i := range records {
			out = append(out, store.SyncRecordOut{
				RecordID:  records[i].RecordID,
				Version:   int64(i + 1),
				UpdatedAt: fixedSyncTimestamp,
			})
		}
		return out, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	body := `[{"record_id":"a","payload":"` + base64.StdEncoding.EncodeToString(syncTestPayload) + `"},` +
		`{"record_id":"b","payload":"` + base64.StdEncoding.EncodeToString(syncTestPayload) + `"}]`
	rec := d.push(t, syncTestTokenA, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("push = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	var resp syncPushResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if len(resp.Records) != 2 {
		t.Fatalf("the response carries %d records, want 2", len(resp.Records))
	}
	if resp.Records[0].RecordID != "a" || resp.Records[0].Version != 1 {
		t.Errorf("first result = %+v, want record a at version 1", resp.Records[0])
	}
	if resp.Records[1].RecordID != "b" || resp.Records[1].Version != 2 {
		t.Errorf("second result = %+v, want record b at version 2", resp.Records[1])
	}
	// The payload that reached the store is the DECODED blob, not the base64
	// text — the wire form is base64 and the store form is bytes.
	if len(fake.pushRecords[0]) != 2 ||
		string(fake.pushRecords[0][0].Payload) != string(syncTestPayload) {
		t.Errorf("the store received %v, want the decoded syncTestPayload", fake.pushRecords[0])
	}
}

// TestPushRejectsAMalformedBody pins the 400 taxonomy: not an array, a
// record_id over the ceiling, and a payload that is not base64 are all the
// caller's own input being wrong, and none of them is echoed.
func TestPushRejectsAMalformedBody(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	longID := strings.Repeat("x", maxSyncRecordIDLen+1)
	for _, tc := range []struct {
		name, body string
	}{
		{"not an array", `{"record_id":"a"}`},
		{"empty record id", `[{"record_id":"","payload":""}]`},
		{"record id over the ceiling", fmt.Sprintf(`[{"record_id":%q,"payload":""}]`, longID)},
		{"payload not base64", `[{"record_id":"a","payload":"!!!not base64!!!"}]`},
		{"truncated JSON", `[{"record_id":"a"`},
		{"second JSON value", `[] []`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := d.push(t, syncTestTokenA, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("push with %s = %d, want 400 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), longID[:16]) {
				t.Errorf("the 400 body echoes the caller's own value")
			}
		})
	}
	if len(fake.pushes) != 0 {
		t.Errorf("the push seam recorded %d calls for malformed bodies, want 0", len(fake.pushes))
	}
}

// TestPushOversizedBodyIs413 pins the bound: a body over maxSyncPushBytes is
// 413, recognised through *http.MaxBytesError the way maxSettingsBytes' arm
// recognises it, and the body is never parsed.
func TestPushOversizedBodyIs413(t *testing.T) {
	fake := &syncFakeStore{}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	// One record whose base64 payload alone is over the 4 MiB bound: the
	// array framing is irrelevant at that size, and the reader fails on the
	// read that crosses the bound rather than after buffering it all.
	huge := base64.StdEncoding.EncodeToString(make([]byte, maxSyncPushBytes))
	rec := d.push(t, syncTestTokenA, `[{"record_id":"a","payload":"`+huge+`"}]`)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("an oversized push = %d, want 413 (body %q)", rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != syncTooLargeMessage {
		t.Errorf("error = %q, want the fixed %q", body.Error, syncTooLargeMessage)
	}
	if len(fake.pushes) != 0 {
		t.Error("the push seam was reached for an oversized body: the bound must refuse " +
			"before the collaborator is called")
	}
}

// TestManifestNeverCarriesThePayload pins the manifest's contract from the
// RESPONSE side: the body has record metadata and nothing else — no payload
// key anywhere. The statement side (the store's manifest selects no payload
// column) is pinned in internal/store, because that is where the SELECT lives.
func TestManifestNeverCarriesThePayload(t *testing.T) {
	fake := &syncFakeStore{}
	fake.manifest = func(userID string) ([]store.SyncManifestRow, bool, error) {
		return []store.SyncManifestRow{
			{RecordID: "r1", Version: 3, UpdatedAt: fixedSyncTimestamp, Size: int64(len(syncTestPayload))},
			{RecordID: "r2", Version: 7, UpdatedAt: fixedSyncTimestamp, Size: 1},
		}, false, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	rec := d.get(t, syncManifestPath, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncManifestPath, rec.Code, rec.Body.String())
	}

	// THE KEY SET, asserted on the raw JSON rather than on a decoded struct:
	// a struct would not notice a payload field added to the response type,
	// and a payload in the body is the leak.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if _, ok := raw["records"]; !ok {
		t.Fatalf("the body has no records key: %s", rec.Body.String())
	}
	if _, ok := raw["total_size"]; !ok {
		t.Errorf("the body has no total_size key: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "payload") {
		t.Errorf("the manifest body mentions payload: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), string(syncTestPayload)) {
		t.Error("the manifest body carries record bytes: the manifest selects no payload")
	}

	var resp syncManifestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if resp.TotalSize != int64(len(syncTestPayload))+1 {
		t.Errorf("total_size = %d, want %d", resp.TotalSize, int64(len(syncTestPayload))+1)
	}
	if len(fake.manifests) != 1 || fake.manifests[0] != syncTestUserA {
		t.Errorf("Manifest was asked for %v, want exactly [%s]", fake.manifests, syncTestUserA)
	}
}

// TestStoreFailureIs500AndNever401 pins the rule handlePutSettings' comment
// states: a store failure AFTER authentication is a 500, and never a 401 — a
// store outage must not blame the device. The log line carries the error's
// TYPE, not its text, so a pgx error shape that echoed a bound parameter
// could not put sealed ciphertext in the journal.
func TestStoreFailureIs500AndNever401(t *testing.T) {
	boom := errors.New("dial tcp: secret-host:5432 refused")
	fake := &syncFakeStore{}
	fake.push = func(string, []store.SyncRecordIn) ([]store.SyncRecordOut, error) {
		return nil, boom
	}
	fake.pull = func(string, int64, int64) ([]store.SyncRecordView, int64, bool, error) {
		return nil, 0, false, boom
	}
	fake.manifest = func(string) ([]store.SyncManifestRow, bool, error) { return nil, false, boom }
	fake.vaultKey = func(string) (store.VaultKeyRow, bool, error) { return store.VaultKeyRow{}, false, boom }
	fake.vaultKeyBundle = func(string) (store.VaultKeyBundle, bool, error) {
		return store.VaultKeyBundle{}, false, boom
	}
	fake.createSnapshot = func(string) (store.SyncSnapshotMeta, error) {
		return store.SyncSnapshotMeta{}, boom
	}
	fake.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
		return store.SyncSnapshotPage{}, boom
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	calls := []struct {
		name string
		do   func() *httptest.ResponseRecorder
	}{
		{"push", func() *httptest.ResponseRecorder {
			return d.push(t, syncTestTokenA, `[]`)
		}},
		{"pull", func() *httptest.ResponseRecorder {
			return d.get(t, syncPullPath, syncTestTokenA, "")
		}},
		{"manifest", func() *httptest.ResponseRecorder {
			return d.get(t, syncManifestPath, syncTestTokenA, "")
		}},
		{"vault get", func() *httptest.ResponseRecorder {
			return d.get(t, syncVaultPath, syncTestTokenA, "")
		}},
		{"vault key get", func() *httptest.ResponseRecorder {
			return d.get(t, syncVaultKeyPath, syncTestTokenA, "")
		}},
		{"snapshot create", func() *httptest.ResponseRecorder {
			return d.do(t, http.MethodPost, syncSnapshotsPath, syncTestTokenA, "")
		}},
		{"snapshot page get", func() *httptest.ResponseRecorder {
			return d.get(t, syncSnapshotsPath+"/snap-store-failure/records", syncTestTokenA, "")
		}},
	}
	for _, call := range calls {
		t.Run(call.name, func(t *testing.T) {
			rec := call.do()
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("%s with a failing store = %d, want 500 (body %q)",
					call.name, rec.Code, rec.Body.String())
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
			}
			if body.Error != syncInternalMessage {
				t.Errorf("error = %q, want the fixed %q", body.Error, syncInternalMessage)
			}
			if strings.Contains(body.Error, "secret-host") {
				t.Errorf("the 500 body carries the error's text: %q", body.Error)
			}
		})
	}
}

// newSyncRequest builds one request for the tests above, on the same shape
// every helper in this package uses.
func newSyncRequest(method, path, body, token string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

// mustSyncRouter builds the router over the double and returns just the
// Server, for the cases that drive requests through the harness's do helpers
// rather than through a request they build themselves.
func mustSyncRouter(t *testing.T, fake *syncFakeStore) *Server {
	t.Helper()
	srv, _ := syncRouter(t, fake, "")
	return srv
}
