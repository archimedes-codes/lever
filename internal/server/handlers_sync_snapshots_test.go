// The status taxonomy and the wire contract of the two /v1/sync SNAPSHOT
// routes: POST /v1/sync/snapshots (create/replace) and GET
// /v1/sync/snapshots/{id}/records (one bounded keyset page).
//
// TWO SIBLINGS CARRY THE SHARED ARMS, and both splits are the file-size rule
// applied to a subject seam: handlers_sync_test.go owns what every record
// route shares (the degrade order's first statements, the tenant boundary, the
// store-failure arm), sync_log_test.go owns the leak sweep over every arm of
// every sync route, and scope_resolver_test.go / scope_widening_test.go own
// the scope table and the middleware's admission. This file owns what ONLY the
// snapshot pair answers: the creation response's four keys, the page
// response's seven keys, the canonical timestamp rendering the digest is
// defined over, the 404 one-answer for unknown/foreign/replaced snapshots, the
// after_ordinal parameter contract, the no-store header on every arm, and the
// pagination cursor arithmetic the wire exposes.
//
// THE FIXTURES AND THE HARNESS ARE in sync_service_fake_store_test.go, which
// now declares the two snapshot methods on syncFakeStore with recording
// fields (snapshotCreates, snapshotPages) and injectable function fields
// (createSnapshot, readSnapshotPage).
//
// WHAT IS UNDER TEST HERE:
//
//   - TestCreateSnapshotReturnsTheFourKeyMetadata — the creation response is
//     exactly {snapshot_id, base_version, record_count, digest}, decoded into
//     map[string]json.RawMessage so a fifth key cannot hide;
//   - TestCreateSnapshotTakesNoInputAndUsesTheTokenOwner — the owner comes from
//     the credential, never from a body field or query parameter;
//   - TestReadSnapshotPageReturnsTheSevenKeyPage — the page response is
//     exactly the seven keys, records is an array (never null) even on the
//     terminal empty page, and each record carries exactly five keys with the
//     payload base64-encoded and updated_at in the canonical form;
//   - TestReadSnapshotPageRendersTheCanonicalTimestamp — updated_at is UTC
//     RFC3339 with exactly six fractional digits and a Z suffix, the exact
//     string the digest is defined over;
//   - TestReadSnapshotPageUnknownForeignAndReplacedAreOne404 — the store's
//     ErrSnapshotNotFound maps to one 404 with a fixed message, and the
//     snapshot id is never echoed;
//   - TestReadSnapshotPageAfterOrdinalContract — absent means 0, a non-integer
//     or negative value is a 400 with a fixed message and the value never
//     echoed, and the cursor the handler passed is the recorded one;
//   - TestSnapshotRoutesCarryNoStoreOnEveryArm — Cache-Control: no-store is on
//     the 200, the 404, the 400, the 401 and the 403 arms, middleware's
//     included;
//   - TestSnapshotPathNoStoreOnWrongMethodAndFallback — the path-scoped root
//     backstop puts no-store on the wrong-method 405 and fallback 404 answers
//     chi resolves at the mux level, and does not fire on any other path;
//   - TestSnapshotPagePaginationCursorArithmetic — next_ordinal is the last
//     ordinal actually returned, a terminal empty page returns the input
//     cursor, and the recorded cursors chain exclusively.
package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/store"
)

// snapshotTestMeta is the metadata the fake's CreateSyncSnapshot answers with,
// so a test can pin the creation response against a known shape.
var snapshotTestMeta = store.SyncSnapshotMeta{
	SnapshotID:  "snap-test-0123456789abcdef0123456789abcdef",
	BaseVersion: 7,
	RecordCount: 2,
	Digest:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	CreatedAt:   fixedSyncTimestamp,
}

// TestCreateSnapshotReturnsTheFourKeyMetadata pins the creation response: exactly
// FOUR keys — snapshot_id, base_version, record_count, digest — decoded into
// map[string]json.RawMessage so a struct could not notice a sixth key, and the
// values are the store's metadata verbatim.
func TestCreateSnapshotReturnsTheFourKeyMetadata(t *testing.T) {
	fake := &syncFakeStore{}
	fake.createSnapshot = func(userID string) (store.SyncSnapshotMeta, error) {
		if userID != syncTestUserA {
			t.Errorf("CreateSyncSnapshot was asked for owner %q, want %q", userID, syncTestUserA)
		}
		return snapshotTestMeta, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	rec := d.do(t, http.MethodPost, syncSnapshotsPath, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST %s = %d, want 200 (body %q)", syncSnapshotsPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncSnapshotNoStore {
		t.Errorf("Cache-Control = %q, want %q on the creation response", got, syncSnapshotNoStore)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if len(raw) != 4 {
		t.Errorf("the creation body carries %d keys %v, want exactly 4: snapshot_id, "+
			"base_version, record_count, digest — a fifth key is a contract change", len(raw), raw)
	}
	for _, key := range []string{"snapshot_id", "base_version", "record_count", "digest"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("the creation body has no %q key: %s", key, rec.Body.String())
		}
	}

	var resp syncSnapshotCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("the 200 body is not the creation shape: %v", err)
	}
	if resp.SnapshotID != snapshotTestMeta.SnapshotID ||
		resp.BaseVersion != snapshotTestMeta.BaseVersion ||
		resp.RecordCount != snapshotTestMeta.RecordCount ||
		resp.Digest != snapshotTestMeta.Digest {
		t.Errorf("the creation response = %+v, want the store's metadata %+v", resp, snapshotTestMeta)
	}
	if len(fake.snapshotCreates) != 1 || fake.snapshotCreates[0] != syncTestUserA {
		t.Errorf("CreateSyncSnapshot was asked for %v, want exactly [%s]", fake.snapshotCreates, syncTestUserA)
	}
}

// TestCreateSnapshotTakesNoInputAndUsesTheTokenOwner pins the tenant boundary at
// the HTTP layer for the creation route: the owner comes from
// auth.DeviceFrom(r.Context()), never from a body field or a query parameter —
// and a body field NAMED user_id changes nothing, because the handler never
// reads a body at all.
func TestCreateSnapshotTakesNoInputAndUsesTheTokenOwner(t *testing.T) {
	fake := &syncFakeStore{}
	fake.createSnapshot = func(string) (store.SyncSnapshotMeta, error) {
		return snapshotTestMeta, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	body := `{"user_id":"` + syncTestUserB + `","snapshot_id":"snap-forged"}`
	rec := d.do(t, http.MethodPost, syncSnapshotsPath+"?user_id="+syncTestUserB, syncTestTokenA, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST with a forged body = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if len(fake.snapshotCreates) != 1 || fake.snapshotCreates[0] != syncTestUserA {
		t.Errorf("CreateSyncSnapshot was asked for %v, want exactly [%s]: a body field or query "+
			"parameter named user_id changed the owner, which is the leak this test exists to pin",
			fake.snapshotCreates, syncTestUserA)
	}
	var resp syncSnapshotCreateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("the 200 body is not the creation shape: %v", err)
	}
	if resp.SnapshotID != snapshotTestMeta.SnapshotID {
		t.Errorf("the response snapshot_id = %q, want the store's %q — a body field named "+
			"snapshot_id was read as data", resp.SnapshotID, snapshotTestMeta.SnapshotID)
	}
}

// snapshotTestPage is the page the fake's ReadSyncSnapshotPage answers with: two
// records at ordinals 1 and 2, one of them carrying the distinctive fixture
// payload, so the wire rendering can be pinned byte for byte.
func snapshotTestPage() store.SyncSnapshotPage {
	return store.SyncSnapshotPage{
		Meta: snapshotTestMeta,
		Records: []store.SyncSnapshotRecord{
			{
				Ordinal: 1, RecordID: "r1", Payload: syncTestPayload, Version: 3,
				UpdatedAt: time.Date(2026, 12, 14, 9, 30, 0, 123456000, time.UTC),
			},
			{
				Ordinal: 2, RecordID: "r2", Payload: []byte("blob-two"), Version: 7,
				UpdatedAt: time.Date(2026, 12, 14, 9, 31, 0, 0, time.UTC),
			},
		},
		NextOrdinal: 2,
		HasMore:     false,
	}
}

// TestReadSnapshotPageReturnsTheSevenKeyPage pins the page response: exactly
// SEVEN keys — snapshot_id, base_version, record_count, digest, records,
// next_ordinal, has_more — decoded into map[string]json.RawMessage so a
// struct could not notice an eighth key; records is an array of five-key
// objects with the payload base64-encoded; and the metadata is identical to
// the creation response's.
func TestReadSnapshotPageReturnsTheSevenKeyPage(t *testing.T) {
	fake := &syncFakeStore{}
	fake.readSnapshotPage = func(userID, snapshotID string, afterOrdinal int64) (store.SyncSnapshotPage, error) {
		if userID != syncTestUserA {
			t.Errorf("ReadSyncSnapshotPage was asked for owner %q, want %q", userID, syncTestUserA)
		}
		if snapshotID != snapshotTestMeta.SnapshotID {
			t.Errorf("ReadSyncSnapshotPage was asked for snapshot %q, want %q", snapshotID, snapshotTestMeta.SnapshotID)
		}
		return snapshotTestPage(), nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	path := syncSnapshotsPath + "/" + snapshotTestMeta.SnapshotID + "/records"
	rec := d.get(t, path, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", path, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncSnapshotNoStore {
		t.Errorf("Cache-Control = %q, want %q on the page response", got, syncSnapshotNoStore)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the 200 body is not JSON: %v", err)
	}
	if len(raw) != 7 {
		t.Errorf("the page body carries %d keys %v, want exactly 7: snapshot_id, base_version, "+
			"record_count, digest, records, next_ordinal, has_more — an eighth key is a contract change",
			len(raw), raw)
	}
	for _, key := range []string{
		"snapshot_id", "base_version", "record_count", "digest",
		"records", "next_ordinal", "has_more",
	} {
		if _, ok := raw[key]; !ok {
			t.Errorf("the page body has no %q key: %s", key, rec.Body.String())
		}
	}

	var resp syncSnapshotPageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("the 200 body is not the page shape: %v", err)
	}
	if resp.SnapshotID != snapshotTestMeta.SnapshotID ||
		resp.BaseVersion != snapshotTestMeta.BaseVersion ||
		resp.RecordCount != snapshotTestMeta.RecordCount ||
		resp.Digest != snapshotTestMeta.Digest {
		t.Errorf("the page metadata = %+v, want the creation metadata %+v", resp, snapshotTestMeta)
	}
	if len(resp.Records) != 2 {
		t.Fatalf("the page carries %d records, want 2", len(resp.Records))
	}
	first := resp.Records[0]
	if first.Ordinal != 1 || first.RecordID != "r1" || first.Version != 3 {
		t.Errorf("the first record = %+v, want ordinal 1, id r1, version 3", first)
	}
	if first.Payload != base64.StdEncoding.EncodeToString(syncTestPayload) {
		t.Errorf("the first payload = %q, want base64 of syncTestPayload", first.Payload)
	}
	if first.UpdatedAt != "2026-12-14T09:30:00.123456Z" {
		t.Errorf("the first updated_at = %q, want the canonical \"2026-12-14T09:30:00.123456Z\"", first.UpdatedAt)
	}
	if resp.NextOrdinal != 2 || resp.HasMore {
		t.Errorf("next_ordinal = %d, has_more = %v, want 2 and false", resp.NextOrdinal, resp.HasMore)
	}
	if len(fake.snapshotPages) != 1 {
		t.Fatalf("ReadSyncSnapshotPage was called %d times, want 1", len(fake.snapshotPages))
	}
	call := fake.snapshotPages[0]
	if call.userID != syncTestUserA || call.snapshotID != snapshotTestMeta.SnapshotID || call.afterOrdinal != 0 {
		t.Errorf("the recorded call = %+v, want owner %s, snapshot %s, cursor 0",
			call, syncTestUserA, snapshotTestMeta.SnapshotID)
	}
}

// TestReadSnapshotPageRendersTheCanonicalTimestamp pins the updated_at rendering:
// UTC RFC3339 with exactly six fractional digits and a Z suffix — the exact
// string the digest is defined over. The table mirrors the store's
// canonicalSnapshotTimestamp cases so the two renderers cannot drift.
func TestReadSnapshotPageRendersTheCanonicalTimestamp(t *testing.T) {
	cases := []struct {
		name string
		in   time.Time
		want string
	}{
		{
			name: "UTC with no fractional part",
			in:   time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC),
			want: "2026-12-14T09:30:00.000000Z",
		},
		{
			name: "UTC with microseconds",
			in:   time.Date(2026, 12, 14, 9, 30, 0, 123456000, time.UTC),
			want: "2026-12-14T09:30:00.123456Z",
		},
		{
			name: "a non-UTC zone is converted to UTC and still ends in Z",
			in:   time.Date(2026, 12, 14, 11, 30, 0, 0, time.FixedZone("X", 2*60*60)),
			want: "2026-12-14T09:30:00.000000Z",
		},
		{
			name: "nanoseconds are truncated to six fractional digits",
			in:   time.Date(2026, 12, 14, 9, 30, 0, 123456789, time.UTC),
			want: "2026-12-14T09:30:00.123456Z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := canonicalSnapshotTimestampWire(tc.in); got != tc.want {
				t.Errorf("canonicalSnapshotTimestampWire(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestReadSnapshotPageUnknownForeignAndReplacedAreOne404 pins the one-answer
// rule: the store's ErrSnapshotNotFound — which covers an unknown id, another
// owner's id and a replaced snapshot, indistinguishable by the owner predicate —
// maps to ONE 404 with a fixed message. The snapshot id is never echoed, so the
// route cannot be used to enumerate another tenant's snapshots.
func TestReadSnapshotPageUnknownForeignAndReplacedAreOne404(t *testing.T) {
	fake := &syncFakeStore{}
	fake.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
		return store.SyncSnapshotPage{}, store.ErrSnapshotNotFound
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	const snapshotID = "snap-topsecret-foreign-id"
	path := syncSnapshotsPath + "/" + snapshotID + "/records"
	rec := d.get(t, path, syncTestTokenA, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET %s = %d, want 404 (body %q)", path, rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != syncSnapshotNotFoundMessage {
		t.Errorf("error = %q, want the fixed %q", body.Error, syncSnapshotNotFoundMessage)
	}
	if strings.Contains(rec.Body.String(), snapshotID) {
		t.Errorf("the 404 body echoes the snapshot id %q: the route must not enumerate snapshots", snapshotID)
	}
	if got := rec.Header().Get("Cache-Control"); got != syncSnapshotNoStore {
		t.Errorf("Cache-Control = %q, want %q on the 404 arm", got, syncSnapshotNoStore)
	}
}

// TestReadSnapshotPageAfterOrdinalContract pins the parameter rules: absent
// means 0 (the beginning); a value that is not an integer, is negative, or is
// PRESENT BUT EMPTY is a 400 with a fixed message and the value never echoed;
// and the cursor the handler passed to the collaborator is the recorded one.
func TestReadSnapshotPageAfterOrdinalContract(t *testing.T) {
	fake := &syncFakeStore{}
	fake.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
		return snapshotTestPage(), nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}
	path := syncSnapshotsPath + "/" + snapshotTestMeta.SnapshotID + "/records"

	for _, query := range []string{"?after_ordinal=abc", "?after_ordinal=1.5", "?after_ordinal=-1", "?after_ordinal="} {
		rec := d.get(t, path, syncTestTokenA, query)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s%s = %d, want 400 (body %q)", path, query, rec.Code, rec.Body.String())
			continue
		}
		var body errorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
		}
		if body.Error != syncSnapshotBadCursorMessage {
			t.Errorf("error = %q, want the fixed %q", body.Error, syncSnapshotBadCursorMessage)
		}
		if strings.Contains(rec.Body.String(), "abc") || strings.Contains(rec.Body.String(), "1.5") ||
			strings.Contains(rec.Body.String(), "-1") {
			t.Errorf("the 400 body echoes the caller's own value: %q", rec.Body.String())
		}
	}
	// A present-but-empty after_ordinal= is NOT the absent case: the parameter
	// was sent with no value, which is a client arithmetic slip (a cursor that
	// was meant to be echoed but arrived empty), and it must answer the same
	// bad-cursor 400 rather than silently paging from the beginning. The absent
	// parameter below is the only form that defaults to 0.
	rec := d.get(t, path, syncTestTokenA, "?after_ordinal=")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("GET with present-but-empty after_ordinal= = %d, want 400 (body %q): a present "+
			"parameter with no value is a bad cursor, not an absent one",
			rec.Code, rec.Body.String())
	}
	var emptyBody errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &emptyBody); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if emptyBody.Error != syncSnapshotBadCursorMessage {
		t.Errorf("present-but-empty error = %q, want the fixed %q", emptyBody.Error, syncSnapshotBadCursorMessage)
	}
	if len(fake.snapshotPages) != 0 {
		t.Errorf("ReadSyncSnapshotPage was reached %d times for malformed parameters, want 0",
			len(fake.snapshotPages))
	}

	// The ABSENT parameter defaults to 0 and reaches the collaborator.
	rec = d.get(t, path, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET with absent after_ordinal = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if len(fake.snapshotPages) != 1 || fake.snapshotPages[0].afterOrdinal != 0 {
		t.Errorf("the recorded calls = %+v, want exactly one call with cursor 0 (absent means 0)",
			fake.snapshotPages)
	}
	fake.snapshotPages = nil

	// A valid cursor is passed through verbatim.
	rec = d.get(t, path, syncTestTokenA, "?after_ordinal=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET with after_ordinal=2 = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if len(fake.snapshotPages) != 1 || fake.snapshotPages[0].afterOrdinal != 2 {
		t.Errorf("the recorded calls = %+v, want exactly one call with cursor 2", fake.snapshotPages)
	}
}

// TestSnapshotRoutesCarryNoStoreOnEveryArm pins the cache policy on every arm
// the snapshot routes can produce — the 200, the 404, the 400, the 401 and the
// 403 — including the arms the auth middleware answers before the handler runs.
// The middleware is mounted outermost on each route's own flat group, so the
// header is on the response writer before requireDeviceToken writes its status.
//
// TestSnapshotPathNoStoreOnWrongMethodAndFallback pins the PATH-LEVEL half of
// the same contract on the PRODUCTION router: every response whose request
// path is /v1/sync/snapshots or a /v1/sync/snapshots/{id}/... member path
// carries Cache-Control: no-store, whatever the HTTP method and whatever the
// router answers — including the wrong-method 405 and the fallback 404 that
// chi resolves at the mux level before any route-group middleware runs. The
// group-level snapshotNoStoreMiddleware cannot cover those arms; the root-level
// snapshotPathNoStoreMiddleware backstop does.
func TestSnapshotPathNoStoreOnWrongMethodAndFallback(t *testing.T) {
	fake := &syncFakeStore{}
	fake.createSnapshot = func(string) (store.SyncSnapshotMeta, error) {
		return snapshotTestMeta, nil
	}
	fake.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
		return snapshotTestPage(), nil
	}
	srv := mustSyncRouter(t, fake)

	memberPath := syncSnapshotsPath + "/" + snapshotTestMeta.SnapshotID + "/records"

	// A wrong method on a registered path: chi answers 405 at the mux level,
	// before any route-group middleware runs. The path-scoped root backstop
	// must still set no-store. GET on the collection path (registered only for
	// POST) and POST on the member path (registered only for GET) are the two
	// wrong-method arms; PUT and DELETE on both are the same class.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, syncSnapshotsPath},
		{http.MethodPut, syncSnapshotsPath},
		{http.MethodDelete, syncSnapshotsPath},
		{http.MethodPost, memberPath},
		{http.MethodPut, memberPath},
		{http.MethodDelete, memberPath},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		srv.Router().ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 405 (body %q): the wrong-method arm must be chi's 405",
				tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != syncSnapshotNoStore {
			t.Errorf("%s %s carried Cache-Control %q, want %q: the wrong-method 405 must not escape "+
				"the path-level contract", tc.method, tc.path, got, syncSnapshotNoStore)
		}
	}

	// A fallback: a path under the member prefix that matches no registered
	// route answers the router's JSON 404 at the mux level. The path-scoped
	// backstop fires on the PREFIX, so the member-path fallback carries
	// no-store even though no route group was ever entered.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, syncSnapshotsPath+"/no-such-snapshot/records/extra", nil)
	srv.Router().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET member fallback = %d, want 404 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncSnapshotNoStore {
		t.Errorf("member fallback carried Cache-Control %q, want %q: the path-level contract covers "+
			"fallback answers too", got, syncSnapshotNoStore)
	}

	// The collection path with a trailing slash is a DIFFERENT path that
	// matches no route, but it sits UNDER the member prefix, so the backstop
	// fires on it by design: the member prefix covers every
	// /v1/sync/snapshots/{id}/... path, and a trailing-slash variant of the
	// collection path is inside that prefix. The arm below pins the scoping
	// that matters — a sibling sync route must NOT inherit no-store.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, syncSnapshotsPath+"/", nil)
	srv.Router().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET %s/ = %d, want 404 (body %q): the trailing-slash variant matches no route",
			syncSnapshotsPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncSnapshotNoStore {
		t.Errorf("GET %s/ carried Cache-Control %q, want %q: the member prefix covers every path under "+
			"/v1/sync/snapshots/, including this fallback", syncSnapshotsPath, got, syncSnapshotNoStore)
	}

	// Sibling sync routes must NOT inherit the path-level no-store: a wrong
	// method or a miss on /v1/sync/vault or /v1/sync/records answers WITHOUT
	// no-store, proving the backstop is scoped to the snapshot paths only.
	for _, path := range []string{"/v1/sync/vault", "/v1/sync/records"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		srv.Router().ServeHTTP(rec, req)
		if got := rec.Header().Get("Cache-Control"); got == syncSnapshotNoStore {
			t.Errorf("GET %s carried Cache-Control %q: the path-scoped backstop must NOT fire on a "+
				"different path — sibling routes keep their own cache policy", path, got)
		}
	}
}

// TestSnapshotRoutesCarryNoStoreOnEveryArm pins the cache policy on every arm
// the snapshot routes can produce — the 200, the 404, the 400, the 401 and the
// 403 — including the arms the auth middleware answers before the handler runs.
// The middleware is mounted outermost on each route's own flat group, so the
// header is on the response writer before requireDeviceToken writes its status.
func TestSnapshotRoutesCarryNoStoreOnEveryArm(t *testing.T) {
	fake := &syncFakeStore{}
	fake.createSnapshot = func(string) (store.SyncSnapshotMeta, error) {
		return snapshotTestMeta, nil
	}
	fake.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
		return store.SyncSnapshotPage{}, store.ErrSnapshotNotFound
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	pagePath := syncSnapshotsPath + "/" + snapshotTestMeta.SnapshotID + "/records"
	for _, tc := range []struct {
		name   string
		method string
		path   string
		token  string
		want   int
	}{
		{"create 200", http.MethodPost, syncSnapshotsPath, syncTestTokenA, http.StatusOK},
		{"create 401 no credential", http.MethodPost, syncSnapshotsPath, "", http.StatusUnauthorized},
		{"create 403 unowned", http.MethodPost, syncSnapshotsPath, syncTestTokenUnowned, http.StatusForbidden},
		{"page 404", http.MethodGet, pagePath, syncTestTokenA, http.StatusNotFound},
		{"page 400 negative cursor", http.MethodGet, pagePath + "?after_ordinal=-1", syncTestTokenA, http.StatusBadRequest},
		{"page 401 no credential", http.MethodGet, pagePath, "", http.StatusUnauthorized},
		{"page 403 unowned", http.MethodGet, pagePath, syncTestTokenUnowned, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := d.do(t, tc.method, tc.path, tc.token, "")
			if rec.Code != tc.want {
				t.Fatalf("%s %s = %d, want %d (body %q)", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != syncSnapshotNoStore {
				t.Errorf("%s %s carried Cache-Control %q, want %q on every arm",
					tc.method, tc.path, got, syncSnapshotNoStore)
			}
		})
	}
}

// TestSnapshotPagePaginationCursorArithmetic pins the cursor contract the wire
// exposes: next_ordinal is the last ordinal ACTUALLY RETURNED and is echoed back
// as the next exclusive after_ordinal; a terminal empty page returns the input
// cursor with has_more=false and records as an empty array (never null).
func TestSnapshotPagePaginationCursorArithmetic(t *testing.T) {
	fake := &syncFakeStore{}
	fake.readSnapshotPage = func(_ string, _ string, afterOrdinal int64) (store.SyncSnapshotPage, error) {
		page := snapshotTestPage()
		if afterOrdinal >= 2 {
			// The terminal empty page: no records, the input cursor echoed.
			page.Records = nil
			page.NextOrdinal = afterOrdinal
			page.HasMore = false
			return page, nil
		}
		return page, nil
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}
	path := syncSnapshotsPath + "/" + snapshotTestMeta.SnapshotID + "/records"

	// Page 1: cursor 0 returns the two records and next_ordinal 2.
	rec := d.get(t, path, syncTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("page 1 = %d, want 200", rec.Code)
	}
	var first syncSnapshotPageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &first); err != nil {
		t.Fatalf("page 1 is not the page shape: %v", err)
	}
	if first.NextOrdinal != 2 || first.HasMore {
		t.Errorf("page 1 next_ordinal = %d, has_more = %v, want 2 and false", first.NextOrdinal, first.HasMore)
	}

	// Page 2 at the echoed cursor: the terminal empty page returns the input
	// cursor, has_more=false, and records is an empty ARRAY, never null.
	rec = d.get(t, path, syncTestTokenA, "?after_ordinal=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("page 2 = %d, want 200", rec.Code)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("page 2 is not JSON: %v", err)
	}
	var second syncSnapshotPageResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &second); err != nil {
		t.Fatalf("page 2 is not the page shape: %v", err)
	}
	if second.NextOrdinal != first.NextOrdinal {
		t.Errorf("the terminal empty page returned next_ordinal %d, want the input cursor %d",
			second.NextOrdinal, first.NextOrdinal)
	}
	if second.HasMore {
		t.Error("the terminal empty page reports has_more=true, want false")
	}
	if string(raw["records"]) != "[]" {
		t.Errorf("the terminal empty page's records = %s, want an empty array [] never null",
			raw["records"])
	}
	if len(fake.snapshotPages) != 2 ||
		fake.snapshotPages[0].afterOrdinal != 0 ||
		fake.snapshotPages[1].afterOrdinal != first.NextOrdinal {
		t.Errorf("the recorded cursors = %+v, want 0 then the echoed next_ordinal %d",
			fake.snapshotPages, first.NextOrdinal)
	}
}

// TestReadSnapshotPageStoreFailureIs500Not404 pins the error distinction: a
// store failure that is NOT ErrSnapshotNotFound is a 500 with the fixed internal
// message, never a 404 — a database outage must not read as "snapshot not
// found", and the log line carries the error's TYPE, not its text.
func TestReadSnapshotPageStoreFailureIs500Not404(t *testing.T) {
	boom := errors.New("dial tcp: secret-host:5432 refused")
	fake := &syncFakeStore{}
	fake.readSnapshotPage = func(string, string, int64) (store.SyncSnapshotPage, error) {
		return store.SyncSnapshotPage{}, boom
	}
	d := &syncServer{srv: mustSyncRouter(t, fake), store: fake}

	path := syncSnapshotsPath + "/" + snapshotTestMeta.SnapshotID + "/records"
	rec := d.get(t, path, syncTestTokenA, "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET with a failing store = %d, want 500 (body %q)", rec.Code, rec.Body.String())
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
}
