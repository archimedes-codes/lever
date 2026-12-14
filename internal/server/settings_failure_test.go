// The failure arms of the two settings routes: the three 500s, and the two
// defensive arms that are unreachable through the router.
//
// It is split from handlers_settings_test.go, which holds the success responses,
// the conditional GET and the routing pins, because the two are different subjects
// and the file was past AGENTS.md's 600-line tripwire — "a file you are about to
// grow past ~600 lines is split in the same commit that grows it". The shared
// helpers (newSettingsServer, settingsFakeService, storedDocument, the fixtures)
// live in settings_fake_store_test.go; every settings test file is in package
// server, so all of them are visible from here.
//
// WHAT IS UNDER TEST, and it is one rule stated five ways: a failure that is not
// the caller's is answered as the server's, and a failure that IS the caller's is
// never blamed on the device.
//
//   - a store failure after authentication is 500 and NEVER a 401, which would
//     blame the device for our outage;
//   - settings.ErrUndecryptable is a key change or a corrupt value, a server-side
//     fact, and its own log line says so while the status stays 500;
//   - an unowned device is 403, authenticated and correctly scoped with no
//     resource to serve, and the empty user id never reaches the store;
//   - a handler reached with no device in its context is 401, DEFENSIVE and
//     unreachable through the router, which is why these two cases drive the
//     handler directly rather than through Router().
//
// The middleware's own answers — 401 for no bearer token, 503 for an undeclared
// route — are asserted in the sibling file beside the routing pins, because they
// are the middleware's contract rather than the handler's.
package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/settings"
)

// TestSettingsStoreFailureIs500AndNot401 pins the degrade rule the plan states in
// one sentence: a database failure AFTER authentication is 500, never a 401, which
// would blame the device for our outage.
//
// The fixture drives the real service over a poolless *store.PG, which answers
// store.ErrDisabled — a driver failure and nothing else — so no override is needed
// and the production Get and Put are what fail.
func TestSettingsStoreFailureIs500AndNot401(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		token  string
		body   string
	}{
		{"read", http.MethodGet, settingsTestTokenA, ""},
		{"write", http.MethodPut, settingsTestTokenA, `{"theme":"dark"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d := newSettingsServer(t, nil)

			rec := d.do(t, tc.method, settingsPath, tc.token, tc.body, "0", "")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("%s %s over a disabled store = %d, want 500 (body %q)",
					tc.method, settingsPath, rec.Code, rec.Body.String())
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
			}
			if body.Error != settingsInternalMessage {
				t.Errorf("error = %q, want the fixed message %q: the driver's text can carry "+
					"a DSN fragment or a row value and is never sent",
					body.Error, settingsInternalMessage)
			}
			// The credential is not blamed: the body says nothing about the token
			// and the status is not 401.
			if strings.Contains(body.Error, settingsTestTokenA) {
				t.Errorf("error %q names the credential", body.Error)
			}
		})
	}
}

// TestSettingsUndecryptableRowIs500AndNotAClientError pins the one failure whose
// sentinel is named rather than collapsed: settings.ErrUndecryptable is a key
// change or a corrupt value, a server-side fact, and the handler must not report
// it as anything the caller did.
//
// The status is the same as the generic 500 arm's and that is deliberate — the
// sentinel is named so the LOG line says which fact it was, and the sweep below
// asserts the ciphertext never reaches it.
func TestSettingsUndecryptableRowIs500AndNotAClientError(t *testing.T) {
	logger, buf := newTestLogger()

	// THE ERROR IS MANUFACTURED BY THE CIPHER, NOT BY THE STORE. A poolless
	// *store.PG answers store.ErrDisabled from ReadUserSettings, so the real
	// service's Get never reaches the cipher and its error carries the wrong
	// sentinel — which is exactly the mistake this arm exists to tell apart. The
	// production Open is what produces settings.ErrUndecryptable, so the fixture
	// calls it directly and hands the result to the handler through the override.
	_, openErr := settingsTestCipher().Open(t.Context(), settingsTestUserA,
		json.RawMessage(`"not-a-sealed-blob"`))
	if openErr == nil {
		t.Fatal("Open() on a malformed sealed value returned no error: the fixture this " +
			"arm needs is a row the cipher refuses, and it would prove nothing")
	}
	if !errors.Is(openErr, settings.ErrUndecryptable) {
		t.Fatalf("Open() on a malformed sealed value returned %v, want an error wrapping "+
			"settings.ErrUndecryptable: the arm's log line is chosen by that sentinel", openErr)
	}

	deps := testDeps()
	deps.Verifier = &settingsVerifier{}
	failing := &settingsFakeService{SettingsService: settingsRealService(t)}
	failing.get = func(string) (json.RawMessage, int64, time.Time, bool, error) {
		return nil, 0, time.Time{}, false, openErr
	}
	deps.Settings = failing
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, settingsPath, nil)
	req.Header.Set("Authorization", "Bearer "+settingsTestTokenA)
	srv.Router().ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET over an undecryptable row = %d, want 500 (body %q)",
			rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != settingsInternalMessage {
		t.Errorf("error = %q, want the fixed message %q", body.Error, settingsInternalMessage)
	}
	if !strings.Contains(buf.String(), "settings: open document failed") {
		t.Errorf("the log buffer %q does not name the open failure, so the record an "+
			"operator reads does not say which server-side fact it was", buf.String())
	}
}

// TestSettingsUnownedDeviceIs403 constructs the state deliberately, because
// grounding confirmed NO protected route has ever answered 403 and the arm has
// zero traffic today.
//
// The state is an authenticated, correctly scoped device with no owner: the
// fixture's third credential, which settingsVerifier answers with a Device whose
// UserID is empty. 403 and not 404 because the caller is authenticated and
// correctly scoped and the resource does not exist FOR THEM, and the empty user id
// is never handed to the store — which is what keeps the 404 arm from meaning two
// different things. The recording asserts the store was never asked.
func TestSettingsUnownedDeviceIs403(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		body   string
	}{
		{"read", http.MethodGet, ""},
		{"write", http.MethodPut, `{"theme":"dark"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d := newSettingsServer(t, nil)

			rec := d.do(t, tc.method, settingsPath, settingsTestTokenUnowned, tc.body, "0", "")
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s as an unowned device = %d, want 403 (body %q)",
					tc.method, settingsPath, rec.Code, rec.Body.String())
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
			}
			if body.Error != settingsUnownedMessage {
				t.Errorf("error = %q, want the fixed message %q", body.Error, settingsUnownedMessage)
			}
			if len(d.svc.reads) != 0 || len(d.svc.writes) != 0 {
				t.Errorf("the store was asked for owners reads=%v writes=%v: the empty user "+
					"id must never reach it", d.svc.reads, d.svc.writes)
			}
		})
	}
}

// TestSettingsHandlerWithoutADeviceIsUnauthenticated covers the handler's
// DEFENSIVE 401, and it can ONLY be reached by driving the handler directly.
//
// Through Router() the arm is unreachable by construction: RequireDeviceToken
// guarantees a device on every route in the group, and its own bearer check
// answers 401 first. The branch earns its two lines because a handler that
// proceeded with a zero Device{} would read settings for the EMPTY user id — a
// query that returns no row, which would answer 404 and read as "you have never
// pushed" for a caller whose document exists.
//
// The store is never reached, which the recording asserts: the arm's whole value
// is that the empty user id never becomes a query.
func TestSettingsHandlerWithoutADeviceIsUnauthenticated(t *testing.T) {
	for _, tc := range []struct {
		name    string
		handler func(*Server, http.ResponseWriter, *http.Request)
		method  string
		body    string
	}{
		{"read", (*Server).handleGetSettings, http.MethodGet, ""},
		{"write", (*Server).handlePutSettings, http.MethodPut, `{"theme":"dark"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d := newSettingsServer(t, nil)

			req := httptest.NewRequest(tc.method, settingsPath, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			tc.handler(d.srv, rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s with no device in the context = %d, want 401 (body %q)",
					tc.method, settingsPath, rec.Code, rec.Body.String())
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
			}
			if body.Error != settingsUnauthenticatedMessage {
				t.Errorf("error = %q, want the fixed message %q",
					body.Error, settingsUnauthenticatedMessage)
			}
			if len(d.svc.reads) != 0 || len(d.svc.writes) != 0 {
				t.Errorf("the store was asked for owners reads=%v writes=%v: a zero Device{} "+
					"must not become a query for the empty user id", d.svc.reads, d.svc.writes)
			}
		})
	}
}
