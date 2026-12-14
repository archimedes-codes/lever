// The test doubles and the harness behind the two settings routes.
//
// THE SEAM, and why the double is the SERVICE and not the store. Deps.Settings is a
// server.SettingsStore interface with exactly one implementation, the production
// *SettingsService — so the arm a test drives is chosen by substituting the
// collaborator, and the store underneath it stays the real thing. Two layers of that
// are deliberate:
//
//   - The REAL *SettingsService is built over the REAL *internal/settings cipher, so
//     the canonicalisation and the seal in every success path are production code
//     and not a double's idea of them.
//   - The ONE thing that actually touches the database is a *store.PG whose pool is
//     nil. A poolless *store.PG answers store.ErrDisabled from every settings method,
//     which is a failure arm and nothing else, so the real service cannot be driven
//     to a successful read or write through it — and that is what the 500 arms want
//     with no override at all.
//
// So the double is a struct that EMBEDS *SettingsService and declares Get and Put
// itself, consulting an injected function field first and forwarding to the embedded
// real service when the field is nil. The field is named get/put and the methods are
// named Get/Put because Go resolves a field before a promoted method of the same
// name: a method named get that consulted a field ALSO named get would recurse into
// itself. The decision "which arm does this case drive" therefore lives in the test
// rather than in a flag on a shared struct.
//
// fakeDeviceVerifier in devices_fake_store_test.go answers exactly ONE device and
// its doc forbids widening it into a map, so this file declares a multi-owner
// verifier of its own rather than touching that one. The recording shape is
// fakeDeviceReader.reads': a slice of what the double was handed, appended per
// call, which is what a test asserts the handler passed.
//
// Nothing here touches fakePairingStore or fakeDeviceReader, and adding a method
// to either would be a bug: their bodies deliberately fail loudly when a route
// that must not call them does.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
)

// The settings fixtures. The tokens are the whole point of this file: a
// multi-owner verifier exists so devices of DIFFERENT users can be driven through
// one router, which is what the tenant assertion needs and what a one-device
// double cannot express.
const (
	// The three credentials. All three carry the "lever_dev_" prefix so none can
	// be mistaken for a pairing code, and none is a real credential: they are
	// accepted by a double that lives only in this package's tests.
	settingsTestTokenA       = "lever_dev_settings-test-device-a"
	settingsTestTokenB       = "lever_dev_settings-test-device-b"
	settingsTestTokenUnowned = "lever_dev_settings-test-device-unowned"

	// The three device rows.
	settingsTestDeviceA       = "settings-test-device-a"
	settingsTestDeviceB       = "settings-test-device-b"
	settingsTestDeviceUnowned = "settings-test-device-unowned"

	// The two OWNERS. They are the values the store must receive, and they are
	// deliberately different from the device ids: a handler that passed the device
	// id where the owner id belongs would still be a non-empty string and would
	// still look plausible in a log line.
	settingsTestUserA = "user-settings-test-a"
	settingsTestUserB = "user-settings-test-b"

	// settingsPath is the route both handlers serve. The trailing-slash spelling
	// is asserted separately by TestSettingsPathIsRegisteredFlatAndNotNested.
	settingsPath = "/v1/settings"
)

// settingsTestMasterKey is the 32-byte master key the fixture's real cipher is
// built over. It is a TEST key, not a secret: a fixed value in a file that ships in
// the repository, existing so the seal/open path runs in a unit test with no
// configuration. The leak sweep scans for it — in the response bodies as well as
// the log buffer — so it must be a value no production code could produce and one
// that appears in no response and no log line.
const settingsTestMasterKey = "0123456789abcdef0123456789abcdef"

// settingsTestDocument is the plaintext the fake's read answers with, and it is
// also the document the leak sweep scans for: a value with a distinctive key and a
// distinctive value in it, so a fragment scan has something to find.
const settingsTestDocument = `{"theme":"dark","n":1}`

// settingsTestFragment is a fragment of settingsTestDocument short enough that a
// leak of part of the document is caught even if the whole is not.
const settingsTestFragment = `"theme":"dark"`

// settingsTestStored is the SEALED shape a case hands an injected Get, standing in
// for what user_settings.settings actually holds: a JSON string holding base64 of
// the versioned, sealed blob (internal/settings' Seal doc states the layout). It
// is REAL ciphertext — produced by the same cipher and the same master key the
// fixture builds the service over — over settingsTestDocument for
// settingsTestUserA, so opening it yields settingsTestDocument byte for byte.
//
// It exists for the two arms that need a document-shaped value inside the server
// without a database: the open-through-the-real-cipher case, and the leak sweep's
// check that a sealed value never escapes through a response body or a log line.
// A sweep that scanned only for plaintext would not notice the SEALED value doing
// so, and on this route the sealed value is the row.
const settingsTestStored = `"AQFXojJbQOKTupTOxjOhi6k0ybW8ztm5DaXxOMW0rSwP2kbCZ/HM174bn09v3gc2qOJsCw=="`

// settingsFakeStore is the *store.PG the real service is built over.
//
// IT HAS A NIL POOL AND THAT IS THE DESIGN. store.PG.pool is unexported and every
// settings method returns store.ErrDisabled when it is nil, so a bare &store.PG{}
// is a real *store.PG that cannot reach a database — which is exactly what the
// store argument to server.NewSettingsService wants in a unit test, and it is the
// same shape cmd/lever's TestBuildDevicesSatisfiesDeviceReaderWithoutAnAdapter
// uses.
func settingsFakeStore() *store.PG { return &store.PG{} }

// settingsTestCipher is the real at-rest cipher over the test key.
func settingsTestCipher() *settings.Service {
	return settings.New([]byte(settingsTestMasterKey))
}

// settingsGetFunc is an injected override for the collaborator's read.
//
// It receives the user id the handler asked for and returns the four values the
// real Get returns, so an override cannot accidentally change the signature a
// handler compiles against.
type settingsGetFunc func(userID string) (json.RawMessage, int64, time.Time, bool, error)

// settingsPutFunc is an injected override for the collaborator's write. It receives
// the user id, the expected version and the RAW document, and returns what the real
// Put returns.
type settingsPutFunc func(userID string, expectedVersion int64, document json.RawMessage) (int64, time.Time, error)

// settingsFakeService is the injected collaborator.
//
// THE OVERRIDE IS A FIELD NAMED get AND put, AND THE REAL Get AND Put ARE REACHED
// THROUGH THE EMBEDDED SERVICE'S OWN METHOD NAMES. This matters more than it looks
// and it is the one thing in this file a reader is likely to "simplify" wrongly.
//
// Go resolves f.get by field first and only falls back to the promoted method when
// no field of that name exists, so a method named get that consulted a field ALSO
// named get would recurse into itself — and a method that dispatched on a field
// would have to be named something else, which is what forces the shape below. So
// the double declares Get and Put itself, consults the field, and forwards to the
// embedded REAL service when the field is nil. That keeps the default — the
// production canonicalise-seal-write path over a poolless *store.PG, which ends in
// store.ErrDisabled and is the 500 arm's fixture — while letting a case inject the
// one arm it is driving.
//
// reads and writes record the user ids the two calls were handed, in order. That
// recording is what the tenant assertion rests on: the claim under test is "no
// path, query parameter or body field can change the owner", and the only way to
// see that is to look at what the double was given.
type settingsFakeService struct {
	// *SettingsService is the real service, and its Get and Put are what an
	// unoverridden call runs.
	*SettingsService

	// reads records the user ids Get was asked for, in order.
	reads []string
	// writes records the user ids Put was asked for, in order.
	writes []string
	// documents records the RAW documents each Put was handed, in order.
	documents []json.RawMessage
	// expected records the If-Match version each Put was asked to compare
	// against, in order. The 428/412 arms assert on it: a handler that answered
	// the right status for the wrong version would still look correct.
	expected []int64
	// sealed records the CANONICAL bytes each Put handed the cipher, in order,
	// for the cases that override Put and need the seal step observed. See
	// recordSeal.
	sealed []json.RawMessage

	// get, when non-nil, replaces the real Get.
	get settingsGetFunc
	// put, when non-nil, replaces the real Put.
	put settingsPutFunc
}

// Get implements the collaborator's read, dispatching to the injected override or
// to the real one.
func (f *settingsFakeService) Get(ctx context.Context, userID string) (json.RawMessage, int64, time.Time, bool, error) {
	f.reads = append(f.reads, userID)
	if f.get != nil {
		return f.get(userID)
	}
	return f.SettingsService.Get(ctx, userID)
}

// Put implements the collaborator's write, dispatching to the injected override or
// to the real one.
//
// THE REAL ONES ARE THE DEFAULT AND THAT IS THE POINT. A case that does not set
// put drives the production canonicalise-seal-write path, so the canonicalisation
// is exercised by every test that pushes rather than by the one test that asks for
// it.
func (f *settingsFakeService) Put(ctx context.Context, userID string, expectedVersion int64, document json.RawMessage) (int64, time.Time, error) {
	f.writes = append(f.writes, userID)
	f.documents = append(f.documents, append(json.RawMessage(nil), document...))
	f.expected = append(f.expected, expectedVersion)
	if f.put != nil {
		return f.put(userID, expectedVersion, document)
	}
	return f.SettingsService.Put(ctx, userID, expectedVersion, document)
}

// recordSeal runs the REAL cipher over the REAL canonicalisation and records the
// bytes the seal step would be handed, WITHOUT calling the store.
//
// It exists because the canonicalisation assertion needs the sealed bytes and a
// store call cannot succeed without a database. It calls settings.Service.Seal
// directly rather than re-implementing what SettingsService.Put does around it,
// and the canonicalisation it applies is the same two lines the service applies —
// the one place this file duplicates production code, and it duplicates it
// deliberately so the assertion compares the SERVICE's output against the CIPHER's
// rather than against a third copy of the algorithm that could drift green.
func (f *settingsFakeService) recordSeal(ctx context.Context, userID string, document json.RawMessage) error {
	var value any
	if err := json.Unmarshal(document, &value); err != nil {
		return err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return err
	}
	sealed, err := settingsTestCipher().Seal(ctx, userID, canonical)
	if err != nil {
		return err
	}
	f.sealed = append(f.sealed, sealed)
	return nil
}

// settingsVerifier is the injected auth.TokenVerifier.
//
// IT ANSWERS THREE DEVICES AND NOT ONE, which is the reason it is not
// fakeDeviceVerifier: devices_fake_store_test.go's doc forbids widening that one
// into a map, and a one-device double cannot express "two devices of different
// users". The cases are a switch rather than a map for the same reason that file
// gives — a map would be a second source of truth about which credentials exist,
// and the only property under test is that a given token reaches a handler with
// the right device in its context.
//
// EVERY Device CARRIES A SCOPE, and that field is load-bearing rather than
// decorative: RequireDeviceToken compares the route's requirement against
// Device.Scope, so a Device with an empty Scope answers 403 and no handler in this
// file would ever run.
//
// The third case is the unowned device — authenticated, correctly scoped, and with
// an empty UserID — which is the only way the 403 arm is reachable through the
// router. Grounding confirmed no protected route has ever answered 403, so that
// arm has zero traffic today and this switch is the state that constructs it.
func (*settingsVerifier) VerifyDeviceToken(_ context.Context, token string) (auth.Device, error) {
	switch token {
	case settingsTestTokenA:
		return auth.Device{ID: settingsTestDeviceA, Name: "settings-test-a", Scope: auth.ScopeDevice, UserID: settingsTestUserA}, nil
	case settingsTestTokenB:
		return auth.Device{ID: settingsTestDeviceB, Name: "settings-test-b", Scope: auth.ScopeDevice, UserID: settingsTestUserB}, nil
	case settingsTestTokenUnowned:
		return auth.Device{ID: settingsTestDeviceUnowned, Name: "settings-test-unowned", Scope: auth.ScopeDevice}, nil
	default:
		return auth.Device{}, auth.ErrInvalidToken
	}
}

// settingsVerifier authenticates the three fixture credentials. It captures
// nothing, so it is a value type and two references to it are the same middleware
// argument.
type settingsVerifier struct{}

// settingsServer bundles the server under test with the double whose state a test
// asserts on, and with the log buffer a leak sweep reads.
type settingsServer struct {
	// srv is the server under test.
	srv *Server
	// svc is the injected collaborator, and its reads, writes and documents are
	// how a test proves which owner the handler asked for and what it sent.
	svc *settingsFakeService
	// log is the JSON log stream the server wrote into. The leak sweep reads it,
	// which is why the harness owns a logger of its own rather than reusing
	// quietTestLogger(): a quiet logger writes nowhere and a sweep over it would
	// find no leak because it found no log.
	log *bytes.Buffer
}

// newSettingsServer builds a server with every collaborator the settings routes
// need wired: the multi-owner Verifier, and a real *SettingsService over the real
// *internal/settings cipher and a poolless *store.PG.
//
// override, when non-nil, injects the two function fields a case needs BEFORE the
// server is built, because Deps.Settings is set at construction and there is no
// seam to change afterwards. A case that needs no override at all — the success
// paths, the 401 and 403 arms, the 404 miss — passes nil and drives the promoted
// production Get and Put.
//
// It builds over testDeps() and testConfig() rather than widening either, for the
// reason newDevicesServer states: testDeps() must stay free of a Settings field,
// because a non-nil Settings on every existing server test would turn the
// nil-collaborator cases into untestable ones. The logger writes into a buffer the
// harness hands back, so the leak sweep has a stream to read; every other case
// ignores it.
func newSettingsServer(t *testing.T, override func(*settingsFakeService)) (*Server, *settingsServer) {
	t.Helper()

	svc := &settingsFakeService{SettingsService: settingsRealService(t)}
	if override != nil {
		override(svc)
	}

	deps := testDeps()
	deps.Verifier = &settingsVerifier{}
	// THE FIELD IS THE DOUBLE, NOT THE SERVICE IT EMBEDS. Assigning
	// svc.SettingsService here would hand the handler the REAL *SettingsService
	// and every injected override in this package would be silently bypassed —
	// the handler would call the production Get over a poolless *store.PG and
	// answer 500 for a case that meant to drive a success. Deps.Settings is a
	// SettingsStore and *settingsFakeService implements it, so the double is
	// assignable to the field and its methods are the ones that run.
	deps.Settings = svc

	logger, buf := newTestLogger()
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	return srv, &settingsServer{srv: srv, svc: svc, log: buf}
}

// settingsRealService builds the REAL *SettingsService this package's tests drive
// over: the production cipher and a poolless *store.PG.
func settingsRealService(t *testing.T) *SettingsService {
	t.Helper()

	svc := NewSettingsService(settingsFakeStore(), settingsTestCipher())
	if svc == nil {
		t.Fatal("NewSettingsService() returned nil over a real cipher and a *store.PG: " +
			"the fixture every case in this package builds on would prove nothing")
	}
	return svc
}

// do drives one request through the REAL router, so the request runs the global
// middleware chain, the group's throttle and s.requireDeviceToken() before it
// reaches the handler.
//
// Every header is optional and empty means absent, which is what makes one helper
// enough for all sixteen arms: a missing credential, a missing If-Match and a
// missing If-None-Match are three of the arms and they are three empty strings
// here. devicesServer.do() sends no request body at all, so the settings tests
// carry their own rather than reshaping that one — postJSON in
// handlers_pairing_test.go is the in-package precedent for a body-carrying helper
// that leaves a shared one alone.
func (d *settingsServer) do(t *testing.T, method, path, token, body, ifMatch, ifNoneMatch string) *httptest.ResponseRecorder {
	t.Helper()

	// strings.NewReader("") rather than nil: httptest.NewRequest accepts a nil
	// body, but a PUT with a nil body and a handler that reads it would be a
	// different request from the one under test.
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	rec := httptest.NewRecorder()
	d.srv.Router().ServeHTTP(rec, req)
	return rec
}

// get is the GET spelling of do.
func (d *settingsServer) get(t *testing.T, token, ifNoneMatch string) *httptest.ResponseRecorder {
	t.Helper()
	return d.do(t, http.MethodGet, settingsPath, token, "", "", ifNoneMatch)
}

// put is the PUT spelling of do.
func (d *settingsServer) put(t *testing.T, token, body, ifMatch string) *httptest.ResponseRecorder {
	t.Helper()
	return d.do(t, http.MethodPut, settingsPath, token, body, ifMatch, "")
}

// storedDocument returns a fixture whose read answers a document at version 3, so
// a case that needs a success asks for one explicitly rather than depending on a
// default that could change under it.
func storedDocument() settingsGetFunc {
	return func(string) (json.RawMessage, int64, time.Time, bool, error) {
		return json.RawMessage(settingsTestDocument), 3,
			time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), true, nil
	}
}

// TestSettingsDeviceIDIsNotTheOwner is the fixture's own guard, and it exists
// because the two ids are deliberately different values.
//
// A handler that passed the device id where the owner id belongs would still be a
// non-empty string and would still look plausible in a log line, so the fixture
// makes the two unconfusable and this test asserts the difference holds.
func TestSettingsDeviceIDIsNotTheOwner(t *testing.T) {
	for _, id := range []string{settingsTestDeviceA, settingsTestDeviceB} {
		if id == settingsTestUserA || id == settingsTestUserB {
			t.Fatalf("the fixture's device id %q equals an owner id: the tenant assertion "+
				"would not be able to tell the two apart", id)
		}
	}
	if settingsTestUserA == settingsTestUserB {
		t.Fatal("the fixture's two owner ids are equal: the two-tenant assertions would " +
			"prove nothing")
	}
	// And the credentials are not the ids either, so a log line carrying a
	// credential cannot be mistaken for one carrying an identity.
	for _, token := range []string{settingsTestTokenA, settingsTestTokenB} {
		if token == settingsTestDeviceA || token == settingsTestUserA {
			t.Fatalf("the fixture's credential %q equals an id it should not equal", token)
		}
	}
}

// TestSettingsEveryDeviceInTheGroupCarriesAScope pins the fixture's own
// precondition, which is the one that would make every case in this file pass
// vacuously.
//
// auth.RequireDeviceToken compares the route's declared requirement against
// Device.Scope, so a Device with an empty Scope answers 403 from the middleware and
// no handler in this package would ever run — every success-path assertion would
// be asserting a 403's body. The three credentials are answered by a switch rather
// than a map for the reason settings_fake_store_test.go gives, and this test drives
// all three so the precondition is checked by the middleware rather than by reading
// the switch.
//
// The two owned credentials must reach a handler (200/404/500 are all "the
// middleware passed"); the unowned one must reach the handler's 403 arm rather than
// the middleware's 403, which is told apart by the message.
func TestSettingsEveryDeviceInTheGroupCarriesAScope(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
	})

	for _, tc := range []struct {
		name   string
		token  string
		want   int
		reason string
	}{
		{
			name: "device A of user A", token: settingsTestTokenA, want: http.StatusOK,
			reason: "the middleware passed and the handler answered the document",
		},
		{
			name: "device B of user B", token: settingsTestTokenB, want: http.StatusOK,
			reason: "the middleware passed for the second owner too",
		},
		{
			name: "the unowned device", token: settingsTestTokenUnowned,
			want: http.StatusForbidden,
			reason: "the middleware passed — a scope-less Device would have been refused " +
				"by it with a different message",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := d.get(t, tc.token, "")
			if rec.Code != tc.want {
				t.Fatalf("GET %s as %s = %d, want %d: %s (body %q)", settingsPath,
					tc.token, rec.Code, tc.want, tc.reason, rec.Body.String())
			}
			// The 403 arm's message is the HANDLER's, which is what tells the
			// unowned-device 403 apart from a middleware scope refusal.
			if tc.want == http.StatusForbidden {
				var body errorBody
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
				}
				if body.Error != settingsUnownedMessage {
					t.Errorf("error = %q, want the handler's %q: a scope-less Device is "+
						"refused by the middleware with a different message, and every "+
						"success case above would then be asserting a 403",
						body.Error, settingsUnownedMessage)
				}
			}
		})
	}
}

// canonicalBytes is encoding/json's own sort-and-emit, applied to the raw bytes a
// case pushed. It is the comparison the convergence assertion rests on, and it is
// deliberately NOT a re-decode into a map that a test then compares key by key:
// the difference under test IS the byte order, and a map comparison is blind to
// exactly that.
//
// It duplicates the two lines SettingsService.Put runs around the cipher, for the
// same reason recordSeal does — the assertion compares the SERVICE's output
// against the canonical form rather than against a third implementation that
// could drift green. If encoding/json ever stopped sorting map keys, this would
// stop matching the service's output and the convergence case would fail loudly.
func canonicalBytes(t *testing.T, document json.RawMessage) json.RawMessage {
	t.Helper()

	var value any
	if err := json.Unmarshal(document, &value); err != nil {
		t.Fatalf("the pushed document %s is not JSON: %v", document, err)
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("re-marshalling the pushed document %s: %v", document, err)
	}
	return canonical
}
