// The browser vault-unlock DELIVERY route's tests: GET /sync/vault-key hands the
// signed-in human's wrapped recovery key to their own browser, and nothing else.
//
// ITS TWINS ARE handlers_sync_test.go (the metadata table and the ciphertext
// export) and handlers_sync_vault_test.go (what the page renders about the
// derivation inputs and the asset). This file is the third subject — the route
// that DELIVERS the wrapped key — and it exists as its own file because the
// delivery's subject is a different trust boundary from either twin: the twins
// move metadata and ciphertext that the server cannot open either, while this
// route moves the one column sync_vault_keys holds that a valid credential
// could use. The split is the one AGENTS.md's breakpoint rule asks for, made in
// the commit that grew handlers_sync.go past it rather than after.
//
// THE FAKE AND THE HARNESS (fakeSyncReader, syncRouter, syncTime) STAY IN
// handlers_sync_test.go: they are the injection surface every sync test drives
// through, and duplicating them would be two authorities over one fixture. The
// fake's wrapped map and WrappedVaultKeyFor method live with it for the same
// reason.
//
// WHAT IS UNDER TEST HERE:
//
//   - the success arm's exact wire shape — wrapped_key and has_vault_key, in
//     that encoding, with the base64 the adapter produces; JSON is retained on
//     this arm only;
//   - the absent-row arm — has_vault_key false and an empty wrapped_key, not a
//     500 and not a null;
//   - the error arms answer the package's FIXED HTML messages (respondHTML),
//     the same shape the session middleware uses — the committed plan pins the
//     two JSON fields on success and fixed error responses, and does not
//     require JSON errors;
//   - Cache-Control: no-store on EVERY arm, set by the route-scoped
//     syncVaultKeyNoStoreMiddleware mounted BEFORE RequireHumanSession in
//     routes.go — so it also covers the arms the session middleware answers
//     itself (the 401 redirect, the 503 unavailable and the 500
//     misconfiguration), which a handler-first statement can never reach;
//   - the taxonomy arms — nil collaborator 503, unauthenticated 401 — each
//     with no-store, because a wrapped key in a shared cache is a leak
//     whichever status line arrived with it;
//   - the read-failure arm — a fixed 500 whose log line carries the error's
//     TYPE and nothing of its text;
//   - the scoping rule — the exact owner id passed to the seam is the session's
//     human, and a request that tried to name another owner has no field to do
//     it with;
//   - the no-store directive is ROUTE-SCOPED: the other sync routes and the
//     pages do not carry it;
//   - log hygiene, adversarially: a wrapped key in raw AND base64 form, a salt,
//     and an error carrying secret text must all stay out of every log line the
//     route writes, on the success arm and on the failure arm alike.
package web

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// TestVaultKeyDeliverySuccessIsJSONWithTheWrappedKey pins the success arm's
// whole contract: status 200, the JSON content type, Cache-Control: no-store,
// and exactly the two fields the route's wire shape declares — wrapped_key as
// the base64 the seam returned and has_vault_key true.
//
// THE BASE64 ASSERTION IS A ROUND TRIP, not a string comparison against a
// fixture literal: the test decodes wrapped_key and compares the BYTES, so an
// adapter that hex-encoded or raw-dumped the key would fail here rather than
// pass on a coincidentally matching string.
func TestVaultKeyDeliverySuccessIsJSONWithTheWrappedKey(t *testing.T) {
	// The wrapped key is TEST bytes standing in for sync's sealed output: a
	// nonce-sized prefix and a tag-sized tail, the shape internal/sync's wrap
	// produces. Nothing here imports internal/sync and it must not — the route
	// delivers bytes and derives nothing.
	wrapped := []byte("wrapped-recovery-key-material-0123456789")
	wantB64 := base64.StdEncoding.EncodeToString(wrapped)

	reader := newFakeSyncReader()
	reader.setWrappedKey("user-1", wantB64, true)
	router, cookie, logBuf := syncRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != vaultKeyJSONContentType {
		t.Errorf("Content-Type = %q, want %q", got, vaultKeyJSONContentType)
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q: a wrapped key in a shared cache is a leak",
			got, syncVaultKeyNoStore)
	}

	// THE EXACT WIRE SHAPE: unmarshal into the route's own response type and
	// compare field by field, then assert the raw body carries no third key.
	var delivery vaultKeyDeliveryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &delivery); err != nil {
		t.Fatalf("the delivery body is not JSON (%v):\n%q", err, rec.Body.String())
	}
	if delivery.WrappedKey != wantB64 {
		t.Errorf("wrapped_key = %q, want the base64 the seam returned %q", delivery.WrappedKey, wantB64)
	}
	if !delivery.HasVaultKey {
		t.Error("has_vault_key = false for a user with a wrapped-key row, so the browser would " +
			"conclude it never enrolled")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the delivery body is not a JSON object (%v)", err)
	}
	if len(raw) != 2 {
		t.Errorf("the delivery body has %d keys, want exactly wrapped_key and has_vault_key: %s",
			len(raw), rec.Body.String())
	}
	for _, key := range []string{"wrapped_key", "has_vault_key"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("the delivery body has no %s key: %s", key, rec.Body.String())
		}
	}
	// THE ROUND TRIP: decoding wrapped_key must give back the stored bytes.
	decoded, err := base64.StdEncoding.DecodeString(delivery.WrappedKey)
	if err != nil {
		t.Fatalf("wrapped_key is not base64 (%v): %q", err, delivery.WrappedKey)
	}
	if string(decoded) != string(wrapped) {
		t.Errorf("decoded wrapped_key = %q, want the stored bytes %q", decoded, wrapped)
	}

	// The audit record carries identity and shape and no key material: the
	// human's id, the route and the boolean. The wrapped key — raw or base64 —
	// must not appear.
	out := logBuf.String()
	if !strings.Contains(out, "vault key delivered to browser") {
		t.Errorf("the delivery wrote no audit record:\n%s", out)
	}
	for _, leak := range []string{wantB64, string(wrapped)} {
		if strings.Contains(out, leak) {
			t.Errorf("the delivery's audit record carried key material %q:\n%s", leak, out)
		}
	}
}

// TestVaultKeyDeliveryAbsentRowIsNotAnError pins the miss arm: a human who never
// enrolled gets has_vault_key false and an empty wrapped_key with a 200 — the
// same miss shape store.ReadVaultKey gives — and not a 500, a null or an
// omitted field.
func TestVaultKeyDeliveryAbsentRowIsNotAnError(t *testing.T) {
	reader := newFakeSyncReader()
	// No setWrappedKey: the fake answers the miss for every owner.
	router, cookie, _ := syncRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s with no vault key = %d, want 200 (body %q): a miss is the state a "+
			"first enrolment arrives in, not a failure", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q", got, syncVaultKeyNoStore)
	}
	var delivery vaultKeyDeliveryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &delivery); err != nil {
		t.Fatalf("the delivery body is not JSON (%v):\n%q", err, rec.Body.String())
	}
	if delivery.HasVaultKey {
		t.Error("has_vault_key = true for a user with no row: the browser would offer an unlock " +
			"control that cannot derive anything")
	}
	if delivery.WrappedKey != "" {
		t.Errorf("wrapped_key = %q for a user with no row, want \"\": the miss and the row must "+
			"not be confusable", delivery.WrappedKey)
	}
	// The field is PRESENT even when empty: a browser reading the shape needs
	// the key to be there and empty, not absent.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("the delivery body is not a JSON object (%v)", err)
	}
	if _, ok := raw["wrapped_key"]; !ok {
		t.Errorf("the miss body omits wrapped_key entirely: %s", rec.Body.String())
	}
}

// TestVaultKeyDeliveryNilCollaboratorIs503 pins the taxonomy's 503 case on the
// delivery route: the handler is real and the collaborator is nil, and the
// response still carries no-store. The directive is set by the route-scoped
// syncVaultKeyNoStoreMiddleware, mounted before RequireHumanSession, so it is
// on the response writer before the handler's own nil check runs.
func TestVaultKeyDeliveryNilCollaboratorIs503(t *testing.T) {
	router, cookie, _ := syncRouter(t, nil, "user-1")

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s with a nil reader = %d, want 503 (body %q)",
			syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the 503 arm too: the route-scoped middleware "+
			"sets it before the session middleware and the handler run", got, syncVaultKeyNoStore)
	}
	if got := rec.Header().Get("Content-Type"); got != htmlContentType {
		t.Errorf("Content-Type = %q, want %q on the 503 arm: the error arms answer the "+
			"package's fixed HTML messages, not JSON", got, htmlContentType)
	}
}

// TestVaultKeyDeliveryUnauthenticatedIs401 pins the session gate: a browser with
// no session is sent to login by RequireHumanSession, the route never reaches
// the seam, and no key material appears in the response.
//
// THE NO-STORE ASSERTION IS THE POINT OF THIS TEST. RequireHumanSession answers
// the 401 BEFORE the handler runs, so a handler-first Cache-Control statement
// would never execute on this arm. The route-scoped
// syncVaultKeyNoStoreMiddleware is mounted BEFORE session in routes.go — chi
// applies r.With's middlewares in the order listed, first listed outermost — so
// the header is already on the response writer when the middleware writes its
// 401. This test drives the full router and asserts the header on the
// middleware's own response, which is the arm the old handler-first approach
// could not cover.
func TestVaultKeyDeliveryUnauthenticatedIs401(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setWrappedKey("user-1", base64.StdEncoding.EncodeToString([]byte("secret")), true)
	router, _, _ := syncRouter(t, reader, "")

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("GET %s unauthenticated = %d, want 401", syncVaultKeyPath, rec.Code)
	}
	if got := rec.Header().Get("Location"); got != loginPath {
		t.Errorf("Location = %q, want the login path", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the middleware's own 401: the no-store "+
			"middleware is mounted before session so it covers this arm", got, syncVaultKeyNoStore)
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Errorf("the unauthenticated response carried key material:\n%s", rec.Body.String())
	}
	if len(reader.wrappedReads) != 0 {
		t.Errorf("the unauthenticated request reached the seam: reads %v", reader.wrappedReads)
	}
}

// TestVaultKeyDeliveryHandlerWithoutAHumanIs401 pins the handler's OWN 401 arm:
// the defensive HumanFrom branch inside syncVaultKeyHandler, reached when the
// middleware let a request through without injecting a Human. The route-scoped
// no-store middleware wraps the handler directly here, so this arm carries the
// directive too — the same property the router-driven 401 above shows for the
// middleware's own response.
func TestVaultKeyDeliveryHandlerWithoutAHumanIs401(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setWrappedKey("user-1", base64.StdEncoding.EncodeToString([]byte("secret")), true)

	// Drive the handler directly, with no Human on the context: the session
	// middleware is bypassed, so this is the handler's own 401. The no-store
	// middleware wraps it the way routes.go mounts it, so the directive is
	// present on this arm as well.
	handler := syncVaultKeyNoStoreMiddleware(syncVaultKeyHandler(WebsiteConfig{Sync: reader, Logger: newLogBuffer().Logger()}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("the handler without a Human = %d, want 401 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the handler's own 401 arm: the route-scoped "+
			"middleware sets it before the handler runs", got, syncVaultKeyNoStore)
	}
	if len(reader.wrappedReads) != 0 {
		t.Errorf("the handler without a Human reached the seam: reads %v", reader.wrappedReads)
	}
}

// TestVaultKeyDeliveryPassesTheExactOwnerIDToTheSeam pins the scoping rule: the
// id the seam is asked about is the session's human and nobody else's. The
// route takes no parameter, so there is no field a request could use to name
// another owner — the assertion is that the recorded read is exactly the
// caller's id, and that a query string trying to name one is ignored.
func TestVaultKeyDeliveryPassesTheExactOwnerIDToTheSeam(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setWrappedKey("user-1", base64.StdEncoding.EncodeToString([]byte("mine")), true)
	reader.setWrappedKey("user-2", base64.StdEncoding.EncodeToString([]byte("not-mine")), true)
	router, cookie, _ := syncRouter(t, reader, "user-1")

	// The query string carries an id naming ANOTHER owner. The route has no
	// parameter for it, so the seam must still be asked about user-1 only.
	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath+"?user_id=user-2", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if len(reader.wrappedReads) != 1 || reader.wrappedReads[0] != "user-1" {
		t.Errorf("WrappedVaultKeyFor was asked about %v, want exactly [user-1]: the owner must "+
			"come from the session, never from the request", reader.wrappedReads)
	}
	var delivery vaultKeyDeliveryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &delivery); err != nil {
		t.Fatalf("the delivery body is not JSON (%v)", err)
	}
	want := base64.StdEncoding.EncodeToString([]byte("mine"))
	if delivery.WrappedKey != want {
		t.Errorf("wrapped_key = %q, want the caller's own key %q: a request that named another "+
			"owner must not change whose key is delivered", delivery.WrappedKey, want)
	}
}

// TestVaultKeyDeliveryReadFailureIsAFixed500 pins the failure arm: a store
// failure is an error, the route answers its fixed 500 with no-store, and the
// log line carries the error's TYPE and nothing of its text.
//
// THE ADVERSARIAL ERROR CARRIES SECRET TEXT ON PURPOSE. A driver error over
// sync_vault_keys can echo a bound parameter, and on this table the bound value
// IS the wrapped key — so an error whose message quotes one is exactly the
// shape the type-only logger exists for. If the handler logged `err` raw, this
// test would find the secret in the journal.
func TestVaultKeyDeliveryReadFailureIsAFixed500(t *testing.T) {
	const secret = "WRAPPED-KEY-SECRET-MUST-NEVER-REACH-A-LOG"
	reader := newFakeSyncReader()
	reader.wrappedErr = errors.New("store: read wrapped vault key: bound parameter " + secret)
	router, cookie, logBuf := syncRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET %s with a failing reader = %d, want 500 (body %q)",
			syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the 500 arm", got, syncVaultKeyNoStore)
	}
	if got := rec.Header().Get("Content-Type"); got != htmlContentType {
		t.Errorf("Content-Type = %q, want %q on the 500 arm: the error arms answer the "+
			"package's fixed HTML messages, not JSON", got, htmlContentType)
	}
	// The response body is a fixed literal and never the error's text.
	if strings.Contains(rec.Body.String(), secret) {
		t.Errorf("the 500 body carried the error's text:\n%s", rec.Body.String())
	}
	// The log line names the failure and carries the TYPE, never the text.
	out := logBuf.String()
	if !strings.Contains(out, "web: read wrapped vault key failed") {
		t.Errorf("the failure wrote no log record:\n%s", out)
	}
	if strings.Contains(out, secret) {
		t.Errorf("the failure's log line carried the error's secret text:\n%s", out)
	}
}

// TestVaultKeyDeliveryNeverLogsKeyMaterialIsTheAdversarialHalf: the success arm
// with a key that is recognisable in BOTH encodings, plus a salt and params that
// must not appear either. Every log line this route writes — the audit record
// and any error arm — is inspected for the raw bytes, the base64, the salt and
// the params. A handler that logged the response body, the wrapped key, a salt
// or a raw error would fail here.
func TestVaultKeyDeliveryNeverLogsKeyMaterial(t *testing.T) {
	// Distinct sentinels in each form a log line could carry them: the raw key
	// bytes, their base64, the salt, the params JSON and the human's own id is
	// identity and is EXPECTED in the audit record — the key material is not.
	rawKey := []byte("RAW-WRAPPED-KEY-SENTINEL-7f3a9c")
	b64Key := base64.StdEncoding.EncodeToString(rawKey)
	const salt = "U0FMVC1TRU5USU5FTC0xMmM4OQ=="
	const params = `{"iterations":600000,"sentinel":"PARAMS-SENTINEL"}`

	reader := newFakeSyncReader()
	reader.setWrappedKey("user-1", b64Key, true)
	// The derivation inputs ride on the manifest half of the same fake, so a
	// handler that reached for them while delivering the key would expose them.
	reader.setVaultKey(SyncManifest{
		HasVaultKey: true,
		KDFParams:   params,
		KDFVersion:  1,
		KDFSalt:     salt,
	})
	router, cookie, logBuf := syncRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", syncVaultKeyPath, rec.Code, rec.Body.String())
	}

	out := logBuf.String()
	for _, leak := range []string{string(rawKey), b64Key, salt, params, "PARAMS-SENTINEL"} {
		if strings.Contains(out, leak) {
			t.Errorf("the delivery's log lines carried %q:\n%s", leak, out)
		}
	}
	// The audit record is EXPECTED to carry the human's id and the route —
	// identity and shape — and nothing else about the key.
	if !strings.Contains(out, "user-1") || !strings.Contains(out, syncVaultKeyPath) {
		t.Errorf("the audit record lost its identity and shape fields:\n%s", out)
	}
}

// TestVaultKeyDeliveryErrorArmNeverLogsTheResponseBody is the failure arm's
// adversarial half: the failing reader's error carries the key in its text, and
// the route must log the TYPE and answer a fixed body. Both the log and the
// response are inspected for the secret in raw and base64 form.
func TestVaultKeyDeliveryErrorArmNeverLogsTheResponseBody(t *testing.T) {
	rawKey := []byte("ERROR-ARM-RAW-KEY-SENTINEL")
	b64Key := base64.StdEncoding.EncodeToString(rawKey)
	reader := newFakeSyncReader()
	// The error quotes the key in BOTH encodings, the way a driver error that
	// echoed a bound parameter would.
	reader.wrappedErr = errors.New("store: read wrapped vault key: " + string(rawKey) + " / " + b64Key)
	router, cookie, logBuf := syncRouter(t, reader, "user-1")

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET %s with a failing reader = %d, want 500", syncVaultKeyPath, rec.Code)
	}
	out := logBuf.String()
	for _, leak := range []string{string(rawKey), b64Key} {
		if strings.Contains(out, leak) {
			t.Errorf("the error arm's log line carried key material %q:\n%s", leak, out)
		}
	}
	body := rec.Body.String()
	for _, leak := range []string{string(rawKey), b64Key} {
		if strings.Contains(body, leak) {
			t.Errorf("the error arm's response body carried key material %q:\n%s", leak, body)
		}
	}
}

// TestVaultKeyDeliveryMiddleware503ArmCarriesNoStore pins the no-store directive
// on the arms RequireHumanSession answers BEFORE the handler runs. A nil
// SessionStore makes the session middleware answer 503 itself; the handler is
// never invoked, so only a middleware mounted BEFORE session can put no-store
// on this response. The router drives the full stack, which is the only way to
// prove the mount order.
func TestVaultKeyDeliveryMiddleware503ArmCarriesNoStore(t *testing.T) {
	// A nil SessionStore: IsConfigured is false, so RequireHumanSession answers
	// its own 503 before any cookie is read and before the handler runs.
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   nil,
		Sync:       newFakeSyncReader(),
		Protection: mustProtection(t),
		Logger:     newLogBuffer().Logger(),
	})

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s with a nil SessionStore = %d, want 503 (body %q)",
			syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the session middleware's own 503: the "+
			"no-store middleware is mounted before session, so it covers this arm", got,
			syncVaultKeyNoStore)
	}
}

// TestVaultKeyDeliveryMiddleware500ArmCarriesNoStore pins the same property on
// the 500 arm: an empty loginPath makes RequireHumanSession answer 500 itself,
// before the handler runs. The middleware stack is built by hand in the same
// order routes.go mounts it, which is what proves the wrap direction.
func TestVaultKeyDeliveryMiddleware500ArmCarriesNoStore(t *testing.T) {
	// An empty loginPath is the misconfiguration arm: the session middleware
	// answers 500 with sessionMisconfiguredMessage before reading any cookie.
	sessions := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	handler := syncVaultKeyNoStoreMiddleware(
		RequireHumanSession(sessions, "")(syncVaultKeyHandler(WebsiteConfig{
			Sync:   newFakeSyncReader(),
			Logger: newLogBuffer().Logger(),
		})),
	)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET %s with an empty loginPath = %d, want 500 (body %q)",
			syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the session middleware's own 500: the "+
			"no-store middleware wraps session in the same order routes.go mounts it", got,
			syncVaultKeyNoStore)
	}
}

// TestVaultKeyDeliveryMiddleware503OnSessionLookupFailureCarriesNoStore pins the
// third middleware arm the review named: the session store is configured but the
// lookup fails, so RequireHumanSession answers 503 itself. The no-store
// middleware wraps it and the header is present.
func TestVaultKeyDeliveryMiddleware503OnSessionLookupFailureCarriesNoStore(t *testing.T) {
	sessions := NewSessionService(&failingSessionStore{}, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	handler := syncVaultKeyNoStoreMiddleware(
		RequireHumanSession(sessions, loginPath)(syncVaultKeyHandler(WebsiteConfig{
			Sync:   newFakeSyncReader(),
			Logger: newLogBuffer().Logger(),
		})),
	)

	req := httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: strings.Repeat("cd", sessionIDBytes)})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s with a failing session store = %d, want 503 (body %q)",
			syncVaultKeyPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the session-lookup-failure 503: the "+
			"no-store middleware covers every arm session answers itself", got,
			syncVaultKeyNoStore)
	}
}

// TestVaultKeyDeliveryNoStoreIsRouteScoped pins the scoping half of the fix: the
// directive is mounted on GET /sync/vault-key and on NO other route. The other
// sync routes and the pages must not inherit it — the static assets keep their
// public max-age=300, and a router-level Use would have leaked the directive
// onto every response in the website.
func TestVaultKeyDeliveryNoStoreIsRouteScoped(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setManifest("user-1", SyncRecordSummary{RecordID: "rec-1", Version: 1, Size: 10, UpdatedAt: syncTime()})
	router, cookie, _ := syncRouter(t, reader, "user-1")

	for _, path := range []string{syncPath, syncExportPath, staticPath, staticDOMPath, homePath} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if got := rec.Header().Get("Cache-Control"); got == syncVaultKeyNoStore {
			t.Errorf("GET %s carried Cache-Control: no-store; the directive is route-scoped "+
				"to %s and must not leak onto other routes", path, syncVaultKeyPath)
		}
	}
}
