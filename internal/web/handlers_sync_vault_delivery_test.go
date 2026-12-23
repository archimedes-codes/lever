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
//     that encoding, with the base64 the adapter produces;
//   - the absent-row arm — has_vault_key false and an empty wrapped_key, not a
//     500 and not a null;
//   - the taxonomy arms — nil collaborator 503, unauthenticated 401 — each with
//     Cache-Control: no-store, because a wrapped key in a shared cache is a
//     leak whichever status line arrived with it;
//   - the read-failure arm — a fixed 500 whose log line carries the error's
//     TYPE and nothing of its text;
//   - the scoping rule — the exact owner id passed to the seam is the session's
//     human, and a request that tried to name another owner has no field to do
//     it with;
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
// response still carries no-store — the directive is the handler's first
// statement, before the nil check, so no arm can answer without it.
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
		t.Errorf("Cache-Control = %q, want %q on the 503 arm too: the directive is set before "+
			"the nil check so no arm can answer without it", got, syncVaultKeyNoStore)
	}
}

// TestVaultKeyDeliveryUnauthenticatedIs401 pins the session gate: a browser with
// no session is sent to login by RequireHumanSession, the route never reaches
// the seam, and no key material appears in the response.
//
// THE NO-STORE ASSERTION IS DELIBERATELY ABSENT HERE. The middleware answers the
// 401 BEFORE the handler runs, so the handler's first-statement directive never
// executes on this arm — the handler's own 401, where HumanFrom fails inside the
// handler, is pinned by TestVaultKeyDeliveryHandlerWithoutAHumanIs401 below,
// which drives the handler directly and asserts no-store on it.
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
	if strings.Contains(rec.Body.String(), "secret") {
		t.Errorf("the unauthenticated response carried key material:\n%s", rec.Body.String())
	}
	if len(reader.wrappedReads) != 0 {
		t.Errorf("the unauthenticated request reached the seam: reads %v", reader.wrappedReads)
	}
}

// TestVaultKeyDeliveryHandlerWithoutAHumanIs401 pins the handler's OWN 401 arm:
// the defensive HumanFrom branch inside syncVaultKeyHandler, reached when the
// middleware let a request through without injecting a Human. This arm is the
// handler's own response, so it carries no-store from the handler's first
// statement — the property the router-driven 401 above cannot show.
func TestVaultKeyDeliveryHandlerWithoutAHumanIs401(t *testing.T) {
	reader := newFakeSyncReader()
	reader.setWrappedKey("user-1", base64.StdEncoding.EncodeToString([]byte("secret")), true)

	// Drive the handler directly, with no Human on the context: the middleware
	// is bypassed, so this is the handler's own 401 and not the middleware's.
	handler := syncVaultKeyHandler(WebsiteConfig{Sync: reader, Logger: newLogBuffer().Logger()})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, syncVaultKeyPath, nil))

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("the handler without a Human = %d, want 401 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != syncVaultKeyNoStore {
		t.Errorf("Cache-Control = %q, want %q on the handler's own 401 arm: the directive is "+
			"the handler's first statement, so every arm it answers carries it", got,
			syncVaultKeyNoStore)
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
	if got := rec.Header().Get("Content-Type"); got != vaultKeyJSONContentType {
		t.Errorf("Content-Type = %q, want %q on the 500 arm: the route answers one shape",
			got, vaultKeyJSONContentType)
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
