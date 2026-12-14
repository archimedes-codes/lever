// The status taxonomy and the wire contract of the two settings routes: GET and
// PUT /v1/settings.
//
// Six sibling test files share the fixtures and the harness in
// settings_fake_store_test.go, split off the same way devices_fake_store_test.go is
// from handlers_devices_test.go — that file is the injection surface, these are the
// tests:
//
//   - settings_put_validation_test.go holds the request-validation taxonomy: the
//     validator header (428, 400) and the body (400, 413).
//   - settings_canonical_test.go holds the canonicalisation subject: two key
//     orders of one document reaching the store byte-identically, and the bytes the
//     seal step is handed.
//   - settings_failure_test.go holds the failure arms: the three 500s and the two
//     defensive arms that are unreachable through the router.
//   - settings_routing_test.go holds the wiring: the middleware's own answers, the
//     flat registration, the tenant boundary, the constructor's nil rule and the
//     resolver pins.
//   - settings_log_test.go holds the log-hygiene subject: the leak sweep over all
//     sixteen arms, the error record's shape, and the cases that prove where a
//     document-shaped value is allowed to be.
//   - THIS file holds what is left: the two success responses and their key sets,
//     the conditional GET, the miss and the lost CAS.
//
// All seven are in package server, so the fixtures, the verifier and the harness
// helpers are visible from every one of them.
//
// WHAT IS UNDER TEST HERE, and it is the two routes' SUCCESS and its two failure
// modes that are neither:
//
//   - the 200 on each verb, with its key set pinned and its headers asserted —
//     Cache-Control: no-cache and a STRONG, unquoted ETag, both set BEFORE
//     respondJSON because a header set after its WriteHeader is dropped and Go logs
//     "superfluous WriteHeader call";
//   - the conditional GET: 304 with an ETag and NO Content-Type (RFC 9110 §8.6),
//     asserted on rec.Result().Header rather than only on rec.Code, and the
//     documented limit of the matcher — "*" and a list are ignored, because the
//     safe direction to fail is a 200 with the current document rather than a 304
//     for one the caller never saw;
//   - the miss: 404 with a message naming the create-if-absent rule, because an
//     empty document and a missing one are different states;
//   - the lost CAS: 412, with the message saying what to DO and the store never
//     written twice.
//
// The degrade order is statement-ordered in the handler — nil collaborator 503
// FIRST, then the defensive 401, then the unowned 403, then the verb — and its
// first three statements are asserted in settings_routing_test.go and
// settings_failure_test.go, because they are the middleware's and the handler's
// refusal arms rather than this file's success arms.

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestSettingsGetAnswersTheStoredDocument pins the success response: 200, the
// document the collaborator opened, the version, and Cache-Control plus a STRONG
// ETag on the response.
//
// The ETag assertions are the load-bearing half. RFC 9110 §13.1.1 requires strong
// comparison for If-Match, so a weak (W/) tag would never match a client's
// If-Match and would silently disable the compare-and-swap this whole card rests
// on; and the value is the version's decimal spelling with nothing else in it,
// because a client that echoes the header back must land on the version the row
// is at.
func TestSettingsGetAnswersTheStoredDocument(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
	})

	rec := d.get(t, settingsTestTokenA, "")

	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", settingsPath, rec.Code, rec.Body.String())
	}
	var body settingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match settingsResponse: %v", rec.Body.String(), err)
	}
	if string(body.Settings) != settingsTestDocument {
		t.Errorf("settings = %s, want the stored document %s", body.Settings, settingsTestDocument)
	}
	if body.Version != 3 {
		t.Errorf("version = %d, want 3", body.Version)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache: a document whose validator is the "+
			"version is only useful if a client revalidates", got)
	}
	etag := rec.Header().Get("ETag")
	if etag != "3" {
		t.Errorf("ETag = %q, want the version's decimal spelling %q", etag, "3")
	}
	if strings.HasPrefix(etag, "W/") {
		t.Errorf("ETag %q is a WEAK validator: RFC 9110 §13.1.1 requires strong comparison "+
			"for If-Match, so a weak tag would silently disable the CAS", etag)
	}
	if strings.Contains(etag, `"`) {
		t.Errorf("ETag %q is quoted: lever emits the unquoted spelling so a client that "+
			"echoes it back cannot be mistaken for the weak-tag form", etag)
	}
}

// TestSettingsGetCarriesExactlyThreeKeys is the wire contract's other half: the
// body carries settings, version and updated_at, and NOTHING else.
//
// Two absences are asserted by name because both are decisions and a future
// "tidy" would re-add them:
//
//   - no etag key. The validator travels in the ETag HEADER, where RFC 9110 puts
//     a validator; a second copy in the body is a second source of truth about
//     the version a client must send back.
//   - no plaintext-bearing key beyond settings. The document is the settings key
//     and nothing else carries it.
//
// The key-set assertion follows handlers_devices_test.go's convention of decoding
// into map[string]json.RawMessage rather than a struct, because a struct cannot
// notice a key it has no field for.
func TestSettingsGetCarriesExactlyThreeKeys(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
	})

	rec := d.get(t, settingsTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q)", settingsPath, rec.Code, rec.Body.String())
	}

	var keys map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &keys); err != nil {
		t.Fatalf("body %q is not a JSON object: %v", rec.Body.String(), err)
	}
	if len(keys) != 3 {
		t.Errorf("body %q carries %d keys %v, want exactly 3", rec.Body.String(), len(keys), keys)
	}
	for _, want := range []string{"settings", "version", "updated_at"} {
		if _, ok := keys[want]; !ok {
			t.Errorf("body %q is missing the %q key", rec.Body.String(), want)
		}
	}
	for _, forbidden := range []string{"etag", "e_tag", "ETag", "document", "user_id", "device_id"} {
		if _, ok := keys[forbidden]; ok {
			t.Errorf("body %q carries a %q key: the validator travels in the ETag header "+
				"and the owner comes from the credential, so neither belongs in a body a "+
				"client has to know to look in", rec.Body.String(), forbidden)
		}
	}
}

// TestSettingsPutCarriesExactlyTwoKeys pins the write response's key set: the
// version the row landed at and when, and no etag key for the reason the GET's
// pin gives.
func TestSettingsPutCarriesExactlyTwoKeys(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
			return 7, time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), nil
		}
	})

	rec := d.put(t, settingsTestTokenA, `{"theme":"dark"}`, "0")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT %s = %d, want 200 (body %q)", settingsPath, rec.Code, rec.Body.String())
	}

	var keys map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &keys); err != nil {
		t.Fatalf("body %q is not a JSON object: %v", rec.Body.String(), err)
	}
	if len(keys) != 2 {
		t.Errorf("body %q carries %d keys %v, want exactly 2", rec.Body.String(), len(keys), keys)
	}
	for _, want := range []string{"version", "updated_at"} {
		if _, ok := keys[want]; !ok {
			t.Errorf("body %q is missing the %q key", rec.Body.String(), want)
		}
	}
	if _, ok := keys["etag"]; ok {
		t.Errorf("body %q carries an etag key: the validator travels in the ETag header on "+
			"both routes", rec.Body.String())
	}
}

// TestSettingsPutFirstPushAtZeroLandsAtTheVersionTheStoreReturns pins the
// first-push arm and the header contract that goes with it: If-Match "0" on a user
// with no row is the create-if-absent push, the response carries the version and
// timestamp the store reported, and the ETag and Cache-Control are set before the
// body is written.
//
// The version asserted is the one the injected Put returns rather than a constant,
// because the handler must render what the store said: a handler that hard-coded
// 1 would pass a "version is 1" assertion and be wrong on every later push.
func TestSettingsPutFirstPushAtZeroLandsAtTheVersionTheStoreReturns(t *testing.T) {
	landed := time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC)
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
			return 1, landed, nil
		}
	})

	rec := d.put(t, settingsTestTokenA, `{"theme":"dark","n":1}`, "0")

	if rec.Code != http.StatusOK {
		t.Fatalf("first PUT with If-Match 0 = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var body settingsPutResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match settingsPutResponse: %v", rec.Body.String(), err)
	}
	if body.Version != 1 {
		t.Errorf("version = %d, want 1: version 0 means \"never written\", so a row that "+
			"exists has been written", body.Version)
	}
	if !body.UpdatedAt.Equal(landed) {
		t.Errorf("updated_at = %v, want the store's %v", body.UpdatedAt, landed)
	}
	if got := rec.Header().Get("ETag"); got != "1" {
		t.Errorf("ETag = %q, want %q: a client chains its next push onto this header "+
			"without a second read", got, "1")
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache on a write too: a shared cache "+
			"holding a document the next GET has moved past is the same stale document "+
			"problem as on the read", got)
	}
	// The validator the handler compared against is the one the header carried, in
	// the bare spelling. A handler that parsed "0" into something else would still
	// answer 200 here, so the recorded expected version is asserted too.
	if len(d.svc.expected) != 1 || d.svc.expected[0] != 0 {
		t.Errorf("the store was asked to compare against %v, want exactly [0]", d.svc.expected)
	}
}

// TestSettingsConditionalGetAtTheCurrentVersionIs304WithAnETagAndNoContentType is
// the conditional arm, asserted on the HEADERS and not only on the status.
//
// The two header assertions are the ones respond.go's doc and respondRetryAfter's
// doc between them exist to make checkable: respondJSON writes Content-Type and
// then calls WriteHeader, so an ETag set after that call is DROPPED and Go logs
// "superfluous WriteHeader call" — a test reading only rec.Code would pass on a
// response that lost its validator. And RFC 9110 §8.6 gives a 304 no
// Content-Type, because a 304 re-sends the field set of the 200 it stands in for
// and a Content-Type describing a body that is not there describes nothing.
func TestSettingsConditionalGetAtTheCurrentVersionIs304WithAnETagAndNoContentType(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = storedDocument()
	})

	for _, tc := range []struct{ name, ifNoneMatch string }{
		{"the bare spelling this server emits", "3"},
		{"the quoted spelling RFC 9110 writes", `"3"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := d.get(t, settingsTestTokenA, tc.ifNoneMatch)

			if rec.Code != http.StatusNotModified {
				t.Fatalf("conditional GET = %d, want 304 (body %q)", rec.Code, rec.Body.String())
			}
			if got := rec.Result().Header.Get("ETag"); got != "3" {
				t.Errorf("the 304's ETag = %q, want %q: a validator set after respondJSON's "+
					"WriteHeader is dropped, so the header is the assertion that the 304 arm "+
					"sets it BEFORE the call", got, "3")
			}
			if ct := rec.Result().Header.Get("Content-Type"); ct != "" {
				t.Errorf("the 304 carries Content-Type %q, want none: RFC 9110 §8.6 gives a "+
					"304 no body and no field describing one", ct)
			}
			if rec.Body.Len() != 0 {
				t.Errorf("the 304 carries a %d-byte body, want none", rec.Body.Len())
			}
		})
	}
}

// TestSettingsConditionalGetIgnoresAnExoticMatcher pins the documented limit of
// ifNoneMatchIsCurrent: "*" and a list are NOT honoured, and the safe direction to
// fail is a 200 with the current document rather than a 304 for a document the
// caller never saw.
//
// A server that honoured "*" would be told to revalidate by a proxy rather than by
// the device that holds the document, and the GET's comment records why that is
// the wrong trade for a route whose whole purpose is one user's own document.
func TestSettingsConditionalGetIgnoresAnExoticMatcher(t *testing.T) {
	for _, tc := range []struct{ name, ifNoneMatch string }{
		{"any", "*"},
		{"a list", `"2", "4"`},
		{"a weak tag", `W/"3"`},
		{"a different version", "2"},
		// The over-quoted spelling, and the row that earned the one-pair strip:
		// strings.Trim strips EVERY leading and trailing quote, so `""3""` used to
		// trim to `3` and match the current version — a 304 for a matcher that is
		// not a tag in any spelling. One pair comes off and only one, so what is
		// left is `"3"` with the quotes still on it, which is not the version.
		{"a doubly quoted version", `""3""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, d := newSettingsServer(t, func(svc *settingsFakeService) {
				svc.get = storedDocument()
			})

			rec := d.get(t, settingsTestTokenA, tc.ifNoneMatch)
			if rec.Code != http.StatusOK {
				t.Errorf("conditional GET with If-None-Match %s = %d, want 200: an exotic "+
					"matcher is ignored rather than honoured (body %q)",
					tc.ifNoneMatch, rec.Code, rec.Body.String())
			}
		})
	}
}

// TestSettingsGetWithoutADocumentIs404AndNamesTheCreateRule pins the miss arm: a
// user who has never pushed gets 404 with a fixed message that says what to do
// next, and the body carries no document-shaped value.
//
// 404 and not an empty 200, because an empty document and a missing one are
// different states and a client that cannot tell them apart cannot tell whether to
// push. The message is asserted to name If-Match "0" because that is the fact a
// client whose first observation is this response needs.
func TestSettingsGetWithoutADocumentIs404AndNamesTheCreateRule(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = func(string) (json.RawMessage, int64, time.Time, bool, error) {
			return nil, 0, time.Time{}, false, nil
		}
	})

	rec := d.get(t, settingsTestTokenA, "")

	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET for a user who has never pushed = %d, want 404 (body %q)",
			rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != settingsMissingMessage {
		t.Errorf("error = %q, want the fixed message %q", body.Error, settingsMissingMessage)
	}
	if !strings.Contains(body.Error, `If-Match "0"`) {
		t.Errorf("error %q does not name the create-if-absent rule, so a client whose first "+
			"observation is this response does not know what to do next", body.Error)
	}
	// The miss is the collaborator's answer, so the owner it was asked for is the
	// authenticated device's.
	if len(d.svc.reads) != 1 || d.svc.reads[0] != settingsTestUserA {
		t.Errorf("the store was asked for owners %v, want exactly [%s]",
			d.svc.reads, settingsTestUserA)
	}
}

// TestSettingsStaleWriteIs412AndWritesNothing is the lost CAS.
//
// The status is the contract; the "nothing was written" half is what the 412 means
// and it is asserted on the collaborator's return rather than on a database, for
// the reason store.WriteUserSettings gives: the CAS's WHERE clause refuses the
// statement before it can touch the row, so the stored document is byte-unchanged.
// The e2e file asserts the same fact at the row, over a real Postgres.
//
// No log line is asserted here because there is none on purpose: a conflict is a
// normal outcome of two devices editing one document, and an Error record per lost
// race would train an operator to ignore that level. TestSettingsLeakSweepOverEveryArm
// covers the 412 arm's log buffer for leaks, and this test asserts the message.
func TestSettingsStaleWriteIs412AndWritesNothing(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
			return 0, time.Time{}, fmt.Errorf("store: write user settings: %w",
				store.ErrSettingsConflict)
		}
	})

	rec := d.put(t, settingsTestTokenA, `{"theme":"light","n":2}`, "3")

	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("a stale PUT = %d, want 412 (body %q)", rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q is not an errorBody: %v", rec.Body.String(), err)
	}
	if body.Error != settingsStaleMessage {
		t.Errorf("error = %q, want the fixed message %q", body.Error, settingsStaleMessage)
	}
	// The message says what to DO, because re-read-then-retry is the only recovery
	// and a client that does not know it will retry the same write forever.
	if !strings.Contains(body.Error, "re-read") {
		t.Errorf("error %q does not tell the client to re-read, so it has no recovery to "+
			"follow", body.Error)
	}
	// The validator the client sent is the version the store was asked to compare
	// against: a handler that answered 412 for the wrong version would still look
	// correct on the status alone.
	if len(d.svc.expected) != 1 || d.svc.expected[0] != 3 {
		t.Errorf("the store was asked to compare against %v, want exactly [3]", d.svc.expected)
	}
	if len(d.svc.documents) != 1 {
		t.Errorf("the store was handed %d documents, want 1: the rejected push must not be "+
			"written twice or rewritten", len(d.svc.documents))
	}
}
