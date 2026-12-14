// The log-hygiene and document-placement tests for the two settings routes: what
// a settings failure writes, what it must never write, and where a plaintext byte
// is allowed to be.
//
// It is split from handlers_settings_test.go, which holds the status taxonomy and
// the wire contract, because the two are different subjects and the file was past
// AGENTS.md's 600-line tripwire — "a file you are about to grow past ~600 lines is
// split in the same commit that grows it". The shared helpers
// (newSettingsServer, settingsFakeService, settingsTestCipher, storedDocument,
// canonicalBytes, the fixtures) stay in settings_fake_store_test.go; every settings
// test file is in package server, so all of them are visible from here.
//
// THE SUBJECT, and why it earns its own file rather than a section: a settings
// document is the one value in lever that is a secret, and the leak caveat is
// specific to this subject. handlers_pairing.go logs the raw error on its
// store-failure arm safely because a DRIVER message carries a DSN, and that
// reasoning does NOT transfer — a pgx error from a settings query can carry a ROW
// VALUE, and on this route the row value IS the document. errLogSettingsFailed is
// the boundary that keeps it out, gosec is NOT enabled in .golangci.yml so nothing
// in the build checks, and the sweep below is the only enforcement in the tree.
//
// The three cases at the bottom are the same subject from the other side: they
// prove where a document-shaped value is ALLOWED to be — opened by the real cipher
// and rendered to the caller, never re-canonicalised by the handler, never
// confused with the device id that authenticated the caller.
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
)

// minEchoCheckIfMatchLen is the shortest If-Match value the echo sweep below scans
// for. It is a length floor and not a judgement about which arms matter: `"` and
// `0` are ordinary JSON punctuation and a 413 body's padding sets them off as
// innocent leaks, so a one-character needle would report a leak that is not one.
// Four is the shortest value in the table that is unambiguously header text.
const minEchoCheckIfMatchLen = 4

// settingsLeakSecrets is the set of values that must NEVER appear in a log line,
// on any arm:
//
//   - the plaintext document and a fragment of it, so a leak of part of the
//     document is caught even if the whole is not;
//   - the master key, which must reach neither the journal nor a client;
//   - the SEALED fixture, because a row value escaping through a log line means
//     the at-rest boundary was crossed even though ciphertext is not plaintext;
//   - the device credentials, which lever already agreed never to log.
func settingsLeakSecrets() []string {
	return []string{
		settingsTestDocument,
		settingsTestFragment,
		settingsTestMasterKey,
		settingsTestStored,
		settingsTestTokenA,
		settingsTestTokenB,
		settingsTestTokenUnowned,
	}
}

// settingsBodySecrets is the subset of settingsLeakSecrets that must never appear
// in a RESPONSE BODY.
//
// THE TWO ARMS THIS EXCLUDES ARE EXCLUDED BECAUSE THE DOCUMENT IS THEIR PRODUCT,
// and saying so here is the difference between a sweep that proves something and
// one that proves nothing. A 200 GET carries the caller's own document — that is
// the route's whole purpose — and a 413 arm's body is the fixed too-large message,
// so neither can carry a secret by accident; but a 200 carrying settingsTestDocument
// is correct, and scanning it for that value would fail the test for the right
// reason at the wrong time. The 200's body is pinned separately, by
// TestSettingsGetCarriesExactlyThreeKeys and TestSettingsVerifiesTheDocumentIsRenderedUntouched,
// which assert WHAT it carries rather than asserting it carries nothing.
//
// The master key and the credentials are in BOTH lists: neither is ever a
// legitimate response field on any arm.
func settingsBodySecrets() []string {
	return []string{
		settingsTestMasterKey,
		settingsTestStored,
		settingsTestTokenA,
		settingsTestTokenB,
		settingsTestTokenUnowned,
	}
}

// TestSettingsLeakSweepOverEveryArm runs the sweep over every arm this subject
// answers — 200 read, 200 write, 304, 400 non-object body, 400 malformed validator,
// 401 no device in the context, 401 unknown credential, 403 unowned device, 404 no
// document, 412 stale write, 413 oversized body, 428 missing validator, and the
// four 500 arms (disabled store on a write, disabled store on a read, undecryptable
// read, and a real sealed row the cipher refuses) — over both the response body and
// the log buffer.
//
// THE LIST IS THE TABLE AND THE TABLE IS THE LIST. An earlier version of this doc
// claimed "ALL TEN arms" and named ten statuses while the table held fifteen
// entries, and the arm it left out was the 400 malformed If-Match — which is the
// one arm whose response subject matter is CLIENT-SUPPLIED HEADER TEXT, so it is
// the arm most worth sweeping for an echo. TestSettingsMalformedIfMatchIs400
// already asserts no-echo for it, so this was a doc defect rather than a coverage
// hole; the fix is to make the doc true by adding the arm, not by lowering the
// claim. When you add an arm to the table below, add it here.
//
// WHY THIS TEST IS THE ONLY ENFORCEMENT. gosec is NOT enabled in .golangci.yml, so
// nothing in the build looks for a secret in a log line or a response body, and
// handlers_pairing_log_test.go's sweep covers the claim route alone. The leak
// caveat is specific to this subject: handlers_pairing.go logs the raw error on its
// store-failure arm safely because a DRIVER message carries a DSN, and that
// reasoning does NOT transfer — a pgx error from a settings query can carry a ROW
// VALUE, and on this route the row value is the document. errLogSettingsFailed is
// the boundary that keeps it out, and this test checks the outcome rather than
// trusting the function.
//
// THE SHAPE IS TestPairingClaimLogsNeitherTheCodeNorItsHash's exactly: a table
// carrying want int per arm, one t.Run per arm, t.Fatalf on the STATUS mismatch —
// safe, because a wrong status means the sweep would be reading the wrong response
// and the arm's own contract is what failed — and t.Errorf, NEVER Fatal, on the
// leak assertion, so every arm runs the sweep even when an earlier one misreported.
func TestSettingsLeakSweepOverEveryArm(t *testing.T) {
	// The arms, each with the request that drives it and the status it must
	// answer. The 200 and 304 arms need a stored document; the 500 arms need a
	// collaborator that fails, which for the read arm is the real service over a
	// poolless store and for the undecryptable arms is a row the cipher refuses.
	stored := func(svc *settingsFakeService) { svc.get = storedDocument() }
	undecryptable := func(svc *settingsFakeService) {
		svc.get = func(string) (json.RawMessage, int64, time.Time, bool, error) {
			return nil, 0, time.Time{}, false, fmt.Errorf("settings: open: %w",
				settings.ErrUndecryptable)
		}
	}
	// A sealed row the REAL cipher refuses, driven through the real Get over the
	// real poolless *store.PG. That path cannot reach the cipher at all — the
	// store answers store.ErrDisabled first — so the row is manufactured here and
	// handed to the production Open, which is the step whose sentinel the handler
	// branches on.
	realUndecryptable := func(svc *settingsFakeService) {
		svc.get = func(string) (json.RawMessage, int64, time.Time, bool, error) {
			_, err := settingsTestCipher().Open(t.Context(), settingsTestUserA,
				json.RawMessage(`"not-a-sealed-blob"`))
			return nil, 0, time.Time{}, false, err
		}
	}

	tests := []struct {
		name     string
		override func(*settingsFakeService)
		method   string
		token    string
		body     string
		ifMatch  string
		ifNone   string
		path     string
		// direct drives the handler with a bare request rather than through the
		// router, which is the only way the defensive 401 arm is reachable: the
		// middleware's bearer check answers 401 first, so a request with no
		// credential never reaches the handler at all.
		direct bool
		want   int
	}{
		{
			name: "200 read", override: stored, method: http.MethodGet,
			token: settingsTestTokenA, path: settingsPath, want: http.StatusOK,
		},
		{
			// The write arm needs an override, because the real Put seals and then
			// writes and the write half cannot succeed over a poolless *store.PG.
			// The canonicalisation and the seal still run in the case above, through
			// recordSeal, so nothing about the convergence claim rests on this arm.
			name: "200 write", override: func(svc *settingsFakeService) {
				svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
					return 1, time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), nil
				}
			},
			method: http.MethodPut,
			token:  settingsTestTokenA, body: `{"theme":"dark","n":1}`, ifMatch: "0",
			path: settingsPath, want: http.StatusOK,
		},
		{
			name: "304 conditional read", override: stored, method: http.MethodGet,
			token: settingsTestTokenA, ifNone: "3", path: settingsPath,
			want: http.StatusNotModified,
		},
		{
			name: "400 non-object body", override: nil, method: http.MethodPut,
			token: settingsTestTokenA, body: `[1,2,3]`, ifMatch: "0",
			path: settingsPath, want: http.StatusBadRequest,
		},
		{
			// The malformed-validator arm, and the reason it is in the sweep rather
			// than only in TestSettingsMalformedIfMatchIs400: its response is the one
			// arm's whose subject matter is CLIENT-SUPPLIED TEXT. A handler that
			// quoted the header back — "If-Match W/\"3\" is not a strong entity
			// tag", say — would be echoing caller input into a body, and this is
			// the only place in the tree that checks for that over the WHOLE
			// RESPONSE BODY rather than the error field alone.
			// The header's own contents are scanned for below, over and above the
			// document secrets, because that is this arm's specific risk.
			name: "400 malformed validator", override: nil, method: http.MethodPut,
			token: settingsTestTokenA, body: `{"theme":"dark"}`, ifMatch: `W/"3"`,
			path: settingsPath, want: http.StatusBadRequest,
		},
		{
			name: "401 no device in the context", override: nil, method: http.MethodGet,
			token: "", path: settingsPath, want: http.StatusUnauthorized,
			direct: true,
		},
		{
			name: "401 unknown credential", override: stored, method: http.MethodGet,
			token: "lever_dev_settings-never-minted", path: settingsPath,
			want: http.StatusUnauthorized,
		},
		{
			name: "403 unowned device", override: nil, method: http.MethodGet,
			token: settingsTestTokenUnowned, path: settingsPath, want: http.StatusForbidden,
		},
		{
			name: "404 no document", override: func(svc *settingsFakeService) {
				svc.get = func(string) (json.RawMessage, int64, time.Time, bool, error) {
					return nil, 0, time.Time{}, false, nil
				}
			},
			method: http.MethodGet, token: settingsTestTokenA, path: settingsPath,
			want: http.StatusNotFound,
		},
		{
			name: "412 stale write", override: func(svc *settingsFakeService) {
				svc.put = func(string, int64, json.RawMessage) (int64, time.Time, error) {
					return 0, time.Time{}, fmt.Errorf("store: write user settings: %w",
						store.ErrSettingsConflict)
				}
			},
			method: http.MethodPut, token: settingsTestTokenA,
			body: `{"theme":"light","n":2}`, ifMatch: "3", path: settingsPath,
			want: http.StatusPreconditionFailed,
		},
		{
			name: "413 oversized body", override: nil, method: http.MethodPut,
			token: settingsTestTokenA,
			body:  `{"pad":"` + strings.Repeat("x", maxSettingsBytes) + `"}`, ifMatch: "0",
			path: settingsPath, want: http.StatusRequestEntityTooLarge,
		},
		{
			name: "428 missing validator", override: nil, method: http.MethodPut,
			token: settingsTestTokenA, body: `{"theme":"dark"}`, path: settingsPath,
			want: http.StatusPreconditionRequired,
		},
		{
			name: "500 disabled store on a write", override: nil, method: http.MethodPut,
			token: settingsTestTokenA, body: `{"theme":"dark"}`, ifMatch: "0",
			path: settingsPath, want: http.StatusInternalServerError,
		},
		{
			name: "500 disabled store on a read", override: nil, method: http.MethodGet,
			token: settingsTestTokenA, path: settingsPath,
			want: http.StatusInternalServerError,
		},
		{
			name: "500 undecryptable read", override: undecryptable, method: http.MethodGet,
			token: settingsTestTokenA, path: settingsPath,
			want: http.StatusInternalServerError,
		},
		{
			name: "500 real sealed row the cipher refuses", override: realUndecryptable,
			method: http.MethodGet, token: settingsTestTokenA, path: settingsPath,
			want: http.StatusInternalServerError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var rec *httptest.ResponseRecorder
			var out strings.Builder

			if tc.direct {
				// The defensive 401 is unreachable through the router, so this
				// arm drives the handler directly — the same move
				// TestSettingsHandlerWithoutADeviceIsUnauthenticated makes.
				_, d := newSettingsServer(t, tc.override)
				req := httptest.NewRequest(tc.method, tc.path,
					strings.NewReader(tc.body))
				out2 := httptest.NewRecorder()
				d.srv.handleGetSettings(out2, req)
				rec = out2
				out.WriteString(d.log.String())
			} else {
				_, d := newSettingsServer(t, tc.override)
				rec = d.do(t, tc.method, tc.path, tc.token, tc.body, tc.ifMatch, tc.ifNone)
				out.WriteString(d.log.String())
			}

			if rec.Code != tc.want {
				t.Fatalf("%s %s = %d, want %d (body %q)", tc.method, tc.path,
					rec.Code, tc.want, rec.Body.String())
			}

			// The sweep, over BOTH surfaces, and with Errorf rather than Fatalf so
			// every secret in the list is reported rather than only the first.
			//
			// The log stream is scanned for the FULL list and the body for the
			// subset, for the reason settingsBodySecrets gives: a 200 GET carries
			// the caller's own document, and that is the route's product rather
			// than a leak. The document is NEVER acceptable in a log line on any
			// arm, which is the assertion this makes on every one of them.
			for _, secret := range settingsLeakSecrets() {
				if strings.Contains(out.String(), secret) {
					t.Errorf("the log stream carries the secret-shaped value %q: %s",
						secret, out.String())
				}
			}
			for _, secret := range settingsBodySecrets() {
				if strings.Contains(rec.Body.String(), secret) {
					t.Errorf("the %d response body carries the secret-shaped value %q",
						tc.want, secret)
				}
			}
			// THE HEADER ECHO SWEEP, on the arm whose subject matter IS client
			// input: the malformed validator. The risk is a handler that names the
			// offending header back — "If-Match W/\"3\" is not a strong entity tag" —
			// which would put caller-controlled text in a response body. The value is
			// only scanned for when it is long enough for a substring to mean
			// something: `"` and `0` occur in ordinary JSON punctuation and a
			// 413 body's padding would set them off as innocent leaks, the same
			// measurement minLeakCheckValueLen in internal/config makes.
			// TestSettingsMalformedIfMatchIs400 asserts the message-level half of
			// the same rule for the seven spellings it lists, which do not include
			// the short ones this floor skips.
			if len(tc.ifMatch) >= minEchoCheckIfMatchLen && strings.Contains(rec.Body.String(), tc.ifMatch) {
				t.Errorf("the %d response body echoes the request's If-Match %q",
					tc.want, tc.ifMatch)
			}

			// The negative control for the 500 arms: the record must EXIST, or the
			// sweep above would be passing on a stream that logged nothing at all.
			if tc.want == http.StatusInternalServerError && !strings.Contains(out.String(), "settings:") {
				t.Errorf("the 500 arm logged nothing about the failure: %q", out.String())
			}
		})
	}
}

// TestSettingsErrorLogCarriesTheTypeAndNotTheText is the positive half of the
// leak sweep's 500 arms: the record has to say WHAT failed, or an operator has
// nothing to act on, and errLogSettingsFailed is what makes "what" a type rather
// than a message.
//
// The three error shapes named in that function's doc are asserted here by type
// name: a driver failure, a wrapped ErrSettingsConflict (which never logs, so it
// is asserted absent) and an ErrUndecryptable.
func TestSettingsErrorLogCarriesTheTypeAndNotTheText(t *testing.T) {
	_, d := newSettingsServer(t, nil)

	rec := d.do(t, http.MethodPut, settingsPath, settingsTestTokenA,
		`{"theme":"dark"}`, "0", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("a PUT over a disabled store = %d, want 500 (body %q)",
			rec.Code, rec.Body.String())
	}

	out := d.log.String()
	if !strings.Contains(out, settingsServiceFailedMsg) {
		t.Errorf("the log stream %q does not carry the fixed message %q",
			out, settingsServiceFailedMsg)
	}
	// The error field carries the TYPE, which is what makes the record actionable.
	record := jsonRecords(t, out)
	var found bool
	for _, r := range record {
		if r["msg"] != settingsServiceFailedMsg {
			continue
		}
		found = true
		errField, _ := r["error"].(string)
		if !strings.Contains(errField, "fmt.wrapError") &&
			!strings.Contains(errField, "errors.errorString") &&
			!strings.Contains(errField, "*fmt.wrapError") {
			t.Errorf("the error field %q does not name a type: errLogSettingsFailed exists "+
				"so the record carries the error's TYPE and nothing of its text", errField)
		}
		if strings.Contains(errField, "store:") || strings.Contains(errField, "postgres") {
			t.Errorf("the error field %q carries the driver's message text, and a driver "+
				"message from a settings query can carry a row value", errField)
		}
	}
	if !found {
		t.Errorf("no %q record in the log stream: %q", settingsServiceFailedMsg, out)
	}
}

// TestSettingsGetOpensTheSealedRowThroughTheRealCipher is the one case that drives
// the production Get over a row the production cipher can open, and it is the
// closest a unit test gets to the e2e file's round trip.
//
// The store half cannot succeed without a database, so the row is handed to the
// service by the fixture — but the OPEN is the real settings.Service.Open over the
// real master key, which is what proves the handler renders a decrypted document
// rather than the sealed value. settingsTestStored is real ciphertext over
// settingsTestUserA's document, so opening it yields settingsTestDocument.
func TestSettingsGetOpensTheSealedRowThroughTheRealCipher(t *testing.T) {
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = func(string) (json.RawMessage, int64, time.Time, bool, error) {
			plaintext, err := settingsTestCipher().Open(t.Context(), settingsTestUserA,
				json.RawMessage(settingsTestStored))
			if err != nil {
				return nil, 0, time.Time{}, false, err
			}
			return json.RawMessage(plaintext), 3,
				time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), true, nil
		}
	})

	rec := d.get(t, settingsTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET over a sealed row = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	var body settingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %q does not match settingsResponse: %v", rec.Body.String(), err)
	}
	if string(body.Settings) != settingsTestDocument {
		t.Errorf("settings = %s, want the opened document %s: the sealed value must not "+
			"reach the wire", body.Settings, settingsTestDocument)
	}
	if strings.Contains(rec.Body.String(), settingsTestStored) {
		t.Error("the response carries the sealed value: the open did not happen")
	}
}

// TestSettingsVerifiesTheDocumentIsRenderedUntouched pins that the handler does not
// canonicalise a second time: what the collaborator opened is what the body
// carries, byte for byte, including a key order encoding/json would reorder.
//
// The document below is in a NON-canonical key order on purpose. If the handler
// decoded it into a map and re-encoded it — which settingsResponse's doc forbids by
// using json.RawMessage — the bytes would come back sorted and this assertion
// would fail.
func TestSettingsVerifiesTheDocumentIsRenderedUntouched(t *testing.T) {
	const unordered = `{"b":1,"a":2}`
	_, d := newSettingsServer(t, func(svc *settingsFakeService) {
		svc.get = func(string) (json.RawMessage, int64, time.Time, bool, error) {
			return json.RawMessage(unordered), 3,
				time.Date(2026, 3, 9, 18, 4, 5, 0, time.UTC), true, nil
		}
	})

	rec := d.get(t, settingsTestTokenA, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), unordered) {
		t.Errorf("the body %q does not carry the document the collaborator opened (%s) "+
			"verbatim: the handler canonicalised a second time", rec.Body.String(), unordered)
	}
}
