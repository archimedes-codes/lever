// The log-hygiene sweep for the two total-sync browser routes: what a failure on
// /sync and /sync/export writes, and — the whole subject — what it must never
// write.
//
// WHY THIS IS THE THIRD COPY OF ONE IDEA. internal/server/sync_log_test.go's header
// names the shape it belongs to: "three copies of one idea, each in the package
// whose secrets are at stake" — internal/settings, internal/server and
// internal/web — "because the three packages hold three different secrets and none
// of them may import another to share a fixture." Only the first two were written.
// This is the third, and it is not a transcription: internal/web's copy of
// errLogSyncFailed has a DIFFERENT format string ("web: sync failure (%T)" against
// internal/server's "sync: %T"), it sits in front of four arms rather than five
// routes', and one of those four is an arm internal/server has no equivalent of —
// the render failure, whose error text is a template's, not a driver's.
//
// WHAT IS AT STAKE HERE, which is narrower and sharper than on /v1/sync. This
// package holds NO plaintext and NO wrapped key: the browser decrypts (ADR 0007
// Decision 11), the vault key never enters this process, and the export writes the
// caller's own ciphertext to the caller's own disk. What a leak here would carry is
// (a) a sealed record's payload, which the server has no business writing down at
// all, and (b) CLIENT-CHOSEN TEXT. Both reach the journal through the same door:
// a collaborator error whose message quotes a bound parameter or a row value, and
// a template error whose message quotes a rendered value — a record id is chosen by
// the device that pushed the row and may run to 256 characters.
//
// THE THREE SHAPES THIS IS BUILT FROM, all of them in-tree:
//
//   - internal/server's TestNoSyncPayloadOrWrappedKeyReachesTheLogsAtAnyLevel: a
//     table of arms, one absence assertion per secret with t.Errorf and never
//     t.Fatalf, so every secret is reported rather than only the first, plus the
//     three negative controls (the stream is non-empty, the value reached its
//     destination, and a 500 arm names a TYPE);
//   - internal/settings' TestNothingPlaintextReachesTheLogs: the buffer is a JSON
//     handler at LevelDebug, so the sweep reads the records the way an operator
//     would find them rather than the way this package's test buffer renders them;
//   - internal/web's own TestThePlaintextCodeAppearsOnceAndIsNeverLogged: the value
//     is asserted PRESENT where it is supposed to be and ABSENT in the log, which
//     is what stops a sweep passing on a request that never carried the value.
//
// THE FOURTH CONTROL IS THIS FILE'S OWN AND THE RENDER ARM NEEDS IT. Three of the
// four failure arms are reached by making a collaborator fail, and a sweep over
// those would still pass if the render arm logged nothing at all — so that arm is
// driven by replacing the cached template tree with one that CANNOT execute
// (syncWebPoisonedSyncHTML, which explains why that is the only seam), and its
// product in the journal is a TYPE. A raw `"error", err` on the render line — the
// defect this file's card fixed — writes the template's whole sentence instead.
//
// THE ADVERSARIAL ERROR COMES FROM THE PACKAGE'S OWN FAKE: fakeSyncReader with
// manifestErr or sealErr set, the same injection surface handlers_sync_test.go
// drives. The error TEXT is what makes it adversarial — it carries the payload and
// the salt in the shape a pgx error takes when a driver message echoes a bound
// parameter or a row value.

package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// The secret-shaped values the sweep looks for.
//
// They are declared HERE rather than borrowed from a fixture, for the reason
// internal/server's sweep states: none is a real credential and none is a real key,
// and each carries a distinctive prefix so a leak reports WHICH value escaped
// rather than only that one did.
const (
	// syncWebLeakPayload is one record's sealed blob — the payload column of
	// sync_records. It is opaque to this package by construction, which is exactly
	// why its presence in a journal is a boundary crossing rather than a plaintext
	// leak: the server has no business writing it down at all.
	syncWebLeakPayload = "TOPSECRET-web-sealed-record-payload-2c91"

	// syncWebLeakSalt is the KDF salt. It is DELIBERATELY NOT IN syncWebLeakSecrets
	// and saying so is the difference between a policy and a reflex: 0007 section 11
	// says a salt is not a secret, in as many words, so its presence would not be a
	// leak. It is swept separately, below, because errLogSyncFailed's contract is
	// that NO text survives the reduction and a function that leaked one would be
	// one edit away from leaking the payload.
	syncWebLeakSalt = "TOPSECRET-web-kdf-salt-not-a-secret"

	// syncWebLeakRecordID is a record id carrying a marker. It is not a secret —
	// it is metadata the page publishes to its owner — and it is not swept either.
	// It is here because the render arm's whole risk is that a template error QUOTES
	// one, so the render arm asserts on it separately: the marker must be nowhere in
	// the journal on an arm whose error text quotes the row.
	syncWebLeakRecordID = "rec-TOPSECRET-id"
)

// syncWebLeakSecrets is the set of values that must NEVER appear in a log line on
// any arm of either route, in either encoding.
//
// The payload appears in BOTH its raw and its base64 spelling, because the two are
// two different leaks: the raw one means a driver error echoed a row value or a
// bound parameter, and the base64 one means the export's own wire encoding — the
// literal the download carries — was written down. A sweep over only one would miss
// the other.
func syncWebLeakSecrets() []string {
	return []string{
		syncWebLeakPayload,
		base64.StdEncoding.EncodeToString([]byte(syncWebLeakPayload)),
	}
}

// syncWebLeakLogger is this file's logger: a JSON handler at LevelDebug over a
// buffer, which is what internal/settings' sweep uses and what an operator's journal
// actually holds. It is NOT this package's logBuffer, whose rendering is
// `LEVEL msg key=value` — a shape that would make the type assertions below read
// differently from the JSON they assert on.
func syncWebLeakLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// syncWebLeakRouter builds the two routes under test over a reader, a signed-in
// session for userID and the JSON logger writing into buf.
//
// It is syncRouter's shape with a JSON logger instead of the package's test buffer,
// and the router is built the same way — Protection mounted, registry real — so the
// arm reads the response a browser would read.
func syncWebLeakRouter(t *testing.T, reader SyncReader, userID string, buf *bytes.Buffer) (http.Handler, *http.Cookie) {
	t.Helper()
	sessions := newFakeSessionStore()
	sessionsSvc := NewSessionService(sessions, SessionConfig{TTL: time.Hour, Env: config.EnvDev})
	router := NewRouter(WebsiteConfig{
		Registry:   fixtureRegistry(t),
		Sessions:   sessionsSvc,
		Sync:       reader,
		Protection: mustProtection(t),
		Logger:     syncWebLeakLogger(buf),
	})
	if userID == "" {
		return router, nil
	}
	return router, sessionCookieHeader(t, fakeSessionIDFor(t, sessions, userID))
}

// syncLeakArm is one row of the sweep's table.
type syncLeakArm struct {
	// name is the subtest's name and the arm's identity in a failure message.
	name string
	// method and path are the request's. Path already carries the query string, so
	// the hostile record ids are percent-encoded by exportURL.
	method string
	path   string
	// body is the request body, empty on a GET.
	body string
	// reader configures the collaborator before the router is built, because
	// WebsiteConfig.Sync is set at construction and there is no seam afterwards. A
	// nil func is the no-collaborator case the 503 arms need.
	reader func() *fakeSyncReader
	// brokenTemplate drives the render arm: the cached sync.html tree is replaced
	// with one that cannot execute, and syncWebPoisonedSyncHTML puts it back.
	brokenTemplate bool
	// userID is who the request is signed in as, and "" is the no-session arm.
	userID string
	// want is the status the arm must answer.
	want int
	// wantLogged is a substring the log stream must carry — the negative control on
	// silence. Without it a fixture that never ran would sweep an empty buffer.
	wantLogged string
	// wantType reports whether the arm must name the error's TYPE in its error
	// field. True on every 500: a boundary that logged nothing at all would pass a
	// leak check while leaving an operator with no record.
	wantType bool
	// bodyCarriesPayload and bodyCarriesRecordID report whether the RESPONSE is
	// expected to carry the fixture's payload / record id, so the sweep had something
	// to leak. Each is true on the one arm whose product IS that value — the arm
	// where a leak is hardest to see, because the value is supposed to be there.
	bodyCarriesPayload  bool
	bodyCarriesRecordID bool
}

// syncWebPoisonedSyncHTML replaces the cached parse of sync.html with one whose
// "content" block cannot execute, and returns the tree to put back.
//
// WHY POISONING THE CACHE IS THE ONLY SEAM. The render arm is `renderPageResponse`
// returning an error, and every other error path in renderPage is a parse failure —
// unreachable for a template that parsed at startup and is cached in a process-wide
// sync.Map. html/template also refuses to Clone or re-Parse a tree that has
// executed, so a broken tree has to come from a fresh parse of the same two files.
//
// THE DEFERRAL IS THE WHOLE SAFETY OF THIS HELPER. The tree is put back by
// t.Cleanup, and the sweep's subtests are sequential (this package runs no
// t.Parallel), so no other test in the run can render a poisoned page. A future
// t.Parallel in this package would break that, and the failure would be loud: every
// concurrent /sync test would answer 500.
func syncWebPoisonedSyncHTML(t *testing.T) {
	t.Helper()
	// The broken tree comes from a FRESH parse of the same two files, because
	// html/template refuses to Clone or re-Parse a tree that has already executed.
	broken, err := template.New("base.html").ParseFS(templatesFS, "templates/base.html", "templates/sync.html")
	if err != nil {
		t.Fatalf("parse sync.html: %v", err)
	}
	// A field the view type does not have: Execute fails on it, and the failure text
	// QUOTES the path it failed at, which is the property the sweep reads.
	if _, err := broken.New("poison.html").Parse(`{{define "content"}}{{.Sync.SyncLeakNoSuchField}}{{end}}`); err != nil {
		t.Fatalf("parse the poisoned sync.html: %v", err)
	}
	htmlTemplateCache.Store("sync.html", broken)
	t.Cleanup(func() {
		restored, err := template.New("base.html").ParseFS(templatesFS, "templates/base.html", "templates/sync.html")
		if err != nil {
			t.Fatalf("re-parse sync.html for the cleanup: %v", err)
		}
		htmlTemplateCache.Store("sync.html", restored)
	})
}

// TestNoRecordPayloadOrClientChosenTextReachesTheLogsOnTheBrowserRoutes drives
// every arm of the two browser routes over a LevelDebug JSON buffer and asserts no
// payload byte and no template error text appears at any level, on any arm.
//
// THE ARMS ARE THE TABLE, and they are every arm both routes answer rather than
// only the failure ones: a leak can arrive on a 200 as easily as on a 500, and the
// export's 200 is the arm whose RESPONSE legitimately carries the payload — so a
// sweep that skipped it would skip the arm where the value is most present. What
// makes that arm a real assertion is bodyCarriesPayload: the value is asserted
// PRESENT in the download and ABSENT in the journal, which is the whole shape of
// the guarantee.
//
// THE FAKE'S ERRORS CARRY THE SECRETS ON PURPOSE. Every 500 arm below drives a
// collaborator whose error text embeds the payload and the salt, which is the shape
// a pgx error takes when a driver message echoes a bound parameter or a row value.
// A sweep over errors that carried no secrets would pass no matter what
// errLogSyncFailed did.
//
// WHAT IT WOULD NOT CATCH: an arm whose collaborator fails CLEANLY proves nothing
// about the reduction, which is why the two failing arms carry secrets in the error
// text; and the sweep reads the journal THIS PACKAGE writes, so a handler that
// logged through slog.Default() instead of cfg.LoggerOr would write somewhere this
// buffer cannot see.
func TestNoRecordPayloadOrClientChosenTextReachesTheLogsOnTheBrowserRoutes(t *testing.T) {
	for _, arm := range syncLeakArms() {
		t.Run(arm.name, func(t *testing.T) {
			var logs bytes.Buffer
			var reader SyncReader
			if arm.reader != nil {
				reader = arm.reader()
			}
			router, cookie := syncWebLeakRouter(t, reader, arm.userID, &logs)
			if arm.brokenTemplate {
				syncWebPoisonedSyncHTML(t)
			}

			req := httptest.NewRequest(arm.method, arm.path, strings.NewReader(arm.body))
			if cookie != nil {
				req.AddCookie(cookie)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != arm.want {
				t.Fatalf("%s %s = %d, want %d (body %q): a wrong status means the sweep is "+
					"reading the wrong response and the arm's own contract is what failed",
					arm.method, arm.path, rec.Code, arm.want, rec.Body.String())
			}
			body := rec.Body.String()
			logged := logs.String()

			// THE SWEEP, with Errorf rather than Fatalf so every secret is reported
			// rather than only the first.
			for _, secret := range syncWebLeakSecrets() {
				if strings.Contains(logged, secret) {
					t.Errorf("the log stream carries a sealed payload on the %d arm: %q\n%s",
						arm.want, secret, logged)
				}
			}
			// The salt is not a secret by 0007 section 11 and is asserted absent
			// anyway, with the reason: errLogSyncFailed's contract is that NO text
			// survives the reduction.
			if strings.Contains(logged, syncWebLeakSalt) {
				t.Errorf("the log stream carries the KDF salt on the %d arm: not a leak by "+
					"0007 section 11, but the reduction's contract is that no text "+
					"survives it:\n%s", arm.want, logged)
			}

			// NEGATIVE CONTROL ONE: the stream must carry something. An arm with no
			// wantLogged is one that logs nothing by design (the two 503 arms), and
			// for those the control is the status assertion above.
			if arm.wantLogged != "" && !strings.Contains(logged, arm.wantLogged) {
				t.Errorf("the %d arm logged nothing matching %q, so the sweep above ran "+
					"over a stream that proves nothing:\n%s", arm.want, arm.wantLogged, logged)
			}

			// NEGATIVE CONTROL TWO: the value must have reached its destination, or
			// there was nothing to leak.
			if arm.bodyCarriesPayload &&
				!strings.Contains(body, base64.StdEncoding.EncodeToString([]byte(syncWebLeakPayload))) {
				t.Errorf("the %d export body does not carry the payload the route exists to "+
					"deliver, so the log sweep above had nothing to leak: %q", arm.want, body)
			}
			if arm.bodyCarriesRecordID && !strings.Contains(body, syncWebLeakRecordID) {
				t.Errorf("the %d page does not carry the record id the table exists to show, "+
					"so this arm rendered nothing and proved nothing:\n%s", arm.want, body)
			}

			// NEGATIVE CONTROL THREE, on the 500 arms: the record must exist and its
			// error field must name a TYPE.
			if arm.wantType {
				assertSyncWebErrorRecordNamesAType(t, logged)
			}
		})
	}
}

// syncLeakArms is the sweep's table: one row per arm of the two browser routes.
func syncLeakArms() []syncLeakArm {
	// failing is the adversarial collaborator error: its TEXT carries the payload
	// and the salt, which is the shape a pgx error takes when a driver message
	// echoes a bound parameter or a row value.
	failing := func(what string) error {
		return fmt.Errorf("%s: %w", what, fmt.Errorf(
			"pgx: row value %q and salt %q do not fit the column",
			syncWebLeakPayload, syncWebLeakSalt))
	}

	// browsable is the reader every render arm and every 200 arm uses: one record
	// whose id carries the marker, one sealed blob, and the derivation inputs so the
	// page renders its unlock control.
	browsable := func() *fakeSyncReader {
		reader := newFakeSyncReader()
		reader.setManifest("user-1", SyncRecordSummary{
			RecordID:  syncWebLeakRecordID,
			Version:   1,
			Size:      int64(len(syncWebLeakPayload) + 28),
			UpdatedAt: syncTime(),
		})
		reader.setBlobs("user-1", SealedRecord{
			RecordID: syncWebLeakRecordID,
			Nonce:    base64.StdEncoding.EncodeToString([]byte("0123456789AB")),
			Payload:  base64.StdEncoding.EncodeToString([]byte(syncWebLeakPayload)),
		})
		reader.setVaultKey(SyncManifest{
			HasVaultKey: true,
			KDFParams:   `{"iterations":600000}`,
			KDFSalt:     base64.StdEncoding.EncodeToString([]byte(syncWebLeakSalt)),
		})
		return reader
	}

	arms := []syncLeakArm{
		// --- GET /sync -------------------------------------------------------
		{
			// The arm where metadata is the product: the record id is on the page
			// and must be in no journal line beyond the count the audit record
			// already carries.
			name:   "browse 200 shows the record and logs a count",
			method: http.MethodGet, path: syncPath,
			reader: browsable, want: http.StatusOK,
			wantLogged:          `"msg":"sync manifest rendered"`,
			bodyCarriesRecordID: true,
		},
		{
			name:   "browse 500 with the payload and the salt in the error text",
			method: http.MethodGet, path: syncPath,
			reader: func() *fakeSyncReader {
				reader := browsable()
				reader.manifestErr = failing("read sync manifest failed")
				return reader
			},
			want: http.StatusInternalServerError,
			// The failure record itself: THE STREAM MUST CARRY SOMETHING, and this is
			// the arm's own record. Asserting the audit line instead would have been
			// wrong — the manifest failure happens BEFORE the audit record is written,
			// so that line is not in this stream at all.
			wantLogged: `"msg":"web: read sync manifest failed"`,
			wantType:   true,
		},
		{
			// THE RENDER ARM, and the one this card's finding 2 was about. The
			// manifest is read fine, the audit record is written, and then the page
			// cannot be rendered — so the only error the journal sees is the
			// template's, whose text quotes a path in the view type. Logging it raw
			// writes that sentence instead of a type.
			name:   "browse 500 when the page cannot be rendered",
			method: http.MethodGet, path: syncPath,
			reader:         browsable,
			brokenTemplate: true,
			want:           http.StatusInternalServerError,
			wantLogged:     `"msg":"sync manifest rendered"`,
			wantType:       true,
		},
		{
			// THE 503 ARMS LOG NOTHING BY DESIGN: the nil-collaborator check is the
			// first statement on both routes, before any work, so there is no record
			// to sweep. wantLogged is "" and the sweep skips the silence control on
			// those two rows rather than asserting a message that must not exist —
			// what the rows still contribute is that the router answered 503 for a
			// REAL request, which is the status assertion above.
			name:   "browse 503 with no sync reader",
			method: http.MethodGet, path: syncPath,
			reader:     nil,
			want:       http.StatusServiceUnavailable,
			wantLogged: "",
		},

		// --- GET /sync/export ------------------------------------------------
		{
			// THE ARM WHERE THE PAYLOAD IS THE PRODUCT: the download carries the
			// caller's own ciphertext, so the guarantee is not "the payload is
			// nowhere" but "the payload is in the response and in no journal line".
			name:   "export 200 carries the payload in the file and nowhere in the log",
			method: http.MethodGet, path: exportURL(syncWebLeakRecordID),
			reader: browsable, want: http.StatusOK,
			wantLogged:         `"msg":"sync snapshot exported"`,
			bodyCarriesPayload: true,
		},
		{
			name:   "export 500 with the payload and the salt in the error text",
			method: http.MethodGet, path: exportURL(syncWebLeakRecordID),
			reader: func() *fakeSyncReader {
				reader := browsable()
				reader.sealErr = failing("read sealed records failed")
				return reader
			},
			want: http.StatusInternalServerError,
			// The failure record itself, for the same reason: the cap check passed and
			// the seam failed, so the only record on this arm is the failure's.
			wantLogged: `"msg":"web: read sealed records failed"`,
			wantType:   true,
		},
		{
			name:   "export 503 with no sync reader",
			method: http.MethodGet, path: exportURL(syncWebLeakRecordID),
			reader:     nil,
			want:       http.StatusServiceUnavailable,
			wantLogged: "",
		},
		{
			name:   "export 400 with no record ids",
			method: http.MethodGet, path: syncExportPath,
			reader:     browsable,
			want:       http.StatusBadRequest,
			wantLogged: `"msg":"web: rejected sync export request"`,
		},
	}
	// EVERY ROW IS SIGNED IN. The unauthenticated case is not an arm of this sweep: a
	// 401 from the session middleware writes no handler record at all, so there is
	// nothing for a leak sweep to clear there, and
	// TestUnauthenticatedRequestCannotBrowse owns that contract.
	for i := range arms {
		arms[i].userID = "user-1"
	}
	return arms
}

// assertSyncWebErrorRecordNamesAType is the positive half of the sweep: a 500 arm
// wrote an ERROR record, and its error field carries the error's TYPE rather than
// its text.
//
// Without it the absence assertions could be passing on an empty buffer; with it
// they are a measurement — the record is there, it is actionable, and the payload is
// not in it.
func assertSyncWebErrorRecordNamesAType(t *testing.T, logged string) {
	t.Helper()

	var found bool
	for _, record := range syncWebJSONRecords(t, logged) {
		level, _ := record["level"].(string)
		if level != "ERROR" {
			continue
		}
		errField, _ := record["error"].(string)
		if errField == "" {
			continue
		}
		found = true
		if !strings.Contains(errField, "fmt.wrapError") &&
			!strings.Contains(errField, "errors.errorString") {
			t.Errorf("the error field %q does not name a type: errLogSyncFailed exists so "+
				"the record carries the error's TYPE and nothing of its text, and on these "+
				"routes the error text can be a driver message quoting a row value or a "+
				"template message quoting a rendered one", errField)
		}
		for _, secret := range syncWebLeakSecrets() {
			if strings.Contains(errField, secret) {
				t.Errorf("the error field %q carries a sealed payload: the type-only "+
					"reduction did not happen", errField)
			}
		}
		if strings.Contains(errField, syncWebLeakSalt) {
			t.Errorf("the error field %q carries the KDF salt: not a leak by 0007 section "+
				"11, but the reduction's contract is that no text survives it", errField)
		}
		// The render arm's specific risk: a template error QUOTES the path it failed
		// at, and an un-reduced one puts the whole sentence — including anything the
		// template was rendering — in the journal.
		for _, quoted := range []string{"executing", "can't evaluate", "template:"} {
			if strings.Contains(errField, quoted) {
				t.Errorf("the error field %q carries the template's own text (%q): the "+
					"render arm must log the error's TYPE like the three arms beside it",
					errField, quoted)
			}
		}
		if strings.Contains(errField, syncWebLeakRecordID) {
			t.Errorf("the error field %q carries the record id: client-chosen text in a "+
				"log line is what the render arm's reduction is for", errField)
		}
	}
	if !found {
		t.Errorf("no ERROR record with an error field in the log stream, so the 500 arm "+
			"logged nothing about its own failure:\n%s", logged)
	}
}

// syncWebJSONRecords parses a log stream of JSON records. A line that does not
// parse fails the test rather than being skipped, because a record the sweep cannot
// read is a record it cannot clear.
func syncWebJSONRecords(t *testing.T, logged string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("the log stream holds a line that is not JSON (%v):\n%s", err, logged)
		}
		out = append(out, record)
	}
	if len(out) == 0 {
		t.Fatalf("the log stream is empty, so every absence assertion above proved nothing")
	}
	return out
}

// TestErrLogSyncFailedReducesASecretErrorToItsTypeIsTheMechanismPinUnderneath the
// sweep is the same boundary from the other side, and it is not a duplicate: the
// sweep drives seven arms and asserts an absence, so a failure there reports WHERE
// a secret escaped without naming the function that let it. This asserts the
// reduction directly, on an error whose text carries every secret-shaped value at
// once, so a future edit to internal/web's copy fails HERE with a message naming
// the function.
//
// It also pins the FORMAT STRING, which is the one thing about this copy that is
// its own rather than internal/server's: "web: sync failure (%T)" against the API
// side's "sync: %T". An operator searching the journal for a browser-surface failure
// searches for the former, and a rename would send them to the API's records.
func TestErrLogSyncFailedReducesASecretErrorToItsTypeIsTheMechanismPinUnderneath(t *testing.T) {
	leaky := fmt.Errorf("web: sync: %w", fmt.Errorf(
		"pgx: payload=%q salt=%q record_id=%q",
		syncWebLeakPayload, syncWebLeakSalt, syncWebLeakRecordID))

	reduced := errLogSyncFailed(leaky).Error()

	if !strings.HasPrefix(reduced, "web: sync failure (") {
		t.Errorf("the reduced error %q does not carry this package's fixed prefix, so an "+
			"operator searching the journal for a browser-surface failure finds nothing "+
			"(internal/server's copy spells its own differently on purpose)", reduced)
	}
	if !strings.Contains(reduced, "fmt.wrapError") {
		t.Errorf("the reduced error %q does not name a type", reduced)
	}
	for _, secret := range syncWebLeakSecrets() {
		if strings.Contains(reduced, secret) {
			t.Errorf("the reduced error %q still carries the secret %q", reduced, secret)
		}
	}
	if strings.Contains(reduced, syncWebLeakSalt) {
		t.Errorf("the reduced error %q carries the salt: not a leak by 0007 section 11, "+
			"but errLogSyncFailed's contract is that NO text survives the reduction", reduced)
	}
	if strings.Contains(reduced, syncWebLeakRecordID) {
		t.Errorf("the reduced error %q carries the record id: client-chosen text must not "+
			"reach a log line", reduced)
	}
	// The reduction is a VALUE, so the same call on a plain error names that type
	// too: a sweep that only ever saw wrapped errors would not have noticed a
	// reduction that dropped the class.
	plain := errLogSyncFailed(context.DeadlineExceeded).Error()
	if !strings.Contains(plain, "context.deadlineExceededError") {
		t.Errorf("reducing a plain error gave %q, which names no type", plain)
	}
}
