// The claim route's log-hygiene and audit-record tests: what a rejected claim
// writes, what it must never write, and the field set the request logger is
// pinned at.
//
// It is split from handlers_pairing_test.go, which holds the status taxonomy and
// the body-parsing cases, because the two are different subjects and the file was
// at 593 lines — AGENTS.md: "a file you are about to grow past ~600 lines is
// split in the same commit that grows it". The shared helpers (newPairingServer,
// newPairingServerWithDeps, postJSON, claimBody, claimCode) stay in
// handlers_pairing_test.go; both files are in package server, so every one of
// them is visible from here.
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// jsonRecords parses every non-empty line of a JSON log stream. Tests use it to
// COUNT records and to read the FIRST record carrying a key — both of which
// jsonRecordWith (middleware_test.go) cannot do, because it stops at the LAST
// match.
func jsonRecords(t *testing.T, out string) []map[string]any {
	t.Helper()

	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		records = append(records, record)
	}
	return records
}

// countRecordsWith counts the records whose msg equals want.
func countRecordsWith(t *testing.T, out, msg string) int {
	t.Helper()

	n := 0
	for _, record := range jsonRecords(t, out) {
		if record["msg"] == msg {
			n++
		}
	}
	return n
}

// TestPairingClaimLogsNeitherTheCodeNorTheToken is the card's headline hygiene
// property, checked over the WHOLE log buffer rather than the last record: a
// code and a token are shown once, only their hashes are stored, and a log line
// carrying one is a leak at any level, debug included.
func TestPairingClaimLogsNeitherTheCodeNorTheToken(t *testing.T) {
	srv, buf, fake := newPairingServer(t, nil)
	rec := postJSON(t, srv, claimBody)

	if rec.Code != http.StatusCreated {
		t.Fatalf("a good code = %d, want 201; this test needs a successful claim "+
			"to have anything to assert about (body %q)", rec.Code, rec.Body.String())
	}

	out := buf.String()
	// Every record in the stream, not just the last one: a leak in the service's
	// own debug record is as much a leak as one in the request record.
	for _, secret := range []string{claimCode, fake.token} {
		if strings.Contains(out, secret) {
			t.Errorf("log stream leaks the secret %q: %s", secret, out)
		}
	}
}

// TestPairingClaimDoesNotAddRequestLogFields pins the request logger's field set
// at the nine fields requestLogger passes. The claim route carries the two
// secrets in lever's API, so a tenth logged field is how one would reach the log
// by accident; asserting the exact set is what makes "add no body log and no
// secret-carrying field" checkable.
//
// The record carries twelve JSON keys, not nine: slog's JSON handler adds time,
// level and msg around whatever the call site passes. Those three are handler
// output, not logged fields, so they are accounted for by name rather than
// ignored — a count check that silently tolerated them would not notice a tenth.
func TestPairingClaimDoesNotAddRequestLogFields(t *testing.T) {
	srv, buf, _ := newPairingServer(t, nil)
	postJSON(t, srv, claimBody)

	record := lastJSONRecord(t, buf.String())

	want := []string{
		"method", "path", "status", "duration", "duration_ms",
		"request_id", "bytes", "remote", "route",
	}
	// Added by slog.NewJSONHandler itself, on every record in the process.
	handlerFields := []string{"time", "level", "msg"}

	if len(record) != len(want)+len(handlerFields) {
		t.Errorf("request log record has %d keys %v, want the %d logged fields %v "+
			"plus the %d the JSON handler adds %v",
			len(record), record, len(want), want, len(handlerFields), handlerFields)
	}
	for _, field := range want {
		if _, ok := record[field]; !ok {
			t.Errorf("request log record %v is missing the %q field", record, field)
		}
	}
	for _, field := range handlerFields {
		if _, ok := record[field]; !ok {
			t.Errorf("request log record %v is missing the JSON handler's %q field",
				record, field)
		}
	}
	for field := range record {
		switch field {
		case "body", "code", "token", "device_token", "pairing_code":
			t.Errorf("request log record carries the secret-bearing field %q", field)
		}
	}
}

// TestEachClaimRejectionWritesOneAuditRecord is the audit record's table: every
// rejection produces exactly one "claim rejected" record, with the reason that
// belongs to the ARM that answered — never a reason derived from the error.
//
// The last row is the reason for that last clause. It injects a chain carrying
// BOTH sentinels, the shape a row that is past its TTL and already stamped
// produces: a classifier reading the error would answer code_unusable on a 409,
// getting the arm right and the log wrong.
func TestEachClaimRejectionWritesOneAuditRecord(t *testing.T) {
	// Two %w verbs in one fmt.Errorf, the shape
	// TestPairingClaimAnswersAConsumedAndExpiredReplayAsConflict injects.
	replay := fmt.Errorf("auth: claim pairing code: %w",
		fmt.Errorf("store: claim pairing code: %w: %w", store.ErrCodeConsumed, store.ErrCodeExpired))

	tests := []struct {
		name   string
		body   string
		err    error
		want   int
		reason string
	}{
		{"a malformed body", `{"code":`, nil, http.StatusBadRequest, "bad_request"},
		{"an empty code", `{"code":""}`, nil, http.StatusBadRequest, "bad_request"},
		{"a consumed code", claimBody, storeClaimErr(store.ErrCodeConsumed), http.StatusConflict, "code_consumed"},
		{"an unusable code", claimBody, storeClaimErr(store.ErrCodeExpired), http.StatusGone, "code_unusable"},
		{"a consumed-and-expired replay", claimBody, replay, http.StatusConflict, "code_consumed"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, buf, _ := newPairingServerWithDeps(t, tc.err, testDeps(), testConfig())

			rec := postJSON(t, srv, tc.body)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.want, rec.Body.String())
			}

			record := jsonRecordWith(t, buf.String(), "reason")
			if got := record["msg"]; got != claimRejectedMsg {
				t.Errorf("msg = %v, want %q", got, claimRejectedMsg)
			}
			if got := record["level"]; got != "WARN" {
				t.Errorf("level = %v, want WARN", got)
			}
			if got := record["reason"]; got != tc.reason {
				t.Errorf("reason = %v, want %q", got, tc.reason)
			}
			if got := int(record["status"].(float64)); got != tc.want {
				t.Errorf("status field = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestClaimRejectionRecordsCarryTheRouteTheRemoteAndTheRequestID pins the three
// context fields.
//
// The request_id assertion is the one that proves the record is read from the
// middleware-attached context: TestServiceSentinelChainSurvivesIntoTheHandler
// calls srv.handlePairingClaim DIRECTLY, where RequestIDFrom returns "". So a
// test that drives the handler directly must never assert a non-empty
// request_id — this one drives the router, which is why it can.
func TestClaimRejectionRecordsCarryTheRouteTheRemoteAndTheRequestID(t *testing.T) {
	srv, buf, _ := newPairingServerWithDeps(t, storeClaimErr(store.ErrCodeConsumed), testDeps(), testConfig())

	rec := postJSON(t, srv, claimBody)
	record := jsonRecordWith(t, buf.String(), "reason")

	if got := record["route"]; got != claimRoute {
		t.Errorf("route = %v, want the constant %q", got, claimRoute)
	}
	if got, _ := record["remote"].(string); got == "" {
		t.Errorf("remote is empty, so a rejection cannot be attributed to an address: %v", record)
	}
	want := rec.Header().Get("X-Request-ID")
	if want == "" {
		t.Fatal("the response carries no X-Request-ID, so the request-id middleware is not on the path")
	}
	if got := record["request_id"]; got != want {
		t.Errorf("request_id = %v, want the response's %q", got, want)
	}
}

// TestClaimRejectionRecordsExactlyFiveFields makes "no sixth field" checkable, in
// the shape TestPairingClaimDoesNotAddRequestLogFields uses for the request
// record: the five logged fields plus the three slog.NewJSONHandler adds itself.
func TestClaimRejectionRecordsExactlyFiveFields(t *testing.T) {
	srv, buf, _ := newPairingServerWithDeps(t, storeClaimErr(store.ErrCodeExpired), testDeps(), testConfig())

	postJSON(t, srv, claimBody)

	record := jsonRecordWith(t, buf.String(), "reason")

	logged := []string{"reason", "status", "route", "remote", "request_id"}
	handlerFields := []string{"time", "level", "msg"}

	if len(record) != len(logged)+len(handlerFields) {
		t.Errorf("the audit record has %d keys %v, want the %d logged fields %v plus "+
			"the %d the JSON handler adds %v",
			len(record), record, len(logged), logged, len(handlerFields), handlerFields)
	}
	for _, field := range append(logged, handlerFields...) {
		if _, ok := record[field]; !ok {
			t.Errorf("the audit record %v is missing the %q field", record, field)
		}
	}
}

// TestPairingClaimLogsNeitherTheCodeNorItsHash closes the gap the two-literal
// test leaves.
//
// TestPairingClaimLogsNeitherTheCodeNorTheToken scans the buffer for two
// literals and would keep passing with a SHA-256 of the code in a record, because
// it never computes one; and it Fatalfs unless a 201 came first, so it never runs
// on a rejection path at all. This test covers both halves: the DIGEST, and the
// paths that reject.
//
// The design rejects a fingerprint deliberately. A pairing code is 256 bits and
// single-use, so its hash identifies nothing an operator can act on — and logging
// one would put a second copy of a secret-shaped value in a log that is not
// supposed to hold any.
func TestPairingClaimLogsNeitherTheCodeNorItsHash(t *testing.T) {
	codeHash := auth.HashToken(claimCode)

	tests := []struct {
		name    string
		body    string
		err     error
		limiter *fakeLimiter
		want    int
	}{
		{"a successful claim", claimBody, nil, nil, http.StatusCreated},
		{"a malformed body", `{"code":`, nil, nil, http.StatusBadRequest},
		{"a consumed code", claimBody, storeClaimErr(store.ErrCodeConsumed), nil, http.StatusConflict},
		{"an unusable code", claimBody, storeClaimErr(store.ErrCodeExpired), nil, http.StatusGone},
		{
			"an over-budget claim", claimBody, nil,
			&fakeLimiter{decision: ratelimit.Decision{RetryAfter: 30 * time.Second}},
			http.StatusTooManyRequests,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			deps := testDeps()
			if tc.limiter != nil {
				deps.Limiter = tc.limiter
			}
			srv, buf, fake := newPairingServerWithDeps(t, tc.err, deps, testConfig())

			rec := postJSON(t, srv, tc.body)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.want, rec.Body.String())
			}

			out := buf.String()
			for _, secret := range []string{claimCode, fake.token, codeHash} {
				if strings.Contains(out, secret) {
					t.Errorf("the log stream carries the secret-shaped value %q: %s", secret, out)
				}
			}

			if tc.want == http.StatusTooManyRequests {
				// ONE record per rejection, and not a second one from the handler
				// that never ran: this is the pin that says the 429 is written by
				// the middleware alone.
				if got := countRecordsWith(t, out, claimRejectedMsg); got != 1 {
					t.Errorf("%d \"claim rejected\" records, want exactly 1:\n%s", got, out)
				}
			}
		})
	}
}
