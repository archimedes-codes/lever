package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The request log record is the interface between a running lever and whoever
// is reading it, so its field shapes are a contract the tests pin: a field that
// silently changes type breaks every saved query against it.

func TestRequestLogDurationIsReadableAndNumeric(t *testing.T) {
	srv, buf := newTestServer(t)
	serve(srv, http.MethodGet, "/healthz")

	record := lastJSONRecord(t, buf.String())

	// "duration" is the human-facing rendering: a Go duration string, not a
	// bare nanosecond integer that reads as noise in a log line.
	dur, ok := record["duration"].(string)
	if !ok {
		t.Fatalf("duration = %#v, want a string such as \"1.234ms\"", record["duration"])
	}
	if _, err := time.ParseDuration(dur); err != nil {
		t.Errorf("duration %q is not a parseable Go duration: %v", dur, err)
	}

	// "duration_ms" is the machine-facing rendering a log store aggregates.
	if _, ok := record["duration_ms"].(float64); !ok {
		t.Errorf("duration_ms = %#v, want a JSON number", record["duration_ms"])
	}
}

func TestRequestLogRecordIsNotAnAttrStruct(t *testing.T) {
	// An slog.Attr handed to a handler as a value renders as
	// {"Key":…,"Value":…} rather than as the intended object. Nothing in the
	// request record may look like that.
	srv, buf := newTestServer(t)
	serve(srv, http.MethodGet, "/healthz")

	if out := buf.String(); strings.Contains(out, `"Key"`) || strings.Contains(out, `"Value"`) {
		t.Errorf("request log rendered an slog.Attr struct instead of fields: %s", out)
	}
}

func TestRequestLogIncludesRoutePatternAndBytes(t *testing.T) {
	// route is the low-cardinality counterpart to path: a dashboard groups on
	// it and cannot do that on a path carrying device ids.
	srv, buf := newTestServer(t)
	serve(srv, http.MethodGet, "/healthz")

	record := lastJSONRecord(t, buf.String())
	if record["route"] != "/healthz" {
		t.Errorf("route = %v, want /healthz", record["route"])
	}
	if b, ok := record["bytes"].(float64); !ok || b <= 0 {
		t.Errorf("bytes = %v, want the positive response size", record["bytes"])
	}
	if _, ok := record["remote"]; !ok {
		t.Error("record is missing the remote address")
	}
}

func TestRequestLogRecordsAnUnwrittenResponseAsTwoHundred(t *testing.T) {
	// A handler that returns without writing is a 200 to the client. Logging
	// status 0 would make the record disagree with what the client saw.
	logger, buf := newTestLogger()
	handler := buildMiddlewareChain(logger, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/silent", nil))

	if got := lastJSONRecord(t, buf.String())["status"]; got != float64(http.StatusOK) {
		t.Errorf("status = %v, want 200 for a handler that wrote nothing", got)
	}
}

func TestRecovererLogsAtErrorLevel(t *testing.T) {
	// A panic must be findable by level, not only by text: an operator
	// triaging an incident filters on level=ERROR.
	logger, buf := newTestLogger()
	handler := buildMiddlewareChain(logger, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))

	// The panic record is found by its "panic" field rather than through
	// lastJSONRecord, which returns the last record carrying a status — and the
	// request record the logger writes afterwards has one and the panic record
	// does not.
	record := jsonRecordWith(t, buf.String(), "panic")
	if record["level"] != "ERROR" {
		t.Errorf("panic logged at %v, want ERROR", record["level"])
	}
	if record["path"] != "/boom" {
		t.Errorf("panic record path = %v, want /boom", record["path"])
	}
	if _, ok := record["request_id"]; !ok {
		t.Error("panic record carries no request_id, so it cannot be tied to a request")
	}
	// The stack is what makes a panic debuggable at all.
	if _, ok := record["stack"].(string); !ok {
		t.Error("panic record carries no stack")
	}

	// And the request the panic killed is still logged, as a 500: the chain
	// puts the logger outside the recoverer precisely so this happens.
	if status := lastJSONRecord(t, buf.String())["status"]; status != float64(http.StatusInternalServerError) {
		t.Errorf("request record status = %v, want 500", status)
	}

	// The client gets a JSON body like every other response, and it does not
	// learn what panicked.
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("panic response Content-Type = %q, want application/json", ct)
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Errorf("panic message %q leaked to the client", rec.Body.String())
	}
}

// jsonRecordWith returns the last JSON log record carrying the named field.
func jsonRecordWith(t *testing.T, out, field string) map[string]any {
	t.Helper()

	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		if _, ok := record[field]; ok {
			return record
		}
	}
	t.Fatalf("no log record with a %q field in:\n%s", field, out)
	return nil
}

func TestBuildMiddlewareChainToleratesANilLogger(t *testing.T) {
	// Every constructor in this package falls back to slog.Default rather than
	// nil-dereferencing on the first request; the chain is no exception. nil for
	// the trusted-proxy list is the same "empty means trust nothing" default the
	// resolver takes, so it is not a second failure mode.
	if buildMiddlewareChain(nil, nil) == nil {
		t.Fatal("buildMiddlewareChain(nil, nil) returned nil, want a usable chain")
	}
}

func TestRequestIDIsGeneratedAndStableWithinARequest(t *testing.T) {
	// The handler and the log record must see the same id, or correlating a
	// client's report with our log line is impossible.
	var seenInHandler string
	logger, buf := newTestLogger()
	handler := buildMiddlewareChain(logger, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenInHandler = RequestIDFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))

	if seenInHandler == "" {
		t.Fatal("the handler could not read the request id from its context")
	}
	if got := rec.Header().Get(requestIDHeader); got != seenInHandler {
		t.Errorf("response header %q != handler's id %q", got, seenInHandler)
	}
	// A 204 with no body still produces exactly one record, with that id.
	if logged := lastJSONRecord(t, buf.String())["request_id"]; logged != seenInHandler {
		t.Errorf("logged request_id = %v, want %q", logged, seenInHandler)
	}
}

func TestRequestIDRejectsAnOverlongHeader(t *testing.T) {
	// X-Request-ID is untrusted input that lands in every log record for the
	// request, so an absurd value is replaced rather than copied.
	logger, _ := newTestLogger()
	handler := buildMiddlewareChain(logger, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set(requestIDHeader, strings.Repeat("a", maxRequestIDLen+1))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	echoed := rec.Header().Get(requestIDHeader)
	if len(echoed) > maxRequestIDLen {
		t.Errorf("echoed request id is %d chars, want it capped at %d", len(echoed), maxRequestIDLen)
	}
	if echoed == "" {
		t.Error("no request id was set, want a generated replacement")
	}
	if len(echoed) == maxRequestIDLen {
		t.Errorf("echoed id is exactly the cap (%d), want the overlong header replaced by a generated id", maxRequestIDLen)
	}
}
