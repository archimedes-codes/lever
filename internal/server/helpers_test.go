package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
)

// newTestLogger returns a JSON logger writing into buf so a test can assert on
// exactly what the server logged, rather than on stdout noise.
func newTestLogger() (*slog.Logger, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), buf
}

// serve issues a request against the router and returns the recorder.
func serve(srv *Server, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

// testMessage is a valid notification used by the notifier-defaults test.
func testMessage() notify.Message {
	return notify.Message{
		To:      "dev@example.com",
		Subject: "Task needs an answer",
		Body:    "Which router?",
		Kind:    notify.KindQuestion,
	}
}

// lastJSONRecord parses the final line of a JSON log stream. Tests use it to
// inspect the request log record for the request they just made.
func lastJSONRecord(t *testing.T, out string) map[string]any {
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
		if _, ok := record["status"]; ok {
			return record
		}
	}
	t.Fatalf("no request log record found in:\n%s", out)
	return nil
}
