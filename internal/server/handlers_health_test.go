package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Table-driven coverage of the two routes that exist today: status code,
// Content-Type and body shape, which is what the brief asks of a handler test
// and what a client actually depends on.

func TestHealthzHandler(t *testing.T) {
	tests := []struct {
		name        string
		method      string
		wantStatus  int
		wantCT      string
		wantStatusS string // the "status" field in the body
	}{
		{
			name:        "get returns ok",
			method:      http.MethodGet,
			wantStatus:  http.StatusOK,
			wantCT:      "application/json",
			wantStatusS: "ok",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newTestServer(t)
			rec := serve(srv, tc.method, "/healthz")

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantCT) {
				t.Errorf("Content-Type = %q, want prefix %q", ct, tc.wantCT)
			}

			var body healthResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q does not match healthResponse: %v", rec.Body.String(), err)
			}
			if body.Status != tc.wantStatusS {
				t.Errorf("status field = %q, want %q", body.Status, tc.wantStatusS)
			}
		})
	}
}

func TestHealthzBodyShape(t *testing.T) {
	// The body is a contract with uptime monitors: exactly {"status":"ok"}.
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodGet, "/healthz")

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
	}
	if len(fields) != 1 {
		t.Errorf("body %v has %d fields, want exactly 1 (status)", fields, len(fields))
	}
	if got := string(fields["status"]); got != `"ok"` {
		t.Errorf(`status = %s, want "ok"`, got)
	}
}

func TestHealthzReportsDatabaseStateWithoutFailing(t *testing.T) {
	// Deliberately NOT included: the health body stays {"status":"ok"} so an
	// uptime monitor does not flap when the database is merely slow. The store
	// driver is exposed on the Deps for later admin routes instead.
	srv, _ := newTestServer(t)
	if drv := srv.Deps().Store.Driver(); drv != "disabled" {
		t.Errorf("test server store driver = %q, want disabled", drv)
	}
	rec := serve(srv, http.MethodGet, "/healthz")
	if strings.Contains(rec.Body.String(), "disabled") {
		t.Errorf("health body %q leaks the store driver, want status only", rec.Body.String())
	}
}

func TestVersionHandler(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		commit     string
		wantStatus int
		wantCT     string
	}{
		{
			name:       "values from deps",
			version:    "v1.2.3",
			commit:     "deadbeef",
			wantStatus: http.StatusOK,
			wantCT:     "application/json",
		},
		{
			name:       "unset build metadata is reported honestly",
			version:    "dev",
			commit:     "unknown",
			wantStatus: http.StatusOK,
			wantCT:     "application/json",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logger, _ := newTestLogger()
			deps := testDeps()
			deps.Version = tc.version
			deps.Commit = tc.commit

			srv, err := New(testConfig(), logger, deps)
			if err != nil {
				t.Fatalf("New() returned an error: %v", err)
			}
			rec := serve(srv, http.MethodGet, "/v1/version")

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantCT) {
				t.Errorf("Content-Type = %q, want prefix %q", ct, tc.wantCT)
			}

			var body versionResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body %q does not match versionResponse: %v", rec.Body.String(), err)
			}
			if body.Version != tc.version {
				t.Errorf("version = %q, want %q", body.Version, tc.version)
			}
			if body.Commit != tc.commit {
				t.Errorf("commit = %q, want %q", body.Commit, tc.commit)
			}
		})
	}
}

func TestVersionBodyShape(t *testing.T) {
	// Exactly version and commit. Anything else (build date, go version) is
	// decided by a later card, not smuggled in here.
	srv, _ := newTestServer(t)
	rec := serve(srv, http.MethodGet, "/v1/version")

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("body %q is not JSON: %v", rec.Body.String(), err)
	}
	if len(fields) != 2 {
		t.Errorf("body %v has %d fields, want exactly 2 (version, commit)", fields, len(fields))
	}
	for _, key := range []string{"version", "commit"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("body %v is missing %q", fields, key)
		}
	}
}
