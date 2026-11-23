package server

import "net/http"

// healthResponse is the body of GET /healthz.
//
// It carries exactly one field on purpose. This endpoint is what an uptime
// monitor and a systemd/k8s readiness probe poll, so every field added to it is
// a field those probes may fail on. Database reachability belongs on a separate
// admin route, where a slow Postgres cannot make the process look dead.
type healthResponse struct {
	// Status is "ok" whenever the HTTP server is serving.
	Status string `json:"status"`
}

// versionResponse is the body of GET /v1/version: which build is answering.
type versionResponse struct {
	// Version is the value -ldflags -X main.version was given at build time.
	Version string `json:"version"`
	// Commit is the git SHA the binary was built from.
	Commit string `json:"commit"`
}

// handleHealth answers GET /healthz with 200 {"status":"ok"}.
//
// It touches nothing: no database, no notifier, no disk. That is the property
// that keeps a deployment observable when its dependencies are down, and it is
// what lets the whole server be exercised in tests with no Postgres running.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}

// handleVersion answers GET /v1/version with the build identity injected
// through Deps, which main fills from the version/commit package variables the
// Makefile stamps in with -ldflags -X.
//
// Unset values are reported as they are ("dev", "unknown") rather than
// substituted, so the endpoint cannot claim to be a release build it is not.
func (s *Server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	respondJSON(w, http.StatusOK, versionResponse{
		Version: s.deps.Version,
		Commit:  s.deps.Commit,
	})
}
