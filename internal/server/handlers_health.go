package server

import "net/http"

// healthResponse is the body of GET /healthz.
//
// It carries exactly one field on purpose. This endpoint is LIVENESS: it answers
// "is this process serving HTTP", and it is what an uptime monitor and a
// systemd/k8s liveness probe poll. It never fails, which is why every field added
// to it is a field a probe may fail on — and why the question it answers has to
// stay the cheap one.
//
// READINESS IS A DIFFERENT QUESTION AND HAS ITS OWN ROUTE: GET /readyz reports
// whether this process can serve the requests that need the database, and it MAY
// answer 503. That is where database reachability lives now — the separate route
// this comment used to ask for — so a slow Postgres can make an instance look
// unready without making the process look dead, and an uptime monitor polling
// /healthz does not flap when the database does.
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
//
// IT IS LIVENESS AND NOT READINESS, and the two now have one route each. This
// handler answers "is the process serving" and nothing it can reach can make the
// answer no; a probe asking whether traffic should be routed here belongs on
// handleReady's /readyz, which is the route allowed to say no.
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
