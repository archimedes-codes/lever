package server

import (
	"context"
	"net/http"
	"time"
)

// LIVENESS IS /healthz AND READINESS IS /readyz, AND THE TWO ARE NOT INTERCHANGEABLE.
//
// /healthz answers a static {"status":"ok"} and touches nothing, so it cannot
// fail: an uptime monitor polling it learns whether the PROCESS is serving, and a
// dead Postgres never makes it flap. /readyz answers "should traffic be routed
// here", which is a question whose honest answer may be no — so this file's
// handler is allowed to report 503 and /healthz's is not.
//
// Collapsing the two is what handlers_health.go used to describe as one endpoint
// polled for both meanings. Splitting them is what makes each answer mean one
// thing: a probe that wants to be told "lever is down" polls /healthz, and one
// that wants to pull an instance out of rotation polls /readyz.
//
// Neither route carries a limit, a budget or auth, and that is deliberate rather
// than an omission: a probe that gets refused cannot see the outage it was
// watching for. TestHealthzIsNeverRateLimited pins the property for both.

// readyTimeout bounds the readiness ping. A readiness probe is polled, so the
// answer has to arrive; a database that will not answer inside this window is
// not ready, and saying so is the endpoint's entire job.
const readyTimeout = 2 * time.Second

// readinessResponse is the body of GET /readyz.
//
// It is a DIFFERENT contract from healthResponse, and the difference is the
// whole point of having two routes: this one is allowed to fail. A probe that
// polls it is asking "should traffic be routed here", and an honest answer to
// that question has to be able to say no.
type readinessResponse struct {
	// Ready is true when this process can serve the requests that need the
	// database.
	Ready bool `json:"ready"`
	// Store names the persistence implementation: "postgres" or "disabled".
	// It is a driver NAME, never a connection string and never an error from
	// a failed ping — the reason for the ping is logged, not rendered.
	Store string `json:"store"`
}

// handleReady answers GET /readyz: 200 when the store answers, 503 when it
// does not.
//
// THE PING IS BOUNDED AND THE ANSWER IS NEVER A HANG. The context is derived
// from the request with a fixed ceiling, because a probe that polls this route
// is asking a question it intends to act on and a database that has stopped
// answering must not turn the probe into a hung request.
//
// The ping's ERROR is logged and never rendered. It can name a table or a host,
// and a readiness body is read by machines and pasted into tickets.
//
// NO DATABASE IS 503, AND THAT IS A DECISION. A deployment with no
// LEVER_DATABASE_URL is a supported configuration — lever boots, /healthz
// answers 200, and the store-less routes work — but "ready to serve traffic"
// is a different question, and the honest answer for a process that cannot
// serve the requests that need a database is no. The body says "disabled"
// rather than an error, so an operator reading it learns WHICH fact is missing
// and can fix it. Nothing consults /readyz at boot, so the no-Postgres boot
// property is untouched: this route is a question an operator or a load
// balancer asks, never a precondition lever enforces on itself.
//
// s.deps.Store is never nil — New rejects a nil Store — so there is no nil check
// here.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	pingCtx, cancel := context.WithTimeout(r.Context(), readyTimeout)
	defer cancel()

	err := s.deps.Store.Ping(pingCtx)
	if err != nil {
		s.logger.Error("readyz: store is not answering", "error", err)
		respondJSON(w, http.StatusServiceUnavailable, readinessResponse{
			Ready: false,
			Store: s.deps.Store.Driver(),
		})
		return
	}

	respondJSON(w, http.StatusOK, readinessResponse{Ready: true, Store: s.deps.Store.Driver()})
}
