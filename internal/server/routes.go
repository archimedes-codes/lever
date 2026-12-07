package server

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

// apiThrottleBacklog is how many requests may queue behind the ceiling before
// they are refused, and apiThrottleBacklogTimeout how long one may wait. The
// window is generous relative to a request that should take milliseconds: it
// absorbs a database hiccup without shedding a client's retry.
const (
	apiThrottle               = 256
	apiThrottleBacklog        = 128
	apiThrottleBacklogTimeout = 5 * time.Second
)

// buildRouter assembles the chi mux: the global middleware chain, then one
// block of routes per subject.
//
// Adding an endpoint means adding a line to the group it belongs to — see
// ARCHITECTURE.md, "Adding an endpoint". The groups are declared here in the
// order the features land, and a group whose handlers are still seams is
// registered anyway so its routes answer 501 rather than 404.
func (s *Server) buildRouter() http.Handler {
	r := chi.NewRouter()

	// chi panics if Use is called after the first route, so the whole global
	// stack is declared up front. GetHead belongs here rather than beside the
	// routes it serves: chi registers GET only, so without it a HEAD probe of
	// /healthz gets a 405 for a route that plainly exists.
	r.Use(
		buildMiddlewareChain(s.logger),
		chimw.GetHead,
	)

	// Monitoring first, and outside every limit: an operator must be able to
	// ask "is it up" when the answer is "no".
	r.Get("/healthz", s.handleHealth)
	r.Get("/v1/version", s.handleVersion)

	s.routePairing(r)
	s.routeNotifications(r)

	// Every unanswered request is answered in JSON, so a client parses the
	// same shape whether it hit a route, mistyped a method, or mistyped a
	// path. These run inside the global chain, so a 404 is logged like any
	// other request.
	r.NotFound(notFoundHandler)
	r.MethodNotAllowed(methodNotAllowedHandler)

	return r
}

// routePairing registers the pairing endpoints under the shared /v1 throttle.
// Claim is implemented; mint is still a seam, so its route is live and answers
// 501 rather than 404.
//
// The group carries the shared CONCURRENCY throttle, which bounds how many
// claims may be in flight at once. The CLAIM ROUTE ALONE also carries the
// per-address attempt budget, mounted with r.With(...).Post(...) rather than on
// the group: the mint seam sits beside it and answers 501, so spending a
// client's claim budget on that route would be self-inflicted denial of service.
func (s *Server) routePairing(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout))

		r.Route("/v1/pairing", func(r chi.Router) {
			// Mint a one-time code for a new device — a service seam, because
			// no route here is authenticated yet and the only credential that
			// exists is a device token, which is circular for the first one —
			// and claim one (unpaired client, hence no auth middleware: the
			// code is the credential).
			r.Post("/code", pairingCodeHandler)
			// The attempt budget is mounted on THIS line and no other. A
			// group-level r.Use here would also wrap the /code seam above, and
			// burning a client's claim budget on a route that answers 501 is
			// self-inflicted denial of service. r.With(...).Post(...) is the
			// only chi form that reaches one leaf: Route() is a fresh NewRouter
			// holding both siblings, and Group is With(), which wraps both too.
			r.With(s.claimBudget).Post("/claim", s.handlePairingClaim)
		})
	})
}

// routeNotifications registers the notification endpoints. They are the first
// routes behind RequireDeviceToken, which is why they answer 401 with no token
// and 503 with one until pairing supplies a verifier.
func (s *Server) routeNotifications(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)

		r.Route("/v1/notifications", func(r chi.Router) {
			r.Post("/test", notificationTestHandler)
		})
	})
}

// notFoundHandler answers an unmatched path. JSON, because this is a JSON API
// and a client should not special-case the error paths.
func notFoundHandler(w http.ResponseWriter, _ *http.Request) {
	respondError(w, http.StatusNotFound, "route not found")
}

// methodNotAllowedHandler answers a known path with an unsupported method. It
// is distinct from notFoundHandler on purpose: chi already distinguishes them,
// and collapsing the two would hide a client bug behind a missing route.
func methodNotAllowedHandler(w http.ResponseWriter, _ *http.Request) {
	respondError(w, http.StatusMethodNotAllowed, "method not allowed for this route")
}
