package server

import (
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
)

// The notification endpoint is wired into the router before its feature exists
// and answers 501 Not Implemented rather than 404.
//
// The distinction is the whole reason these handlers exist. A 404 from a
// deployed lever reads as "your client is pointed at the wrong server", which
// sends someone to debug their URL; a 501 reads as "this server has this route
// and has not built it yet", which is the truth and points at the right
// backlog. auth.ErrNotImplemented is the matching sentinel on the service side.
//
// THE MINT SEAM IS GONE, AND THIS IS WHERE THE RECORD OF THAT LIVES.
// POST /v1/pairing/code used to be registered here and answer 501; the website
// card retired it. Its real handler now lives in internal/web, behind
// RequireHumanSession, mounted by the composition root at "/" — the only home a
// route can be authenticated in, because before the front door the only
// credential in lever was a device token and minting the FIRST code needed a
// principal that could not yet exist. (The circularity was real when the seam
// was declared; it is history now, not the reason the route lives in internal/web.)
// The route MOVED; it was not deleted, and it is no longer a 501 seam in this
// package. A client POSTing here now sees the router's 404, which is the honest
// answer for a route that does not live in /v1 any more.

// notificationTestHandler is the seam for POST /v1/notifications/test: emit one
// notification through the configured channel so an operator can check SMTP
// settings without waiting for a real session to finish.
//
// UNIMPLEMENTED — a later card replaces this body with a call to the Notifier
// on Deps. It sits behind RequireDeviceToken today, so it is unreachable until
// pairing supplies a TokenVerifier; the 503 the middleware returns in the
// meantime is the honest answer.
func notificationTestHandler(w http.ResponseWriter, _ *http.Request) {
	respondError(w, http.StatusNotImplemented, "the notification test endpoint is not implemented yet")
}

// requireDeviceToken is the auth middleware for protected routes. A nil
// Verifier on Deps is not a mistake to reject at construction time: pairing is
// a later card, and auth.RequireDeviceToken already answers the unbuilt
// verifier with 503 instead of pretending the token was bad.
//
// The second argument is s.resolveRouteScopes, because a Group cannot know a
// per-endpoint requirement — RequireDeviceToken is Used on THREE groups,
// routeNotifications, routeDevices and routeSettings — so the requirement comes
// from the package that owns the route table. A route absent from routeScopes
// resolves to false and the middleware answers 503 for it: fail closed, never
// open.
func (s *Server) requireDeviceToken() func(http.Handler) http.Handler {
	return auth.RequireDeviceToken(s.deps.Verifier, s.resolveRouteScopes)
}
