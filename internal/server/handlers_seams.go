package server

import (
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
)

// The notification endpoint, and pairing's mint endpoint, are wired into the
// router before their features exist and answer 501 Not Implemented rather than
// 404. (Pairing's claim endpoint is implemented and lives in
// handlers_pairing.go.)
//
// The distinction is the whole reason these handlers exist. A 404 from a
// deployed lever reads as "your client is pointed at the wrong server", which
// sends someone to debug their URL; a 501 reads as "this server has this route
// and has not built it yet", which is the truth and points at the right
// backlog. auth.ErrNotImplemented is the matching sentinel on the service side.

// pairingCodeHandler is the seam for POST /v1/pairing/code: mint a one-time
// pairing code for a new device.
//
// UNIMPLEMENTED, and deliberately so. auth.PairingService.MintPairingCode is
// real as of the pairing card, but no route in lever is authenticated, and the
// only credential that exists is a device token — circular for the first
// device. Wiring this route up unauthenticated would let anyone mint a code
// that yields a device token, so mint stays a service seam for a trusted
// caller until something authenticated can call it (ADR 0001). The route stays
// registered so a client sees 501, not 404 and not a plausible fake.
func pairingCodeHandler(w http.ResponseWriter, _ *http.Request) {
	respondError(w, http.StatusNotImplemented, "minting a pairing code is not implemented yet")
}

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
func (s *Server) requireDeviceToken() func(http.Handler) http.Handler {
	return auth.RequireDeviceToken(s.deps.Verifier)
}
