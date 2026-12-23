package server

import (
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
)

// THE MINT SEAM IS GONE, AND THE NOTIFICATION SEAM IS GONE WITH IT, AND THIS FILE
// IS WHERE THE RECORD OF BOTH LIVES.
//
// This file used to hold TWO 501 bodies. Both are retired, and each left a
// different trace, which is worth naming because the two retirements were different
// moves:
//
//   - POST /v1/pairing/code MOVED. The website card retired it from /v1: its real
//     handler is in internal/web behind RequireHumanSession, mounted by the
//     composition root at "/" — the only home a route can be authenticated in,
//     because before the front door the only credential in lever was a device token
//     and minting the FIRST code needed a principal that could not exist yet. (The
//     circularity was real when the seam was declared; it is history now.) A client
//     POSTing there now sees the router's 404, which is the honest answer for a
//     route that does not live in /v1 any more.
//   - POST /v1/notifications/test STAYED AND GOT BUILT. The notifications card
//     retired it in place: the handler is (*Server).notificationTest in
//     handlers_notifications.go, beside the real POST /v1/notifications, and both
//     take an address in their own way. Nothing moved and nothing 404s.
//
// THE CONSEQUENCE THAT MATTERS: the tree's LAST 501 IS GONE. No handler in this
// package answers 501 any more, and none may be reintroduced without a reason this
// file can name. The acceptance criterion is that the net/http constant for it
// appears nowhere in non-test Go code, and that grep returns nothing — which is
// also why this comment does not spell the constant out: a comment that quotes it
// would satisfy no reader and would fail the very grep it describes.
//
// The convention it existed for was real — a 404 from a deployed lever reads as "your
// client is pointed at the wrong server" and sends someone to debug their URL,
// while a 501 reads as "this server has this route and has not built it yet" — but
// a convention with no members is a convention nobody can check, and the tree's
// honest state is that every registered /v1 route is implemented. What is left open
// is recorded in ARCHITECTURE.md's "Seams left open on purpose", which now names
// the device-token expiry sweep and NOTHING under /v1.
//
// auth.ErrNotImplemented is the matching sentinel on the service side and it is NOT
// retired by this: it still answers the nil-verifier case, where
// auth.RequireDeviceToken's unconfigured verifier reports "no credential can be
// checked" and the middleware turns that into a 503.

// requireDeviceToken is the auth middleware for protected routes. A nil
// Verifier on Deps is not a mistake to reject at construction time: the no-database
// deployment is a real state, and auth.RequireDeviceToken already answers the
// unbuilt verifier with 503 instead of pretending the token was bad.
//
// The second argument is s.resolveRouteScopes, because a Group cannot know a
// per-endpoint requirement — RequireDeviceToken is Used on SIX groups,
// routeNotifications, routeDevices, routeSettings, routeSync (TWO groups) and routeControl — so
// the requirement comes from the package that owns the route table. A route absent
// from routeScopes resolves to false and the middleware answers 503 for it: fail
// closed, never open.
func (s *Server) requireDeviceToken() func(http.Handler) http.Handler {
	return auth.RequireDeviceToken(s.deps.Verifier, s.resolveRouteScopes)
}
