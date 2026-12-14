// A stand-in handler for the tests that need a chi handler value and not a lever
// handler.
//
// WHY IT EXISTS. internal/server's tests build scratch routers in three places —
// the fail-closed probe in scope_resolver_test.go, the middleware-identity
// self-check inside deviceTokenProtectedRoutes, and the mounted-website router in
// TestWebsiteRoutesAreNotDeviceTokenRoutes — and every one of them needed a
// handler to register. Before the notifications card they all reached for
// notificationTestHandler, the 501 seam in handlers_seams.go, which was a bare
// function and therefore usable in a test that has no *Server.
//
// That identifier is GONE: the notifications card retired the tree's last 501, so
// POST /v1/notifications/test is a real handler and a real *Server method. Those
// three routers have nothing to do with notifications — they exist to prove that
// chi carries a group's r.Use through to Walk, that an undeclared pattern resolves
// to false, and that a mounted website's routes are not readable as
// device-token-protected — and pointing them at a *Server method would couple them
// to a route they are not about.
//
// So the handler value is a package-local fixture with a name that says what it is.
// It answers 200 with no body, which is the one answer a routing probe cannot
// confuse with a refusal: the assertions in those three tests are about 404, about
// 503 from an undeclared route, and about which routes chi reports as protected, and
// a 200 is the value that leaves all three readings unambiguous.
package server

import "net/http"

// scratchHandler is a chi handler that answers 200 and writes nothing.
//
// It is deliberately not a *Server method and deliberately not reachable from
// production code: the `unused` linter is what keeps that honest, because the only
// references to it in this package are the three scratch routers.
func scratchHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}
