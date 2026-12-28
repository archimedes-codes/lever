// Package server — the requirement table for device-token-authenticated routes, and the one callback that reads it.
//
// The requirement table for device-token-authenticated routes, and the one
// callback that reads it.
//
// It lives in internal/server because resolving a route pattern is chi's job and
// auth imports no chi (see auth.ScopeResolver). The middleware is handed a
// callback rather than a pattern, so the policy — which route accepts which
// scope — sits with the router that owns the route table.
package server

import (
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/go-chi/chi/v5"
)

// routeScopes is the requirement table: one entry per protected route. A pattern
// absent from this map is a route nobody has decided about, and RequireDeviceToken
// answers 503 for it rather than granting the caller anything.
//
// # Adding a route means adding a line here
//
// This map is the ONLY place a protected route's requirement is declared. The
// file that registers the routes is internal/server/routes.go, and it says
// nothing about scopes: routeNotifications, routeDevices, routeSettings,
// routeSync (THREE groups — the original sync group, the key-delivery group
// that carries the no-store middleware, and the two snapshot no-store groups)
// and routeControl each mount
// s.requireDeviceToken() on their group, and a leaf added under any of the SIX
// is protected the moment it is registered. If that leaf has no entry here it
// answers 503 "route scope is not declared" to EVERY caller, including one
// holding a perfectly valid token.
//
// The 503 is deliberate. It is the fail-closed branch of ADR 0005's 401/403/503
// split, and it exists so that forgetting this table degrades into a loud refusal
// rather than into implicit full access — RFC 6749 §3.3's rule that omitting
// scope is not permission to serve. A route that should be reachable without a
// scope is not a missing entry to be papered over: it belongs outside
// requireDeviceToken's groups, where no one will mistake the omission for a
// policy.
//
// TestEveryProtectedRouteHasADeclaredScope in this package's test file walks the
// real router with chi's Walk and fails when a route registered behind
// requireDeviceToken has no key here, so the omission surfaces in CI rather than
// in a deployment.
//
// # The key is a PATTERN, not a pattern plus a method
//
// One key covers every verb registered on that pattern: GET and DELETE
// /v1/devices/current share "/v1/devices/current" and therefore share one
// requirement, and GET and PUT /v1/settings share "/v1/settings" for the same
// reason. That is by design today, because both pairs are the same
// self-scoped operation on the caller's own device or the caller's own document
// and chi's Find returns the same pattern for both. It is also a limit worth
// naming: ADR 0005 names
// devices:revoke as a future member of the scope enum, and the day a route needs
// a different requirement per verb this key cannot express it. Widening that is
// an auth.ScopeResolver contract change — the callback would have to be told the
// method, or the key would have to become a pair — and NOT an edit to this map's
// entries. Do not reach per-method scope by adding a second key that differs
// only in a way Find never produces.
//
// # This is device-token scope and nothing else
//
// The table is consulted by auth.RequireDeviceToken ALONE, which is mounted on
// SIX groups in this package — routeNotifications, routeDevices, routeSettings,
// routeSync's original group, routeSync's key-delivery group and routeControl —
// and nowhere else. (The count read "four" with routeSync as the last one and
// "three" further down this file; both were one feature stale, which is the
// reason the count is now dated by naming the groups rather than by a number
// alone. The sixth s.requireDeviceToken() call site is in routes.go and this
// sentence is what a reader checks it against.)
// internal/web is mounted at
// "/" and registers its own five routes
// (GET /, GET /devices, POST /devices/revoke, GET /mint, POST /mint) behind
// RequireHumanSession: a browser session cookie, a separate middleware in a
// separate package that may not even import internal/auth. A /mint or
// /devices/revoke key here would be dead config that reads like a policy, and
// worse, it invites the next reader to invent a device scope for a browser. Do
// not add one.
//
// # Six of seventeen entries are {auth.ScopeDevice, auth.ScopeSync}, and the
// rest are {auth.ScopeDevice}
//
// The protected routes are self-scoped by construction — the device id comes
// from the request context, never from a path, the settings document is addressed
// by the authenticated device's OWNER id, which comes from the same place, every
// /v1/sync leaf moves the owner's own sealed records or the owner's own wrapped
// key, and the notification route mails the OWNER of the authenticating device
// rather than anything the request names. (The sentence this used to end with —
// "and the notifications route is a 501 seam" — stopped being true when the
// notifications card built it; the argument is unchanged, because a built route
// is exactly when the temptation to narrow its scope arrives.) Do NOT "finish the
// job" by splitting them into devices:read, devices:revoke or a dedicated
// notifications scope: every device in existence holds lever:device, so declaring
// a narrower scope on one of those routes would make DELETE /v1/devices/current
// answer 403 for every real caller — a live lockout, invisible to the middleware's
// own tests because those hand back a scope.
//
// The ONE exception is the six /v1/sync* keys at the bottom of this table, and
// they WIDENED rather than narrowed. The claim can now carry a scope — card #39
// gave the mint path a scope parameter, 0011_pairing_code_scope.sql a
// pairing_codes.scope column and auth.ScopeSync the second member of the
// vocabulary — so those six have a second value to offer and the other thirteen
// have one. What stops the widening becoming a per-route scope is the CREDENTIAL
// side: Device.Scope is ONE string, nothing in the tree splits it, and no device
// holds two values, so a route demanding {auth.ScopeSync} alone would 403 the
// device it was minted for. See the /v1/sync* entries below and ADR 0014.
var routeScopes = map[string]auth.ScopeSet{
	"/v1/devices/current": {auth.ScopeDevice},
	// THE TWO NOTIFICATION KEYS, and they are two because they are two patterns:
	// the probe is registered nested as "/v1/notifications/test" and the real
	// route FLAT as "/v1/notifications" (routes.go's routeNotifications doc carries
	// the measured Walk/Find table for that choice). A single "/v1/notifications"
	// entry would NOT cover the probe, and a single "/v1/notifications/test" entry
	// would not cover the leaf.
	//
	// NEITHER MAY BE NARROWED, and this is the one entry in this table where a
	// future card will be tempted hardest, because ADR 0005 NAMES a
	// notifications-write member of the scope vocabulary. That member would now be
	// MINTABLE — a pairing code carries a scope, so nothing prevents a notifications
	// member being minted onto a device — and the DECISION IS UNCHANGED: the member
	// is deliberately not DECLARED on these two keys. The routes are self-scoped
	// (this file's header says why), no device in existence holds the member, and
	// narrowing either key would 403 every device in existence, invisibly, because
	// the middleware's own tests hand back whatever scope they like. Declaring it is
	// a decision for whoever owns that vocabulary member, and it is not a
	// consequence of the member becoming issuable.
	//
	// ADR 0005's scope STRING is deliberately not spelled out in Go source anywhere,
	// including in this comment: the acceptance criterion is a grep for it over
	// *.go, and a comment that quoted it would fail the grep it was describing. The
	// record of the name lives in docs/api-v1.md's scope paragraph and in ADR 0005,
	// where a reader looking for it will find the reasoning as well as the word.
	"/v1/notifications":      {auth.ScopeDevice},
	"/v1/notifications/test": {auth.ScopeDevice},
	// ONE key for both verbs, which is this map's documented semantics: GET and
	// PUT /v1/settings are the same self-scoped operation on the caller's own
	// document, and chi's Find returns "/v1/settings" for either. Per-verb scope is
	// an auth.ScopeResolver contract change, not an edit to this map — see "The key
	// is a PATTERN, not a pattern plus a method" above.
	//
	// The key is the FLAT pattern, and the route that declares it is registered
	// flat for exactly this reason: a nested r.Route("/v1/settings") + r.Get("/")
	// would make chi.Walk report "/v1/settings/", which is not this key, and
	// TestEveryProtectedRouteHasADeclaredScope compares Walk's pattern against the
	// table rather than Find's. routes.go's routeSettings doc carries the measured
	// table.
	"/v1/settings": {auth.ScopeDevice},

	// THE SEVEN /v1/control* KEYS, one per flat pattern, and the group that
	// registers them is routes.go's routeControl — the sixth group behind
	// RequireDeviceToken.
	//
	// A CONTROL SCOPE IS NOT DECLARED, and this is the same fork the two entries
	// above arrive at rather than a new one. A distinct control scope is MINTABLE
	// now — a pairing code carries a scope, so nothing prevents a lever:control
	// member being minted onto a device — and the DECISION IS UNCHANGED: it is
	// deliberately not DECLARED here, because no device in existence holds it and
	// declaring it would 403 every one. That would be a LIVE LOCKOUT INVISIBLE TO
	// CI, not an oversight to be tidied: the middleware's own tests hand back
	// whatever scope they like, so no test in the tree would notice. ADR 0012
	// Decision 3 records the fork being taken for the third time (ADR 0005's
	// reopening trigger fired on this route, and ADR 0006 had already read it),
	// and card #39 delivered the widening this fork was waiting on — the mint path
	// takes a scope, and the four /v1/sync* keys below took theirs. These seven
	// did not, and what carries their isolation is the SQL owner check on
	// ControlAuthorizer.OwnsTarget, which is a different axis from the vocabulary:
	// "not yours" and "not found" are ONE answer, so a Target that is not the
	// caller's is indistinguishable from one that does not exist.
	//
	// THE KEYS ARE THE FLAT PATTERNS, for routeSettings' stated reason: a nested
	// r.Route("/v1/control") would make chi.Walk report trailing-slash patterns
	// that are not these keys, and every leaf would answer 503 to every caller.
	//
	// /v1/control/commands (POST) AND /v1/control/commands/recent (GET) ARE TWO
	// KEYS BECAUSE THEY ARE TWO PATTERNS, and there is no GET on
	// /v1/control/commands to add: the pattern is declared either way, so a
	// "completion" edit would leave TestEveryProtectedRouteHasADeclaredScope green
	// while TestUndeclaredRouteScopeTableHasNoWebEntries' allowlist silently stopped
	// matching what the router registers.
	"/v1/control/stream":          {auth.ScopeDevice},
	"/v1/control/beat":            {auth.ScopeDevice},
	"/v1/control/release":         {auth.ScopeDevice},
	"/v1/control/targets":         {auth.ScopeDevice},
	"/v1/control/commands":        {auth.ScopeDevice},
	"/v1/control/commands/recent": {auth.ScopeDevice},
	// THE 403 ARM IS A KEY LIKE THE REST, and it is not there because the router
	// needs it — routeScopes is keyed per PATTERN, so one missing key cannot affect
	// a sibling. It is there because the route EXISTS and is protected, so walking
	// the router reports it, and a protected leaf with no key answers 503 rather
	// than the 403 that says what is actually true: a human must answer this.
	"/v1/control/decisions": {auth.ScopeDevice},

	// THE SIX /v1/sync* KEYS, one per flat pattern, and EIGHT HANDLERS NEED
	// SIX KEYS AND THAT IS NOT AN OVERSIGHT TO "FIX". routeScopes is keyed on
	// the PATTERN, not the pattern plus a method — the rule this file's
	// "The key is a PATTERN, not a pattern plus a method" section states, and
	// the GET/PUT /v1/settings pair above is the precedent. POST and GET
	// /v1/sync/records share one key and GET and PUT /v1/sync/vault share one,
	// because chi's Find returns the same pattern for both verbs of each.
	//
	// THE LAST TWO KEYS ARE THE SNAPSHOT PAIR: POST /v1/sync/snapshots and
	// GET /v1/sync/snapshots/{id}/records are TWO leaves on TWO patterns — the
	// collection path and the member path — so they are two keys, and together
	// with the four above they make six.
	//
	// THESE SIX WIDEN, AND THEY ARE THE ONLY SIX THAT DO. A minted pairing
	// code can carry a scope of its own since card #39 — 0011_pairing_code_scope.sql
	// gives pairing_codes a scope column and auth.ScopeSync gives the vocabulary a
	// second member — so the claim can copy something other than lever:device onto
	// the device row it creates, and each of these six keys names a TWO-MEMBER set
	// of auth.ScopeDevice and auth.ScopeSync rather than the one. A device holding
	// EITHER value passes, which is all ScopeSet.Covers needs: it is exact set
	// membership over the requirement, compared against the ONE string a Device
	// carries.
	//
	// ⚠️ THEY ARE NOT NARROWED, AND NARROWING IS NOT THE OBVIOUS "CLEANUP".
	// Device.Scope holds ONE string and nothing in the tree ever splits it, so a
	// device cannot hold two values and an {auth.ScopeSync}-only entry here would
	// 403 every device minted today — the live lockout this file's header and
	// ADRs 0005, 0006 and 0012 all warn against. A device that IS minted
	// lever:sync-only passes these eight leaves and is refused everywhere else,
	// which is ADR 0014's "What this decision does NOT close" and is why the
	// widening stopped here rather than at a per-route scope.
	//
	// The keys are the FLAT patterns, for routeSettings' stated reason: a
	// nested r.Route("/v1/sync") would make chi.Walk report trailing-slash
	// patterns that are not these keys.
	"/v1/sync/records":                {auth.ScopeDevice, auth.ScopeSync},
	"/v1/sync/manifest":               {auth.ScopeDevice, auth.ScopeSync},
	"/v1/sync/vault":                  {auth.ScopeDevice, auth.ScopeSync},
	"/v1/sync/vault/key":              {auth.ScopeDevice, auth.ScopeSync},
	"/v1/sync/snapshots":              {auth.ScopeDevice, auth.ScopeSync},
	"/v1/sync/snapshots/{id}/records": {auth.ScopeDevice, auth.ScopeSync},
}

// resolveRouteScopes is the auth.ScopeResolver RequireDeviceToken is handed: it
// reports the scopes the matched route accepts, and false when the route is not
// in routeScopes.
//
// The resolution runs on a SCRATCH route context, which is the only shape that
// does not corrupt the request. Three findings, measured on a router shaped like
// this one — a GROUP-level r.Use, which is how all six protected groups mount
// the middleware — and re-verified against chi v5.5.0 (the current pin) by the scope
// card's first task on 2026-12-13. Symbols are cited by name, not by line: chi
// is a third-party module and its pin has already moved once.
//
//  1. chi.RouteContext(ctx).RoutePattern() BEFORE next.ServeHTTP is the MOUNT
//     PREFIX — "/v1/devices/*" for GET /v1/devices/current — and only becomes the
//     leaf once the route has been dispatched. Reading it early therefore matches
//     a prefix, and a prefix "would silently start matching a new sub-route"
//     (ARCHITECTURE.md, on mount stubs).
//  2. Mux.Find MUTATES the context it is given. Routes.Find appends to
//     rctx.RoutePatterns and Context.RoutePattern joins them, so resolving on the
//     REQUEST's context turned the request logger's route field into
//     "/v1/notifications/v1/notifications/test" — and, because Find also sets
//     rctx.RoutePath through nextRoutePath, made every subsequent protected
//     request 404. That is why this is not a cosmetic bug: it is an outage of the
//     protected surface, and it is what TestRequestLoggerRouteIsNotDoubled pins.
//  3. The fix is chi's own and is documented on Mux.Find: "the *Context* state is
//     updated during execution, so manage the state carefully or make a
//     NewRouteContext()". A scratch context returns the correct leaf pattern and
//     leaves the request's RoutePatterns untouched, which is why middleware.go's
//     request logger is not modified by this card and must not be patched to
//     work around a resolver.
//
// The Routes field must be copied across: a bare chi.NewRouteContext() has
// Routes == nil, so Find resolves "" and every protected route reads as
// undeclared — every authenticated request would answer 503.
func (s *Server) resolveRouteScopes(r *http.Request) (auth.ScopeSet, bool) {
	rctx := chi.RouteContext(r.Context())
	if rctx == nil || rctx.Routes == nil {
		return nil, false
	}

	scratch := chi.NewRouteContext()
	scratch.Routes = rctx.Routes
	pattern := scratch.Routes.Find(scratch, r.Method, r.URL.Path)

	scopes, ok := routeScopes[pattern]
	return scopes, ok
}
