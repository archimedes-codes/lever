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
// docs/architecture/procedures.md, "Adding an endpoint". The groups are declared here in the
// order the features land, and a group is registered anyway — every route in it is
// served, never stubbed. There are no 501 seams left in this tree: every registered
// route is implemented, and internal/server/handlers_seams.go records what the two
// retired seams became and why a 501 may not come back.
func (s *Server) buildRouter() http.Handler {
	r := chi.NewRouter()

	// chi panics if Use is called after the first route, so the whole global
	// middleware chain is declared here.
	// The vault-key delivery path AND the two snapshot paths carry an ABSOLUTE
	// no-store contract: every response whose request path is /v1/sync/vault/key,
	// /v1/sync/snapshots or a /v1/sync/snapshots/{id}/... member path must carry
	// Cache-Control: no-store, whatever the method and whatever the router
	// answers. chi resolves wrong-method 405s and not-found 404s at the mux
	// level, before any route-group middleware runs, so the route groups' own
	// no-store middlewares cannot cover them. The path-scoped root middlewares
	// are mounted here, before every other middleware, and set the header for
	// these paths only — no sibling route's cache policy changes.
	r.Use(vaultKeyPathNoStoreMiddleware, snapshotPathNoStoreMiddleware)

	// The trusted-proxy allowlist reaches the chain here and nowhere else:
	// it is the one piece of config the client-address rule is parameterised
	// by, and an empty slice is the default that trusts nothing.
	// GetHead belongs here rather than beside the routes it serves: chi
	// registers GET only, so without it a HEAD probe of /healthz gets a 405 for
	// a route that plainly exists.
	r.Use(
		buildMiddlewareChain(s.logger, s.cfg.TrustedProxies),
		chimw.GetHead,
	)

	// Monitoring first, and outside every limit: an operator must be able to
	// ask "is it up" when the answer is "no".
	r.Get("/healthz", s.handleHealth)
	// /readyz answers "should traffic be routed here", which is a question whose
	// answer may be no. It is here rather than in a group because it carries no
	// throttle, no budget and no auth: a probe that gets refused is a probe that
	// cannot see the outage.
	r.Get("/readyz", s.handleReady)
	r.Get("/v1/version", s.handleVersion)

	s.routePairing(r)
	s.routeNotifications(r)
	s.routeDevices(r)
	s.routeSettings(r)
	s.routeSync(r)
	s.routeControl(r)

	// The website mounts LAST and at "/", so every route registered above still
	// wins: chi's trie puts a registered pattern ahead of a mounted subtree, and
	// the mount pattern "/" cannot collide with any of them.
	//
	// Two properties of Mount() are load-bearing here, and both are BEHAVIOURS
	// rather than version numbers — which is also how they are cited: Mount
	// wraps the mounted handler so the root's middleware reaches it, and Mount
	// copies the root's NotFound and MethodNotAllowed into a *chi.Mux child that
	// has none of its own. web_mount_test.go pins both and holds the measured
	// table of what a mounted child answers.
	//
	// Cite them by symbol, not by pin: scope_resolver.go states its chi findings
	// the same way, and ARCHITECTURE.md is the in-tree precedent for naming the
	// release ONCE, in one place. This comment used to read "measured against the
	// pinned chi <release>" and that release stopped being the pin; a version
	// written here rots on the next bump and says nothing about what is actually
	// relied on, so it does not go back in.
	//
	//   - The root's middleware runs over the mounted handler, because Mount
	//     wraps it: the request logger, the recoverer, the request-id echo and
	//     chimw.GetHead all still reach every website route, and the website's
	//     OWN middleware stack is separate and declared inside internal/web.
	//     That is why no per-route HEAD handler belongs there — an explicit one
	//     would shadow the root's GetHead.
	//   - The root's NotFound and MethodNotAllowed are copied into a *chi.Mux
	//     child that has none of its own, so the JSON 404/405 pins survive a
	//     bare mount. A plain http.Handler with a catch-all would swallow them.
	//
	// A nil Web is the no-database answer and the mount is skipped, so the JSON
	// 404 answers every path outside /v1 and /healthz.
	if s.deps.Web != nil {
		r.Mount("/", s.deps.Web)
	}

	// Every unanswered request is answered in JSON, so a client parses the
	// same shape whether it hit a route, mistyped a method, or mistyped a
	// path. These run inside the global chain, so a 404 is logged like any
	// other request.
	r.NotFound(notFoundHandler)
	r.MethodNotAllowed(methodNotAllowedHandler)

	return r
}

// routePairing registers the pairing endpoints under the shared /v1 throttle.
// Claim is implemented. MINT IS NOT HERE ANY MORE: POST /v1/pairing/code was a
// 501 seam until the website card retired it — its real handler lives in
// internal/web behind RequireHumanSession, mounted by the composition root at
// "/" — so this group registers the claim route alone.
//
// The group carries the shared CONCURRENCY throttle, which bounds how many
// claims may be in flight at once. The CLAIM ROUTE ALONE also carries the
// per-address attempt budget, mounted with r.With(...).Post(...) rather than on
// the group: spending a client's claim budget on any route that is not the
// claim would be self-inflicted denial of service.
func (s *Server) routePairing(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout))

		r.Route("/v1/pairing", func(r chi.Router) {
			// Claim one pairing code (unpaired client, hence no auth middleware:
			// the code is the credential).
			//
			// The attempt budget is mounted on THIS line and no other. A
			// group-level r.Use here would also wrap any sibling this group
			// gains later, and burning a client's claim budget on a route that
			// is not the claim is self-inflicted denial of service.
			// r.With(...).Post(...) is the only chi form that reaches one leaf:
			// Route() is a fresh NewRouter holding both siblings, and Group is
			// With(), which wraps both too.
			r.With(s.claimBudget).Post("/claim", s.handlePairingClaim)
		})
	})
}

// routeNotifications registers the two notification endpoints: the operator probe
// and the real one. They are the first routes behind RequireDeviceToken.
//
// THE LEAVES ARE FLAT ON THE REAL ROUTE, and the nested r.Route is kept for the
// probe. That asymmetry is not sloppiness, it is what the two shapes cost:
//
//	r.Post("/v1/notifications", …)              Walk reports "/v1/notifications"     Find agrees
//	r.Route("/v1/notifications") + Post("/")    Walk reports "/v1/notifications/"    Find disagrees
//
// routeScopes is keyed on what CHI.WALK reports — walkProtected builds its keys as
// method+" "+pattern from the Walk callback, and
// TestEveryProtectedRouteHasADeclaredScope looks each one up — so the nested form
// would report a trailing-slash pattern that is not the table's key, and the leaf
// would answer 503 "route scope is not declared" to EVERY caller while holding a
// perfectly valid token. routeSettings' doc carries the measured table for the
// same decision, and this is that decision applied to a group that ALSO has a
// nested sibling: the nested form is fine for "/test" because "/v1/notifications/test"
// IS a table key as spelled, and it is fatal for the leaf beside it.
//
// THE TRAILING SLASH, re-measured on this tree's own router rather than inherited
// from the plan's grounding, which was wrong about it in three places. The
// measurement was a scratch test in this package that drove the REAL router and a
// scratch chi router shaped like this one, printing what came back; both files are
// gone and the numbers below are what they printed.
//
//   - POST /v1/notifications/ answers 503 {"error":"route scope is not declared"},
//     NOT this router's JSON 404. The path matches no pattern, so Find returns the
//     path itself ("/v1/notifications/"), routeScopes has no such key, and
//     RequireDeviceToken's ok == false arm refuses BEFORE any NotFound can run — the
//     same rule scope_resolver_test.go's TestResolverReportsUnknownForAnUndeclaredRoute
//     states for an unregistered pattern. With no credential it is a 401 instead,
//     because the middleware's bearer check runs first; the 503 is what a valid
//     credential gets, which is the answer worth recording.
//   - "Find returns \"\" if BOTH leaves were flat" is false. Measured on both
//     variants — the tree's (nested /test plus a flat leaf) and a hypothetical
//     flat-only router — Find("/v1/notifications/") returns "/v1/notifications/",
//     because the flat leaf's own pattern is what the trie matches on. Nothing about
//     the 503 changes.
//   - The fourth shape is r.Get("", …) and not r.Post("", …), and BOTH panic at
//     construction: a pattern this route never registers panics exactly as the one
//     it does register does, with chi's own wording that a routing pattern must
//     begin with a slash. (The empty pattern is deliberately NOT quoted in this
//     line: gofmt rewrites an adjacent pair of single quotes into a curly quote, so
//     a quoted one would put a character in this record that chi never printed.)
//     routeSettings' doc names the r.Get("") spelling for the same reason.
//
// What the trailing slash does NOT affect is the scope table either way: the key
// "/v1/notifications" is reached only by the exact path, and the nested "/test"
// sibling is unaffected by the leaf's form.
//
// The doc's old claim — that these "answer 401 with no token and 503 with one until
// pairing supplies a verifier" — was half-false when written and is false now:
// pairing DOES supply a verifier, so with a valid device token both routes reach
// their handlers. What survives is the part that is still true: with no credential
// they answer 401, and with a credential and no database they answer 503 — from
// buildPairing, which returns nil for a store that is not a *store.PG, so
// Deps.Verifier is nil and RequireDeviceToken falls back to its
// unconfiguredVerifier ("token lookup failed", measured). NOT from a resolver: the
// resolver is wired in every composition, and it is the one that answers for a route
// the table does not declare.
func (s *Server) routeNotifications(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)

		// The probe keeps the nested form: "/v1/notifications/test" is spelled
		// exactly as it is registered, so Walk and the scope table agree without
		// this needing to be flat.
		r.Route("/v1/notifications", func(r chi.Router) {
			r.Post("/test", s.notificationTest)
		})

		// FLAT, beside the nested group above, not r.Route(…) + r.Post("/"):
		// only the flat form makes Walk and Find agree on the key routeScopes
		// carries. See the doc.
		r.Post("/v1/notifications", s.handleNotification)
	})
}

// routeDevices registers the self-management endpoints. They are the second group
// behind RequireDeviceToken and the first whose handlers are implemented rather
// than seams.
//
// Three things about this group are decisions rather than defaults:
//
//   - A NEW r.Group, not a line added to routeNotifications. A group-level r.Use
//     wraps every sibling, so mounting these routes there would silently change
//     what routeNotifications' doc claims ("the first routes behind
//     RequireDeviceToken") and would make TestProtectedRouteRequiresAToken's
//     premise stale.
//
//   - Its own ThrottleBacklog line, because the concurrency throttle is
//     PER-GROUP and does not carry across groups. Same three constants as its
//     two siblings.
//
//   - s.claimBudget is NOT mounted here. The budget exists for POST
//     /v1/pairing/claim, the one /v1 route an unauthenticated client can
//     reach with no session and no device token, and spending a
//     client's claim budget on a device-authenticated route would be
//     self-inflicted denial of service. Nothing in the suite pins this. The two
//     pins that stop a limit creeping outward
//     (TestClaimBudgetNeverTouchesTheMintRoute, TestHealthzIsNeverRateLimited)
//     do not cover this group, and mounting the budget here was verified to
//     leave the whole suite green.
//
//     That gap is NOT cheap to close from a devices test, and the reason is
//     worth knowing before someone tries. s.claimBudget is
//     func(http.Handler) http.Handler, so chi's With() takes it and there is no
//     observable difference between "mounted" and "mounted with some other
//     middleware". The only way to see it is to mount a limiter that REFUSES and
//     assert the route answers 429 instead of proceeding — which means
//     constructing a Deps with a Limiter plus a wired Verifier, Devices and
//     Pairing, i.e. a third full server constructor. Two of those constructors
//     already exist (newDevicesServer, newPairingServerWithDeps), both of which
//     build a server no test can reuse for this, and the assertion would be a
//     duplicate of the one claim_budget_test.go is already the home of. So the
//     pin belongs there, beside its two siblings, and not here.
//
//     The group's own ThrottleBacklog line is unpinned for a harder reason: it is
//     a pure concurrency bound. It only sheds load when 256 requests are in
//     flight and a 257th arrives, so pinning it means saturating a real bucket
//     inside a unit test — an assertion about timing rather than about the route
//     table, and the kind that goes flaky under -race.
func (s *Server) routeDevices(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)

		r.Route("/v1/devices", func(r chi.Router) {
			// Both routes are self-scoped: the device id comes from the request
			// context, never from a path parameter, so there is no /v1/devices/{id}
			// and no ownership check to write.
			r.Get("/current", s.handleCurrentDevice)
			r.Delete("/current", s.revokeCurrentDevice)
		})
	})
}

// routeSettings registers the two settings-sync endpoints. They are the third group
// behind RequireDeviceToken and the first whose handler holds a collaborator that
// pairs a store with a cipher.
//
// THREE things about this group are decisions rather than defaults, and the first
// two are the shape routeDevices' own three-bullet block established.
//
//   - A NEW r.Group, not a line added to routeDevices. A group-level r.Use wraps
//     every sibling, so mounting these routes there would silently change what
//     routeDevices' doc claims ("the second group behind RequireDeviceToken") and
//     would put a document round trip on the same throttle and the same group
//     identity as a device read. Same argument routeNotifications' move made when
//     the device routes were split out of it.
//
//   - Its own ThrottleBacklog line, because the concurrency throttle is
//     PER-GROUP and does not carry across groups. Same three constants as its
//     three siblings.
//
//   - s.claimBudget is NOT mounted here, for routeDevices' stated reason: the
//     budget exists for POST /v1/pairing/claim, the one /v1 route an
//     unauthenticated client can reach, and spending a client's claim budget on a
//     device-authenticated route would be self-inflicted denial of service.
//
// THE LEAVES ARE FLAT AND THAT IS THE SINGLE MOST CONSEQUENTIAL ROUTING FACT
// ABOUT THIS GROUP, so it is written out rather than left to be rediscovered.
//
// r.Get("/v1/settings", …) directly on the group, and NOT
// r.Route("/v1/settings", func(r chi.Router) { r.Get("/", …) }). The two forms
// DISAGREE, and the disagreement is what chi reports about the pattern:
//
//	form                              chi.Walk reports     Routes.Find for the path   GET /v1/settings/
//	r.Route("/v1/settings") + Get("/") GET /v1/settings/   "/v1/settings"             200
//	flat Get("/v1/settings")           GET /v1/settings    "/v1/settings"             404
//
// routeScopes is keyed on what CHI.WALK reports, not on what Routes.Find returns:
// walkProtected in scope_resolver_test.go builds its keys as method+" "+pattern
// from the Walk callback, and TestEveryProtectedRouteHasADeclaredScope looks each
// one up in the table. The nested form therefore reports "/v1/settings/", finds no
// table key, and FAILS that test — while the flat form makes Walk and Find agree
// on "/v1/settings", which is the one key the table can carry.
//
// The trailing-slash behaviour above is a CONSEQUENCE of the flat form, not the
// argument for it, and what it answers depends on the composition: on an
// unmounted router — what newTestServer builds, so what every internal/server test
// sees — GET /v1/settings/ answers this router's JSON 404, the same as
// GET /v1/devices/current/; in a composition that mounts the website at "/" both
// resolve to the mount's "/*" pattern instead. Neither is a 503 and neither is a
// settings-route response, and settings_routing_test.go's
// TestSettingsPathIsRegisteredFlatAndNotNested asserts both spellings so a future
// "tidy" that reintroduces the wrapper fails a NAMED test rather than silently
// changing what a trailing slash reaches.
//
// A fourth form was measured and is worse: r.Get("", …) inside an r.Route PANICS
// at construction with `chi: routing pattern must begin with '/'`. The flat form
// avoids that entirely, and nobody needs to retry it.
func (s *Server) routeSettings(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)
		// FLAT, not r.Route("/v1/settings", …) + r.Get("/", …): Walk and Find
		// must agree on the table key, and only the flat form makes them.
		r.Get("/v1/settings", s.handleGetSettings)
		r.Put("/v1/settings", s.handlePutSettings)
	})
}

// routeSync registers the eight total-sync endpoints. The first five are the
// fourth group behind RequireDeviceToken (the sixth group is routeControl); the
// sixth, GET /v1/sync/vault/key, is registered in its OWN flat group directly
// below with its own no-store middleware, because it delivers key material and
// every response it can produce must carry Cache-Control: no-store — including
// the arms the throttle and the auth middleware answer before the handler runs.
// The last two, POST /v1/sync/snapshots and GET /v1/sync/snapshots/{id}/records,
// are the atomic corpus snapshot pair, registered in their own flat no-store
// groups for the same reason: the snapshot carries sealed corpus ciphertext,
// and every response it can produce must carry Cache-Control: no-store.
//
// The first five are the fourth group behind RequireDeviceToken (the sixth is
// routeControl) and the first whose collaborator holds ciphertext and nothing
// else — no cipher, because the records are sealed client-side (ADR 0007).
//
// The group's shape is routeSettings' shape and for routeSettings' three stated
// reasons: a NEW r.Group rather than a line added to routeSettings (a
// group-level r.Use wraps every sibling, so mounting these routes there would
// silently change what routeSettings' doc claims and would put a corpus round
// trip on the same group identity as a one-document read), its own
// ThrottleBacklog line (the concurrency throttle is PER-GROUP), and no
// s.claimBudget (the budget exists for the one route an unauthenticated client
// can reach).
//
// THE LEAVES ARE FLAT, not r.Route("/v1/sync", …): scope_resolver.go's key is
// a chi.Walk pattern and only the flat form makes it match. routeSettings' doc
// carries the measured Walk/Find table; the same disagreement applies verbatim
// to a nested /v1/sync — Walk would report "/v1/sync/records/" and the table
// would find no key, and TestEveryProtectedRouteHasADeclaredScope would fail
// the leaf rather than the table.
//
// THE EIGHT LEAVES WIDENED, NOT NARROWED, and the reason is on the credential
// side rather than the requirement side: each key in scope_resolver.go's
// routeScopes now names a two-member set, device or sync, so a device holding
// EITHER value passes and every device minted today keeps passing. A
// sync-ONLY entry here would be the opposite move and would 403 every device in
// existence — Device.Scope holds ONE string, nothing in the tree splits
// it, so a device cannot hold both — the live lockout scope_resolver.go's header
// and ADR 0006's Decision 12 both warn against. (⚠️ The citation that used to sit
// here was "ADR 0005's Decision 12"; ADR 0005 has NO numbered decisions — its
// headings are "## Why this reopens ADR 0002", "## Considered options",
// "## Consequences" and "## Supersedes" — and Decision 12 is ADR 0006's, at
// docs/decisions/0006-settings-sync.md:151.) A device minted lever:sync-only
// passes these eight leaves and is refused on the other thirteen keys, which is
// ADR 0014's "What this decision does NOT close" and not an oversight of this
// card.
func (s *Server) routeSync(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)
		// FLAT patterns, not r.Route("/v1/sync", …): scope_resolver.go's key is
		// a chi.Walk pattern and only the flat form makes it match.
		r.Post("/v1/sync/records", s.handlePushSyncRecords)
		r.Get("/v1/sync/records", s.handlePullSyncRecords)
		r.Get("/v1/sync/manifest", s.handleSyncManifest)
		r.Get("/v1/sync/vault", s.handleGetVault)
		r.Put("/v1/sync/vault", s.handlePutVault)
	})

	// THE KEY-DELIVERY ROUTE GETS ITS OWN FLAT GROUP, and the group is not a
	// line inside the one above. GET /v1/sync/vault/key delivers the wrapped key
	// and its KDF inputs to the paired device, so EVERY response it can produce
	// must carry Cache-Control: no-store — including the 429 the throttle
	// answers and the 401/403/503 the auth middleware answers before the handler
	// runs. The middleware order below is load-bearing:
	//
	//	no-store → throttle → device auth → handler
	//
	// vaultKeyNoStoreMiddleware is listed FIRST so it is the outermost
	// middleware and its header is already on the response writer when the
	// throttle or the auth middleware writes their own status. Mounting no-store
	// with r.Use on the EXISTING sync group instead would silently give every
	// sibling route the same header, which is a change to routes that never
	// carried key material; mounting it only inside the handler would miss the
	// middleware-generated arms entirely. The separate flat group is the shape
	// that gets the policy right without touching the siblings.
	r.Group(func(r chi.Router) {
		r.Use(
			vaultKeyNoStoreMiddleware,
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)
		r.Get("/v1/sync/vault/key", s.handleGetVaultKey)
	})

	// THE TWO SNAPSHOT LEAVES EACH GET THEIR OWN FLAT NO-STORE GROUP, on
	// vaultKeyNoStoreMiddleware's stated reason: the snapshot carries sealed
	// corpus ciphertext, and EVERY response it can produce — the 200, the 404
	// for an unknown/foreign/replaced snapshot, and every arm the throttle and
	// the auth middleware answer before the handler runs — must carry
	// Cache-Control: no-store. The middleware order below is load-bearing:
	//
	//	no-store → throttle → device auth → handler
	//
	// snapshotNoStoreMiddleware is listed FIRST so it is the outermost
	// middleware and its header is already on the response writer when the
	// throttle or the auth middleware writes their own status. Mounting no-store
	// with r.Use on the EXISTING sync group instead would silently give every
	// sibling route the same header, which is a change to routes that never
	// carried corpus material; the separate flat groups are the shape that gets
	// the policy right without touching the siblings.
	//
	// THE LEAVES ARE FLAT, not r.Route("/v1/sync/snapshots", …): scope_resolver.go's
	// key is a chi.Walk pattern and only the flat form makes it match — a nested
	// group would report "/v1/sync/snapshots/" and "/v1/sync/snapshots/{id}/records/"
	// patterns that are not table keys, and every leaf would answer 503 to every
	// caller while holding a perfectly valid token.
	r.Group(func(r chi.Router) {
		r.Use(
			snapshotNoStoreMiddleware,
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)
		r.Post("/v1/sync/snapshots", s.handleCreateSyncSnapshot)
	})
	r.Group(func(r chi.Router) {
		r.Use(
			snapshotNoStoreMiddleware,
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)
		r.Get("/v1/sync/snapshots/{id}/records", s.handleReadSyncSnapshotPage)
	})
}

// routeControl registers the seven remote-control endpoints. They are the sixth
// group behind RequireDeviceToken and the first that streams: one leaf answers
// text/event-stream and holds a connection open for the life of a session, the
// other six are ordinary JSON.
//
// The group's shape is routeSync's shape and for routeSync's stated reasons: a NEW
// r.Group rather than a line added to routeSync (a group-level r.Use wraps every
// sibling, so mounting these routes there would silently change what routeSync's
// doc claims), its own ThrottleBacklog line (the concurrency throttle is PER-GROUP
// and does not carry across groups), and no s.claimBudget (the budget exists for
// the one route an unauthenticated client can reach).
//
// THE LEAVES ARE FLAT, NOT r.Route("/v1/control", …), and this is the most
// consequential routing fact about the group: scope_resolver.go's key is what
// chi.Walk reports, and a nested r.Route makes Walk report a trailing-slash pattern
// that is not a key — which answers 503 to EVERY caller while holding a perfectly
// valid token. routeSettings' doc carries the measured Walk/Find table, including
// the fourth form (r.Get("", …)) that PANICS at construction.
//
// THE SEVEN KEYS AND NO EIGHTH. /v1/control/commands is POST ONLY and
// /v1/control/commands/recent is GET: two patterns and therefore two keys. Do NOT
// register a GET on /v1/control/commands to "complete" the pair — the pattern is
// already declared, so TestEveryProtectedRouteHasADeclaredScope would stay green
// while TestUndeclaredRouteScopeTableHasNoWebEntries' allowlist silently stopped
// matching what the router registers.
//
// THE STREAM LEAF IS THE ONE LEAF WHOSE COST IS NOT A REQUEST. ThrottleBacklog
// bounds requests in flight, and a stream occupies one for as long as it is open,
// so a deployment that opens many streams is spending the same budget as one
// serving many claims. That is accepted rather than engineered around: the pool is
// the real ceiling on concurrent sessions (MaxConns = 10) and the stream holds NO
// pool slot for its life — the re-check is a point query that starts and ends
// inside one tick — so the throttle is the bound that applies, and it is the same
// number every other group carries.
//
// The registry the stream opens lives in Deps.Control.Streams and Task 7 reads its
// count at shutdown; nothing here holds it.
func (s *Server) routeControl(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(
			chimw.ThrottleBacklog(apiThrottle, apiThrottleBacklog, apiThrottleBacklogTimeout),
			s.requireDeviceToken(),
		)
		// FLAT patterns, not r.Route("/v1/control", …): scope_resolver.go's key is
		// a chi.Walk pattern and only the flat form makes it match.
		r.Get("/v1/control/stream", s.handleControlStream)
		r.Post("/v1/control/beat", s.handleControlBeat)
		r.Post("/v1/control/release", s.handleControlRelease)
		r.Get("/v1/control/targets", s.handleControlTargets)
		r.Post("/v1/control/commands", s.handleControlCommand)
		r.Get("/v1/control/commands/recent", s.handleControlRecentCommands)
		// THE 403 ARM, and it is a route rather than an absence: R3 says only a
		// human session may answer a permission prompt, so the device-token side
		// exists to refuse. handlers_control_decisions_denied.go carries the rule
		// and the silent-shadow hazard that keeps this path different from the
		// website's /control/decisions.
		r.Post("/v1/control/decisions", s.handleControlDecisionDenied)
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
